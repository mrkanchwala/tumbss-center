"""The commands below are test data. Only git commands on a temporary folder are really run."""

import json
import os
import subprocess
import time

import pytest

from tumbss import engine, promote
from tumbss.core import write_state

FAKE_KEY = "ghp_" + "a1B2" * 9


def send(ctx, event, tool="", **fields):
    code, out, err = engine.handle(
        json.dumps({"hook_event_name": event, "tool_name": tool, **fields}), ctx)
    return code, json.loads(out)["hookSpecificOutput"]["additionalContext"] if out else err


def bash(ctx, command):
    return send(ctx, "PreToolUse", "Bash", tool_input={"command": command})


def flag(ctx, name, text=""):
    ctx.state_dir.mkdir(exist_ok=True)
    (ctx.state_dir / name).write_text(text)


def git(ctx, *args):
    who = ["-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "core.hooksPath=/dev/null"]
    subprocess.run(["git", *who, *args], cwd=ctx.root, check=True, capture_output=True)


def test_freeze_allows_only_the_named_folder(ctx):
    def edit(path):
        return send(ctx, "PreToolUse", "Edit", tool_input={"file_path": path})[0]
    assert edit("other/a.txt") == 0
    flag(ctx, "FREEZE", "src")
    assert edit("src/a.txt") == 0
    assert edit("other/a.txt") == 2
    assert edit("src/../other/a.txt") == 2


def test_careful_mode_allows_only_throwaway_folders(ctx):
    assert bash(ctx, "rm notes.txt")[0] == 0
    flag(ctx, "CAREFUL")
    assert bash(ctx, "rm -r build")[0] == 0
    assert bash(ctx, "rm notes.txt")[0] == 2
    assert bash(ctx, "rm -r build notes.txt")[0] == 2


def test_heavy_command_needs_a_reason(ctx):
    assert bash(ctx, "cargo fuzz run target")[0] == 2
    assert bash(ctx, "cargo fuzz run target  # local-ok: agreed, five minutes")[0] == 0
    assert bash(ctx, "cargo check")[0] == 0


def test_sync_must_protect_live_data(ctx):
    assert bash(ctx, "rsync -a --delete app/ host:/srv/app/")[0] == 2
    safe = "rsync -a --delete --exclude '*.db' --exclude '.venv' app/ host:/srv/app/"
    assert bash(ctx, safe)[0] == 0
    assert bash(ctx, "rsync -a app/ copy/")[0] == 0


def test_commit_message_rule(ctx):
    assert bash(ctx, "git commit -m 'Fix login'")[0] == 0
    assert bash(ctx, "git commit -m 'WIP do not merge'")[0] == 2


def test_a_key_in_the_changes_blocks_the_commit_and_is_not_shown(ctx):
    git(ctx, "init", "-q")
    (ctx.root / "a.txt").write_text("hello\n")
    git(ctx, "add", "a.txt")
    git(ctx, "commit", "-qm", "first")
    (ctx.root / "a.txt").write_text(f"hello\nkey {FAKE_KEY}\n")
    code, text = bash(ctx, "git commit -am 'second'")
    assert code == 2 and FAKE_KEY not in text


def start_repo(ctx):
    git(ctx, "init", "-q")
    (ctx.root / ".gitignore").write_text(".env\n")
    git(ctx, "add", ".gitignore")
    git(ctx, "commit", "-qm", "first")


@pytest.mark.parametrize("name, command", [
    ("new.txt", "git add new.txt && git commit -m 'second'"),
    ("new.txt", "git add -A; git commit -m 'second'"),
    ("a folder/new file.txt", "git add . && git commit -m 'second'"),
    (".env", "git add -f .env && git commit -m 'second'"),
])
def test_a_key_in_a_new_file_added_and_committed_at_once_is_blocked(ctx, name, command):
    start_repo(ctx)
    path = ctx.root / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(f"key {FAKE_KEY}\n")
    code, text = bash(ctx, command)
    assert code == 2 and path.name in text and FAKE_KEY not in text


def test_a_key_outside_the_current_folder_is_blocked(ctx):
    start_repo(ctx)
    (ctx.root / "new.txt").write_text(f"key {FAKE_KEY}\n")
    (ctx.root / "sub").mkdir()
    code, _ = send(ctx, "PreToolUse", "Bash", cwd=str(ctx.root / "sub"),
                   tool_input={"command": "git add -A && git commit -m 'second'"})
    assert code == 2


@pytest.mark.parametrize("command", [
    "git commit -m 'second'",
    "git add new.txt && git commit -m 'second'",
])
def test_a_key_in_the_first_commit_is_blocked(ctx, command):
    git(ctx, "init", "-q")
    (ctx.root / "new.txt").write_text(f"key {FAKE_KEY}\n")
    if "add" not in command:
        git(ctx, "add", "new.txt")
    assert bash(ctx, command)[0] == 2


def test_new_files_that_are_clean_or_not_added_do_not_block(ctx):
    start_repo(ctx)
    (ctx.root / "new.txt").write_text("hello\n")
    (ctx.root / ".env").write_text(f"key {FAKE_KEY}\n")  # ignored by git, so never added
    assert bash(ctx, "git add . && git commit -m 'second'")[0] == 0
    (ctx.root / "scratch.txt").write_text(f"key {FAKE_KEY}\n")
    assert bash(ctx, "git commit -am 'second'")[0] == 0  # -a leaves new files out


def test_retired_names(ctx):
    def write():
        return send(ctx, "PreToolUse", "Write", tool_input={"file_path": "a", "content": "Oldname app"})
    assert write()[1] == ""
    ctx.config["guards"]["retired_names"] = ["oldname"]
    assert "oldname" in write()[1]


def test_leading_cd_is_a_note(ctx):
    code, text = bash(ctx, "cd src && ls")
    assert code == 0 and "full paths" in text


def test_lint_reports_and_a_missing_linter_is_quiet(ctx):
    def edited():
        return send(ctx, "PostToolUse", "Edit", tool_input={"file_path": "a.py"})[1]
    ctx.config["guards"]["lint_commands"] = {".py": ["no-such-linter"]}
    assert edited() == ""
    ctx.config["guards"]["lint_commands"] = {".py": ["sh", "-c", "echo unused import; exit 1"]}
    assert "unused import" in edited()


def test_related_notes(ctx):
    (ctx.root / "notes").mkdir()
    (ctx.root / "notes" / "backup-restore.md").write_text("# Restore the database backup\n")
    (ctx.root / "notes" / "other.md").write_text("# Holiday plans\n")
    text = send(ctx, "UserPromptSubmit", prompt="how do we restore the database backup?")[1]
    assert "backup-restore.md" in text and "other.md" not in text
    assert send(ctx, "UserPromptSubmit", prompt="hello there")[1] == ""


def test_session_length(ctx):
    log = ctx.root / "talk.jsonl"
    log.write_text("x")
    ctx.config["tokens"]["long_session_bytes"] = 100
    assert send(ctx, "UserPromptSubmit", transcript_path=str(log))[1] == ""
    log.write_text("x" * 101)
    assert "long" in send(ctx, "UserPromptSubmit", transcript_path=str(log))[1]


def test_unpushed_work(ctx):
    assert send(ctx, "SessionStart")[1] == ""
    git(ctx, "init", "-q")
    for n in range(ctx.config["guards"]["max_unsaved_files"] + 1):
        (ctx.root / f"{n}.txt").write_text("x")
    assert "Not backed up" in send(ctx, "SessionStart")[1]


def test_a_changed_live_build_is_reported(ctx):
    promote.promote(ctx, tests=lambda s: (True, ""))
    assert send(ctx, "SessionStart")[1] == ""
    live = ctx.state_dir / "live"
    with (live / (live / "current").read_text() / "config.toml").open("a") as out:
        out.write("\n# changed\n")
    assert "changed after it was tested" in send(ctx, "SessionStart")[1]


def test_a_stopped_scheduler_is_reported(ctx):
    write_state(ctx, {"jobs": {}, "sent": {}})
    assert send(ctx, "SessionStart")[1] == ""
    old = time.time() - 100 * 3600
    os.utime(ctx.state_dir / "state.json", (old, old))
    assert "have not run" in send(ctx, "SessionStart")[1]


@pytest.mark.parametrize(("ran_tool", "reply", "held"), [
    (False, "All tests pass.", True),
    (True, "All tests pass.", False),
    (False, "I have not started yet.", False),
])
def test_claims_without_proof_come_back_on_the_next_prompt(ctx, ran_tool, reply, held):
    rows = [{"type": "user", "message": {"content": "do it"}}]
    if ran_tool:
        rows += [{"type": "assistant", "message": {"content": [{"type": "tool_use"}]}},
                 {"type": "user", "message": {"content": [{"type": "tool_result"}]}}]
    rows.append({"type": "assistant", "message": {"content": [{"type": "text", "text": reply}]}})
    log = ctx.root / "talk.jsonl"
    log.write_text("\n".join(json.dumps(r) for r in rows))
    assert send(ctx, "Stop", transcript_path=str(log)) == (0, "")
    assert ("nothing was run" in send(ctx, "UserPromptSubmit", prompt="ok")[1]) is held
    assert send(ctx, "UserPromptSubmit", prompt="ok")[1] == ""

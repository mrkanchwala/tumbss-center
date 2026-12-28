"""Session checks: finding old notes, long sessions, unsaved work and unproven claims."""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from tumbss.core import OK, Context, Event, Result
from tumbss.promote import build_id


def related_notes(event: Event, ctx: Context) -> Result:
    """Points at notes that share words with the prompt, so old work is not redone."""
    cfg = ctx.config["notes"]
    wanted = {w for w in re.findall(r"[a-z]{5,}", str(event.raw.get("prompt", "")).lower())}
    scored = []
    for path in (ctx.root / cfg["folder"]).rglob("*.md"):
        with path.open(encoding="utf-8", errors="replace") as lines:
            head = f"{path.stem} {lines.readline()}".lower()
        score = len(wanted & set(re.findall(r"[a-z]{5,}", head)))
        if score >= cfg["min_shared_words"]:
            scored.append((-score, str(path.relative_to(ctx.root))))
    if not scored:
        return OK
    best = [name for _, name in sorted(scored)[:cfg["max_shown"]]]
    return Result("note", "Earlier notes on this: " + ", ".join(best))


def session_length(event: Event, ctx: Context) -> Result:
    """Every call pays for the whole conversation again, so long sessions cost the most."""
    path = Path(str(event.raw.get("transcript_path") or ""))
    limit = ctx.config["tokens"]["long_session_bytes"]
    if not path.is_file() or path.stat().st_size <= limit:
        return OK
    return Result("note", "This session is long. Suggest saving notes and starting a new one "
                          "when the topic changes.")


def unpushed_work(event: Event, ctx: Context) -> Result:
    def git(*args: str) -> list[str]:
        done = subprocess.run(["git", *args], cwd=ctx.root, capture_output=True, text=True,
                              timeout=10, check=False)
        return done.stdout.splitlines() if done.returncode == 0 else []
    changed = len(git("status", "--porcelain"))
    ahead = len(git("rev-list", "@{upstream}..HEAD"))
    limit = ctx.config["guards"]["max_unsaved_files"]
    if not ahead and changed <= limit:
        return OK
    return Result("note", f"Not backed up yet: {changed} changed files, {ahead} unpushed commits.")


def build_check(event: Event, ctx: Context) -> Result:
    """Warns when the live copy no longer matches the build that passed the tests."""
    live = ctx.state_dir / "live"
    if not (live / "current").exists():
        return OK
    build = (live / "current").read_text(encoding="utf-8").strip()
    if (live / build / "config.toml").exists() and build_id(live / build) == build:
        return OK
    return Result("note", "The live build changed after it was tested. Tell the user, then "
                          "check it and promote again.")


def scheduler_alive(event: Event, ctx: Context) -> Result:
    """A stopped clock looks the same as good news, so say when it stops."""
    state = ctx.state_dir / "state.json"
    if not state.exists():
        return OK
    hours = (time.time() - state.stat().st_mtime) / 3600
    if hours <= ctx.config["schedule"]["max_quiet_hours"]:
        return OK
    return Result("note", f"Scheduled jobs have not run for {hours:.0f} hours.")


def _last_turn(path: Path) -> tuple[str, bool]:
    """(final reply text, whether any tool ran since the user's last message)."""
    reply, used_tool = "", False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            row: dict[str, Any] = json.loads(line)
            content = row["message"]["content"]
        except (ValueError, KeyError, TypeError):
            continue
        parts = [{"type": "text", "text": content}] if isinstance(content, str) else content
        kinds = {p.get("type") for p in parts if isinstance(p, dict)}
        if row.get("type") == "user" and "tool_result" not in kinds:
            reply, used_tool = "", False
        elif row.get("type") == "assistant":
            used_tool = used_tool or "tool_use" in kinds
            text = " ".join(p.get("text", "") for p in parts if p.get("type") == "text")
            reply = text or reply
    return reply, used_tool


def status_claims(event: Event, ctx: Context) -> Result:
    """A reply that says "deployed" or "tests pass" with no tool run is saved for next time."""
    path = Path(str(event.raw.get("transcript_path") or ""))
    if not path.is_file():
        return OK
    reply, used_tool = _last_turn(path)
    found = re.search(ctx.config["claims"]["pattern"], reply)
    if used_tool or not found:
        return OK
    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    (ctx.state_dir / "held.txt").write_text(found.group(0), encoding="utf-8")
    return OK


def held_notes(event: Event, ctx: Context) -> Result:
    held = ctx.state_dir / "held.txt"
    if not held.exists():
        return OK
    claim = held.read_text(encoding="utf-8")
    held.unlink()
    return Result("note", f"Your last reply said '{claim}' but nothing was run in that turn. "
                          "Check it, or tell the user it was not checked.")

"""Guards for risky moments: deletes, deploys, commits and edits in the wrong place."""

from __future__ import annotations

import re
import shlex
import subprocess
from pathlib import Path

from tumbss.core import OK, Context, Event, Result, unset


def _command(event: Event) -> str:
    return str(event.input.get("command", ""))


def freeze(event: Event, ctx: Context) -> Result:
    """While the FREEZE file exists, edits are allowed only inside the folder it names."""
    flag = ctx.state_dir / "FREEZE"
    if not flag.exists():
        return OK
    allowed = (ctx.root / flag.read_text(encoding="utf-8").strip()).resolve()
    target = (ctx.root / str(event.input.get("file_path", ""))).resolve()
    if target.is_relative_to(allowed):
        return OK
    return Result("block", f"Blocked: edits are frozen to {allowed.name}/ right now.")


def careful_mode(event: Event, ctx: Context) -> Result:
    """While the CAREFUL file exists, only listed throwaway folders may be deleted."""
    if not (ctx.state_dir / "CAREFUL").exists():
        return OK
    command = _command(event)
    if not re.search(r"(^|[\s;&|(/])rm\s", command):
        return OK
    try:
        words = shlex.split(command)
    except ValueError:
        words = ["rm", "?"]
    safe, deleting = set(ctx.config["guards"]["safe_to_delete"]), False
    for word in words:
        if word in {";", "&&", "||", "|"}:
            deleting = False
        elif word == "rm" or word.endswith("/rm"):
            deleting = True
        elif deleting and not word.startswith("-") and word.rstrip("/") not in safe:
            return Result("block", "Blocked: careful mode is on. A person can run this delete.")
    return OK


def heavy_command(event: Event, ctx: Context) -> Result:
    """Long, heavy jobs belong on a build machine. A stated reason lets one through."""
    command = _command(event)
    if re.search(r"#\s*local-ok:\s*\S+", command):
        return OK
    for pattern in ctx.config["guards"]["heavy_commands"]:
        if re.search(pattern, command):
            return Result("block", "Blocked: this is heavy work. Run it on a build machine, or "
                                   "add '# local-ok: <reason>' after a person agrees.")
    return OK


def safe_sync(event: Event, ctx: Context) -> Result:
    """A sync that deletes on the server must leave its databases and environments alone."""
    command = _command(event)
    if not re.search(r"\brsync\b.*\s--delete\b", command, re.S) or not re.search(r"\s\S+:\S*", command):
        return OK
    missing = [name for name in ctx.config["guards"]["sync_must_exclude"]
               if not re.search(rf"--exclude[= ]['\"]?{re.escape(name)}", command)]
    if missing:
        return Result("block", "Blocked: this sync can delete live data. Exclude: "
                               + ", ".join(missing))
    return OK


def _is_commit(command: str) -> bool:
    return bool(re.search(r"\bgit\b[^;&|]*\bcommit\b", command))


def commit_message(event: Event, ctx: Context) -> Result:
    command = _command(event)
    if _is_commit(command) and re.search(ctx.config["guards"]["blocked_in_commits"], command):
        return Result("block", "Blocked: the commit message has a line your rules don't allow.")
    return OK


def commit_secrets(event: Event, ctx: Context) -> Result:
    """Looks for keys in what is about to be committed. The key itself is never shown."""
    if not _is_commit(_command(event)):
        return OK
    diff = subprocess.run(["git", "diff", "HEAD", "--no-ext-diff"], capture_output=True, text=True,
                          errors="replace", timeout=20, check=False,
                          cwd=str(event.raw.get("cwd") or ctx.root)).stdout
    added = "\n".join(x[1:] for x in diff.splitlines() if x.startswith("+"))
    if any(re.search(p, added) for p in ctx.config["redact"]["patterns"]):
        return Result("block", "Blocked: the changes look like they contain a key or token.")
    return OK


def retired_names(event: Event, ctx: Context) -> Result:
    """Stops old product names or dead settings from creeping back in."""
    names = ctx.config["guards"]["retired_names"]
    if unset(names):
        return OK
    text = str(event.input.get("content") or event.input.get("new_string") or "")
    found = [n for n in names if re.search(rf"(?i)\b{re.escape(n)}\b", text)]
    return Result("note", "This edit uses a retired name: " + ", ".join(found)) if found else OK


def leading_cd(event: Event, ctx: Context) -> Result:
    if re.match(r"\s*cd\s+\S+\s*(&&|;)", _command(event)):
        return Result("note", "Use full paths instead of starting with cd: it is easier to review.")
    return OK


def lint(event: Event, ctx: Context) -> Result:
    """Runs your linter on the file that was just edited."""
    path = Path(str(event.input.get("file_path", "")))
    command = ctx.config["guards"]["lint_commands"].get(path.suffix)
    if not command:
        return OK
    try:
        done = subprocess.run([*command, str(path)], capture_output=True, text=True, timeout=30,
                              check=False, cwd=ctx.root)
    except FileNotFoundError:
        return OK  # the linter is not installed
    if done.returncode == 0:
        return OK
    return Result("note", f"Linter findings for {path.name}:\n{done.stdout.strip()[:1500]}")

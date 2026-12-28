"""Safety gates. They run before a tool call and can stop it."""

from __future__ import annotations

import re

from tumbss.core import OK, Context, Event, Result, unset

_CLONE = re.compile(r"\b(?:git\s+clone|gh\s+repo\s+clone)\b([^;&|\n]*)")
_OWNER = re.compile(r"(?:github\.com[/:])?([\w.-]+)/[\w.-]+")


def dangerous_command(event: Event, ctx: Context) -> Result:
    command = str(event.input.get("command", ""))
    for pattern, reason in ctx.config["safety"]["blocked_commands"]:
        if re.search(pattern, command):
            return Result("block", f"Blocked: this {reason}. A person can run it by hand.")
    return OK


def secret_files(event: Event, ctx: Context) -> Result:
    text = str(event.input.get("command") or event.input.get("file_path") or "")
    if re.search(ctx.config["safety"]["secret_files"], text):
        return Result("block", "Blocked: this touches a file that usually holds secrets.")
    return OK


def untrusted_repo(event: Event, ctx: Context) -> Result:
    """Clones are allowed only from owners you list."""
    owners = ctx.config["safety"]["trusted_owners"]
    clones = _CLONE.findall(str(event.input.get("command", "")))
    if not clones:
        return OK
    if unset(owners):
        return Result("note", "untrusted_repo is not configured, so this clone was not checked.")
    for args in clones:
        found = _OWNER.search(args)
        if not found or found.group(1).lower() not in {o.lower() for o in owners}:
            return Result("block", "Blocked: this repo's owner is not on the trusted list. "
                                   "Open it in an isolated machine instead.")
    return OK

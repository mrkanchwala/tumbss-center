"""One process per agent event: run the matching checks, record them, answer the agent."""

from __future__ import annotations

import importlib
import json
import time
from collections.abc import Callable
from typing import Any

from tumbss.core import Context, Event, Result, audit, parse_event


def load(target: str) -> Callable[..., Any]:
    module, _, name = target.partition(":")
    return getattr(importlib.import_module(module), name)


def matching(event: Event, ctx: Context) -> list[dict[str, Any]]:
    """Checks for this event. With the kill file present, only safety gates still run."""
    gates_only = (ctx.state_dir / "DISABLED").exists()
    return [c for c in ctx.config["check"]
            if c["event"] == event.name and c.get("enabled", True)
            and (not event.tool or "*" in c["tools"] or event.tool in c["tools"])
            and (c.get("gate", False) or not gates_only)]


def run_checks(event: Event, ctx: Context) -> list[tuple[str, Result]]:
    """A check that crashes is one error row. It never stops the others or the agent."""
    results = []
    for entry in matching(event, ctx):
        try:
            result = load(entry["target"])(event, ctx)
        except Exception as exc:
            result = Result("error", type(exc).__name__)
        results.append((entry["id"], result))
    return results


def render(event: Event, results: list[tuple[str, Result]]) -> tuple[int, str, str]:
    """(exit code, stdout, stderr). Only PreToolUse can block; exit 2 stops the tool call."""
    blocks = [r.text for _, r in results if r.status == "block"]
    if blocks and event.name == "PreToolUse":
        return 2, "", "\n".join(blocks) + "\n"
    notes = [r.text for _, r in results if r.status == "note"]
    if not notes:
        return 0, "", ""
    return 0, json.dumps({"hookSpecificOutput": {
        "hookEventName": event.name, "additionalContext": "\n".join(notes)}}), ""


def handle(text: str, ctx: Context) -> tuple[int, str, str]:
    start = time.perf_counter()
    try:
        event = parse_event(text)
    except ValueError:
        audit(ctx, {"kind": "event", "status": "error", "reason": "unreadable event"})
        return 0, "", ""
    results = run_checks(event, ctx)
    answer = render(event, results)
    try:
        audit(ctx, {"kind": "event", "event": event.name, "tool": event.tool,
                    "checks": {name: r.status for name, r in results},
                    "errors": {name: r.text for name, r in results if r.status == "error"},
                    "added_chars": len(answer[1]) + len(answer[2]),
                    "ms": round((time.perf_counter() - start) * 1000, 1)})
    except OSError:
        pass  # a full disk must not cancel a block
    return answer

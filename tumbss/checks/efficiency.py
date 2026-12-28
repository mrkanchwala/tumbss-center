"""Token and memory checks. They add a short note and never block."""

from __future__ import annotations

from pathlib import Path

from tumbss.core import OK, Context, Event, Result, read_state


def big_read(event: Event, ctx: Context) -> Result:
    """Reading a whole large file is paid for again on every later call in the session."""
    if event.input.get("limit") or event.input.get("offset"):
        return OK
    try:
        size = (ctx.root / str(event.input.get("file_path", ""))).stat().st_size
    except OSError:
        return OK
    if size <= ctx.config["tokens"]["big_read_bytes"]:
        return OK
    return Result("note", f"This file is {size // 1000} KB. Search it or read a part if you can.")


def memory_size(event: Event, ctx: Context) -> Result:
    cfg = ctx.config["memory"]
    path = ctx.root / str(event.input.get("file_path", ""))
    if path.name != Path(cfg["file"]).name or not path.exists():
        return OK
    size = path.stat().st_size
    if size <= cfg["max_bytes"]:
        return OK
    return Result("note", f"{path.name} is {size // 1000} KB, over its limit of "
                          f"{cfg['max_bytes'] // 1000} KB. It loads in every session: "
                          "move detail to other files.")


def open_problems(event: Event, ctx: Context) -> Result:
    """What the scheduled jobs found, shown once when a session starts."""
    jobs = read_state(ctx)["jobs"]
    lines = [f"- {name}: {job['problem']}" for name, job in sorted(jobs.items())
             if job.get("problem")]
    return Result("note", "Open problems from scheduled checks:\n" + "\n".join(lines)) if lines else OK

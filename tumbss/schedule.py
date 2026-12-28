"""The clock: run due jobs, then report new problems once."""

from __future__ import annotations

import fcntl
import time
from typing import Any

from tumbss.core import Context, audit, read_state, unset, write_state
from tumbss.engine import load


def is_due(job: dict[str, Any], last: dict[str, Any] | None, now: float, retry: float) -> bool:
    if not last:
        return True
    hours = min(retry, job["every_hours"]) if last["status"] == "error" else job["every_hours"]
    return now - last["at"] >= hours * 3600


def run_job(job: dict[str, Any], ctx: Context, now: float) -> dict[str, Any]:
    if unset(job):
        row = {"at": now, "status": "skip", "detail": "not configured", "problem": ""}
    else:
        try:
            detail, problem = load(job["target"])(job, ctx)
            row = {"at": now, "status": "ok", "detail": detail, "problem": problem}
        except Exception as exc:
            row = {"at": now, "status": "error", "detail": type(exc).__name__,
                   "problem": f"The {job['id']} job crashed ({type(exc).__name__})."}
    audit(ctx, {"kind": "job", "job": job["id"], **row})
    return row


def _new_messages(open_items: dict[str, str], sent: dict[str, float], now: float,
                  remind: float) -> list[str]:
    """New problems, plus old ones not mentioned for `remind` hours. Fixed ones are forgotten."""
    for key in [k for k in sent if k not in open_items]:
        del sent[key]
    due = [k for k in open_items if now - sent.get(k, 0) >= remind * 3600]
    sent.update(dict.fromkeys(due, now))
    return [open_items[k] for k in due]


def _locked(ctx: Context, work: Any) -> Any:
    ctx.state_dir.mkdir(parents=True, exist_ok=True)
    with (ctx.state_dir / "lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return ["Another run is in progress."]
        return work()


def tick(ctx: Context, now: float | None = None) -> list[str]:
    now = time.time() if now is None else now
    return _locked(ctx, lambda: _tick(ctx, now))


def _tick(ctx: Context, now: float) -> list[str]:
    cfg, state, asks = ctx.config["schedule"], read_state(ctx), {}
    for job in ctx.config["job"]:
        if not is_due(job, state["jobs"].get(job["id"]), now, cfg["retry_hours"]):
            continue
        if job["consent"] == "auto":
            state["jobs"][job["id"]] = run_job(job, ctx, now)
        elif not unset(job):  # never run here, only asked about
            asks[f"ask:{job['id']}"] = f"{job['ask']} (python3 -m tumbss run {job['id']})"
    problems = {k: v["problem"] for k, v in state["jobs"].items() if v.get("problem")}
    messages = _new_messages({**problems, **asks}, state["sent"], now, cfg["remind_hours"])
    write_state(ctx, state)
    return messages


def run_now(ctx: Context, job_id: str) -> list[str]:
    """Run one job because a person asked for it. This is the only way an "ask" job runs."""
    job = next((j for j in ctx.config["job"] if j["id"] == job_id), None)
    if job is None:
        return [f"No job called {job_id}."]

    def work() -> list[str]:
        state = read_state(ctx)
        row = state["jobs"][job_id] = run_job(job, ctx, time.time())
        write_state(ctx, state)
        return [f"{job_id}: {row['status']}, {row['problem'] or row['detail']}"]
    return _locked(ctx, work)

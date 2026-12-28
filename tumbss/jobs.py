"""Scheduled jobs. Each returns (what it saw, the problem or "")."""

from __future__ import annotations

import json
import shutil
import ssl
import statistics
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from tumbss.core import Context, tls_context

Outcome = tuple[str, str]


def backup_fresh(job: dict[str, Any], ctx: Context) -> Outcome:
    files = [p for p in (ctx.root / Path(job["folder"]).expanduser()).rglob("*") if p.is_file()]
    if not files:
        return "no backup files", "No backup files found."
    newest = max(files, key=lambda p: p.stat().st_mtime)
    age = (time.time() - newest.stat().st_mtime) / 3600
    if newest.stat().st_size == 0:
        return "newest backup is empty", "The newest backup file is empty."
    late = age > job["max_age_hours"]
    return f"newest backup {age:.0f}h old", f"The newest backup is {age:.0f} hours old." if late else ""


def disk_space(job: dict[str, Any], ctx: Context) -> Outcome:
    usage = shutil.disk_usage(ctx.root / job["folder"])
    free = usage.free / usage.total * 100
    low = free < job["min_free_percent"]
    return f"{free:.0f}% free", f"Only {free:.0f}% of the disk is free." if low else ""


def site_up(job: dict[str, Any], ctx: Context) -> Outcome:
    """Down means no answer, a server error or a missing page. A 401 or 403 is an answer:
    many sites refuse automated visits."""
    if not job["url"].startswith("https://"):
        return "bad url", "site_up needs an https:// address."
    request = urllib.request.Request(job["url"], headers={"User-Agent": "tumbss-center"})
    try:
        with urllib.request.urlopen(request, timeout=job["timeout_s"], context=tls_context()) as reply:
            code = reply.status
    except urllib.error.HTTPError as exc:
        code = exc.code
    except OSError as exc:
        if isinstance(getattr(exc, "reason", exc), ssl.SSLCertVerificationError):
            return "certificate not verified", "This machine could not verify the site's certificate."
        return type(exc).__name__, "The site did not answer."
    down = code >= 500 or code in (404, 410)
    return f"HTTP {code}", f"The site answered with HTTP {code}." if down else ""


def memory_file(job: dict[str, Any], ctx: Context) -> Outcome:
    cfg = ctx.config["memory"]
    path = ctx.root / cfg["file"]
    size = path.stat().st_size if path.exists() else 0
    over = size > cfg["max_bytes"]
    return f"{size} bytes", f"{path.name} is over its size limit ({size} bytes)." if over else ""


def _calls(logs: Path, since: float) -> Iterator[tuple[float, int]]:
    """(time, context tokens) for each model call. A call logged on several lines counts once."""
    seen: set[str] = set()
    for path in logs.rglob("*.jsonl"):
        if path.stat().st_mtime < since:
            continue
        with path.open(encoding="utf-8", errors="replace") as lines:
            for line in lines:
                if '"usage"' not in line:
                    continue
                try:
                    row = json.loads(line)
                    message, usage = row["message"], row["message"]["usage"]
                    at = time.mktime(time.strptime(row["timestamp"][:19], "%Y-%m-%dT%H:%M:%S"))
                    at -= time.timezone
                    tokens = sum(usage.get(k) or 0 for k in (
                        "input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"))
                except (ValueError, KeyError, TypeError, AttributeError):
                    continue
                key = str(message.get("id") or row.get("uuid"))
                if tokens and at >= since and key not in seen:
                    seen.add(key)
                    yield at, tokens


def token_meter(job: dict[str, Any], ctx: Context) -> Outcome:
    """Median context per model call: this period against the one before."""
    period = job["days"] * 86400
    middle = time.time() - period
    calls = list(_calls(Path(job["logs"]).expanduser(), middle - period))
    now = [t for at, t in calls if at >= middle]
    before = [t for at, t in calls if at < middle]
    if not now or not before:
        return "not enough data yet", ""
    new, old = statistics.median(now), statistics.median(before)
    change = (new - old) / old * 100
    worse = change > job["worse_percent"]
    return (f"median context per call {new:,.0f} tokens ({change:+.0f}%)",
            f"Context per call rose {change:.0f}% in {job['days']} days." if worse else "")


def run_command(job: dict[str, Any], ctx: Context) -> Outcome:
    done = subprocess.run(job["command"], cwd=ctx.root, capture_output=True,
                          timeout=job.get("timeout_s", 1800), check=False)
    failed = done.returncode != 0
    return f"exit {done.returncode}", f"{job['id']} failed (exit {done.returncode})." if failed else ""

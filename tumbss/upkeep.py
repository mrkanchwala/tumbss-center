"""More scheduled jobs: secrets, keys, servers, repos, notes and the system's own health."""

from __future__ import annotations

import json
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import time
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from tumbss.core import Context, tls_context

Outcome = tuple[str, str]
Job = dict[str, Any]


def _files(ctx: Context, job: Job) -> Iterator[Path]:
    skip = {*job.get("skip", []), ".git", ctx.config["paths"]["state_dir"]}
    for path in ctx.root.rglob("*"):
        if path.is_file() and not set(path.relative_to(ctx.root).parts) & skip:
            yield path


def _names(paths: list[str], limit: int = 5) -> str:
    more = f" and {len(paths) - limit} more" if len(paths) > limit else ""
    return ", ".join(sorted(paths)[:limit]) + more


def secrets_sweep(job: Job, ctx: Context) -> Outcome:
    """File names only. The secret itself is never written down."""
    rules = [re.compile(p) for p in ctx.config["redact"]["patterns"]]
    hits = []
    for path in _files(ctx, job):
        if path.stat().st_size > job["max_file_bytes"]:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if any(rule.search(text) for rule in rules):
            hits.append(str(path.relative_to(ctx.root)))
    return f"{len(hits)} files", f"Possible secrets in: {_names(hits)}" if hits else ""


def key_age(job: Job, ctx: Context) -> Outcome:
    """Reads a JSON file of {"key name": "2026-01-31"}. It holds dates, never keys."""
    made = json.loads((ctx.root / Path(job["file"]).expanduser()).read_text(encoding="utf-8"))
    limit = date.today() - timedelta(days=job["max_age_days"])
    old = [name for name, day in made.items() if date.fromisoformat(day) < limit]
    return f"{len(made)} keys", f"Keys due for replacement: {_names(old)}" if old else ""


def dns_records(job: Job, ctx: Context) -> Outcome:
    found = sorted({str(row[4][0]) for row in socket.getaddrinfo(job["host"], 443)})
    wrong = set(found) != set(job["expected"])
    return ", ".join(found), "The site's DNS address is not the expected one." if wrong else ""


def certificate(job: Job, ctx: Context) -> Outcome:
    try:
        with socket.create_connection((job["host"], 443), timeout=job["timeout_s"]) as raw, \
                tls_context().wrap_socket(raw, server_hostname=job["host"]) as conn:
            ends = ssl.cert_time_to_seconds(str(conn.getpeercert()["notAfter"]))
    except ssl.SSLCertVerificationError:
        return "not verified", "This machine could not verify the site's certificate."
    days = (ends - time.time()) / 86400
    return f"{days:.0f} days left", (f"The certificate ends in {days:.0f} days."
                                     if days < job["min_days"] else "")


def failed_services(job: Job, ctx: Context) -> Outcome:
    if not shutil.which("systemctl"):
        return "no systemd on this machine", ""
    done = subprocess.run(["systemctl", "--failed", "--plain", "--no-legend"], timeout=30,
                          capture_output=True, text=True, check=True)
    failed = [line.split()[0] for line in done.stdout.splitlines() if line.strip()]
    return f"{len(failed)} failed", f"Failed services: {_names(failed)}" if failed else ""


def unpushed_repos(job: Job, ctx: Context) -> Outcome:
    behind, repos = [], sorted(p.parent for p in (ctx.root / job["folder"]).glob("**/.git"))
    for repo in repos:
        done = subprocess.run(["git", "log", "--branches", "--not", "--remotes", "--format=%h"],
                              cwd=repo, capture_output=True, text=True, timeout=30, check=True)
        if done.stdout.strip():
            behind.append(repo.name)
    return f"{len(repos)} repos", f"Commits only on this machine: {_names(behind)}" if behind else ""


def unused_files(job: Job, ctx: Context) -> Outcome:
    """Old scripts that no other file mentions. It lists them and never deletes."""
    texts, scripts = {}, []
    for path in _files(ctx, job):
        if path.stat().st_size <= job["max_file_bytes"]:
            texts[path] = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix in job["suffixes"] and time.time() - path.stat().st_mtime > job["days"] * 86400:
            scripts.append(path)
    idle = [str(s.relative_to(ctx.root)) for s in scripts
            if not any(s.stem in text for path, text in texts.items() if path != s)]
    return f"{len(idle)} unused", f"Not used by anything: {_names(idle)}" if idle else ""


def notes_index(job: Job, ctx: Context) -> Outcome:
    """Rebuilds one short list of notes, so the agent reads that instead of every file."""
    folder = ctx.root / ctx.config["notes"]["folder"]
    if not folder.is_dir():
        return "no notes folder", ""
    rows = []
    for path in sorted(folder.rglob("*.md")):
        if path.name != job["index"]:
            first = path.read_text(encoding="utf-8", errors="replace").strip().split("\n")[0]
            rows.append(f"- {path.relative_to(folder)}: {first.lstrip('# ')[:100]}")
    (folder / job["index"]).write_text("# Index\n\n" + "\n".join(rows) + "\n", encoding="utf-8")
    return f"{len(rows)} notes", ""


def stale_notes(job: Job, ctx: Context) -> Outcome:
    folder, limit = ctx.root / ctx.config["notes"]["folder"], time.time() - job["days"] * 86400
    old = [p.name for p in folder.rglob("*.md") if p.stat().st_mtime < limit]
    return f"{len(old)} old", f"Notes to refresh or archive: {_names(old)}" if old else ""


def _audit_rows(ctx: Context, hours: float) -> list[dict[str, Any]]:
    since = datetime.now(UTC) - timedelta(hours=hours)
    rows = []
    for path in sorted(ctx.state_dir.glob("audit-*.jsonl"))[-2:]:
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
                recent = datetime.fromisoformat(row["at"]) >= since
            except (ValueError, KeyError, TypeError):
                continue
            if recent:
                rows.append(row)
    return rows


def check_errors(job: Job, ctx: Context) -> Outcome:
    """A crashing check lets everything through, so it must not stay quiet."""
    count = Counter(name for row in _audit_rows(ctx, 24) for name in row.get("errors", {}))
    bad = [name for name, n in count.items() if n >= job["min_errors"]]
    return f"{sum(count.values())} errors", f"Checks that keep crashing: {_names(bad)}" if bad else ""


def hook_cost(job: Job, ctx: Context) -> Outcome:
    """What this system itself costs: time per event and text added to the agent's context."""
    rows = [r for r in _audit_rows(ctx, 24) if r.get("kind") == "event" and "ms" in r]
    if not rows:
        return "no events yet", ""
    ms, chars = statistics.median(r["ms"] for r in rows), sum(r["added_chars"] for r in rows)
    slow = ms > job["max_ms"]
    return (f"{len(rows)} events, {ms:.0f} ms each, {chars} characters added",
            f"Checks are slow: {ms:.0f} ms per event." if slow else "")


def log_size(job: Job, ctx: Context) -> Outcome:
    size = sum(p.stat().st_size for p in ctx.state_dir.rglob("*") if p.is_file()) / 1e6
    return f"{size:.1f} MB", f"Audit logs use {size:.0f} MB." if size > job["max_mb"] else ""

import json
import os
import socket
import subprocess
import time
from datetime import date, timedelta

from tumbss import upkeep
from tumbss.core import audit
from tumbss.engine import load

FAKE_KEY = "ghp_" + "a1B2" * 9


def shipped(ctx, name, **changes):
    return {**next(j for j in ctx.config["job"] if j["id"] == name), **changes}


def put(ctx, name, text="x", days_old=0):
    path = ctx.root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    when = time.time() - days_old * 86400
    os.utime(path, (when, when))
    return path


def test_every_check_and_job_in_the_config_exists(ctx):
    entries = [*ctx.config["check"], *ctx.config["job"]]
    assert all(callable(load(e["target"])) for e in entries)
    for kind in ("check", "job"):
        names = [e["id"] for e in ctx.config[kind]]
        assert len(names) == len(set(names))


def test_secrets_sweep_names_the_file_not_the_secret(ctx):
    job = shipped(ctx, "secrets_sweep")
    put(ctx, "fine.txt")
    assert upkeep.secrets_sweep(job, ctx)[1] == ""
    put(ctx, "src/bad.txt", FAKE_KEY)
    problem = upkeep.secrets_sweep(job, ctx)[1]
    assert "bad.txt" in problem and FAKE_KEY not in problem


def test_key_age(ctx):
    today = date.today()
    put(ctx, "keys.json", json.dumps({"new": str(today), "old": str(today - timedelta(days=400))}))
    problem = upkeep.key_age(shipped(ctx, "key_age", file="keys.json"), ctx)[1]
    assert "old" in problem and "new" not in problem


def test_dns_records(ctx, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: [(0, 0, 0, "", ("192.0.2.1", 443))])
    job = shipped(ctx, "dns_records", host="example.com", expected=["192.0.2.1"])
    assert upkeep.dns_records(job, ctx)[1] == ""
    assert "not the expected" in upkeep.dns_records({**job, "expected": ["192.0.2.9"]}, ctx)[1]


def test_unpushed_repos(ctx):
    repo = ctx.root / "app"
    repo.mkdir()
    who = ["-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "core.hooksPath=/dev/null"]
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    job = shipped(ctx, "unpushed_repos")
    assert upkeep.unpushed_repos(job, ctx) == ("1 repos", "")
    subprocess.run(["git", *who, "commit", "-q", "--allow-empty", "-m", "x"], cwd=repo, check=True)
    assert "app" in upkeep.unpushed_repos(job, ctx)[1]


def test_unused_files_lists_and_never_deletes(ctx):
    idle = put(ctx, "idle_tool.py", days_old=365)
    put(ctx, "used_tool.py", days_old=365)
    put(ctx, "new_tool.py")
    put(ctx, "main.txt", "runs used_tool")
    problem = upkeep.unused_files(shipped(ctx, "unused_files"), ctx)[1]
    assert problem == "Not used by anything: idle_tool.py" and idle.exists()


def test_notes_index_and_stale_notes(ctx):
    assert upkeep.notes_index(shipped(ctx, "notes_index"), ctx) == ("no notes folder", "")
    put(ctx, "notes/one.md", "# First note\nbody", days_old=365)
    assert upkeep.notes_index(shipped(ctx, "notes_index"), ctx)[0] == "1 notes"
    assert "- one.md: First note" in (ctx.root / "notes" / "INDEX.md").read_text()
    assert upkeep.stale_notes(shipped(ctx, "stale_notes"), ctx)[1].endswith(": one.md")


def test_check_errors_and_hook_cost_read_the_audit_log(ctx):
    errors, cost = shipped(ctx, "check_errors"), shipped(ctx, "hook_cost")
    assert upkeep.check_errors(errors, ctx) == ("0 errors", "")
    assert upkeep.hook_cost(cost, ctx) == ("no events yet", "")
    for _ in range(3):
        audit(ctx, {"kind": "event", "errors": {"lint": "KeyError"}, "ms": 9000, "added_chars": 10})
    assert "lint" in upkeep.check_errors(errors, ctx)[1]
    assert "slow" in upkeep.hook_cost(cost, ctx)[1]


def test_log_size(ctx):
    put(ctx, ".tumbss/audit-2026-01.jsonl", "x" * 2_000_000)
    assert upkeep.log_size(shipped(ctx, "log_size"), ctx)[1] == ""
    assert "2 MB" in upkeep.log_size(shipped(ctx, "log_size", max_mb=1), ctx)[1]


def test_failed_services(ctx, monkeypatch):
    monkeypatch.setattr(upkeep.shutil, "which", lambda name: None)
    assert upkeep.failed_services({}, ctx) == ("no systemd on this machine", "")
    monkeypatch.setattr(upkeep.shutil, "which", lambda name: "/bin/systemctl")
    reply = subprocess.CompletedProcess([], 0, stdout="web.service loaded failed failed Web\n")
    monkeypatch.setattr(upkeep.subprocess, "run", lambda *a, **k: reply)
    assert upkeep.failed_services({}, ctx)[1] == "Failed services: web.service"

import json
import os
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime

import pytest

from tumbss import jobs, promote, schedule
from tumbss.core import load_context, read_state, redact

HOUR = 3600


def only(ctx, **job):
    ctx.config["job"] = [{"id": "j", "every_hours": 24, "consent": "auto", **job}]
    return ctx.config["job"][0]


def test_shipped_config_skips_what_is_not_configured(ctx):
    names = {j["id"]: j for j in ctx.config["job"]}
    ctx.config["job"] = [names["backup_fresh"], names["site_up"], names["paid_refresh"]]
    assert schedule.tick(ctx) == []
    done = read_state(ctx)["jobs"]
    assert {j["detail"] for j in done.values()} == {"not configured"}
    assert "paid_refresh" not in done


def test_backup_missing_fresh_old_and_empty(ctx):
    job = {"folder": "backups", "max_age_hours": 48}
    assert jobs.backup_fresh(job, ctx)[1] == "No backup files found."
    (ctx.root / "backups").mkdir()
    file = ctx.root / "backups" / "db.gz"
    file.write_text("data")
    assert jobs.backup_fresh(job, ctx)[1] == ""
    os.utime(file, (time.time() - 72 * HOUR,) * 2)
    assert "72 hours old" in jobs.backup_fresh(job, ctx)[1]
    file.write_text("")
    assert "empty" in jobs.backup_fresh(job, ctx)[1]


def test_disk_space(ctx):
    assert jobs.disk_space({"folder": ".", "min_free_percent": 0}, ctx)[1] == ""
    assert "free" in jobs.disk_space({"folder": ".", "min_free_percent": 101}, ctx)[1]


def test_site_up_only_opens_https(ctx):
    assert "https" in jobs.site_up({"url": "file:///etc/hosts", "timeout_s": 1}, ctx)[1]


@pytest.mark.parametrize(("error", "problem"), [
    (urllib.error.HTTPError("", 403, "", None, None), ""),
    (urllib.error.HTTPError("", 404, "", None, None), "HTTP 404"),
    (urllib.error.HTTPError("", 503, "", None, None), "HTTP 503"),
    (urllib.error.URLError(ssl.SSLCertVerificationError()), "could not verify"),
    (urllib.error.URLError("refused"), "did not answer"),
])
def test_site_up_tells_down_from_refused_and_unverified(ctx, monkeypatch, error, problem):
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(urllib.request, "urlopen", fail)
    found = jobs.site_up({"url": "https://example.com", "timeout_s": 1}, ctx)[1]
    assert problem in found and bool(problem) == bool(found)


def test_token_meter_counts_each_call_once_and_flags_a_rise(ctx):
    def line(name, days_ago, tokens):
        at = datetime.fromtimestamp(time.time() - days_ago * 86400, UTC)
        return json.dumps({"timestamp": at.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "message": {
            "id": name, "usage": {"input_tokens": 0, "cache_read_input_tokens": tokens}}})
    (ctx.root / "session.jsonl").write_text("\n".join([
        line("a", 10, 100), line("b", 1, 200), line("b", 1, 200),
        line("c", 1, 150), line("d", 1, 150), "broken"]))
    job = {"logs": str(ctx.root), "days": 7, "worse_percent": 15}
    detail, problem = jobs.token_meter(job, ctx)
    assert "150 tokens (+50%)" in detail and "rose 50%" in problem


def test_a_problem_is_reported_once_then_repeated_then_forgotten(ctx):
    job = only(ctx, target="tumbss.jobs:disk_space", folder=".", min_free_percent=101)
    now = 1_000_000.0
    assert len(schedule.tick(ctx, now)) == 1
    assert schedule.tick(ctx, now + HOUR) == []
    assert len(schedule.tick(ctx, now + 24 * HOUR)) == 1
    job["min_free_percent"] = 0
    assert schedule.tick(ctx, now + 48 * HOUR) == []
    assert read_state(ctx)["sent"] == {}


def test_a_crashed_job_is_reported_and_retried(ctx):
    only(ctx, target="nowhere:nothing")
    now = 1_000_000.0
    assert "crashed" in schedule.tick(ctx, now)[0]
    schedule.tick(ctx, now + HOUR)
    assert read_state(ctx)["jobs"]["j"]["at"] == now + HOUR


def test_an_ask_job_never_runs_by_itself(ctx):
    only(ctx, consent="ask", ask="Run it?", target="tumbss.jobs:run_command",
         command=["touch", "ran.txt"])
    assert schedule.tick(ctx)[0].startswith("Run it?")
    assert not (ctx.root / "ran.txt").exists()
    schedule.run_now(ctx, "j")
    assert (ctx.root / "ran.txt").exists()


def test_secrets_never_reach_the_audit_log(ctx):
    fake = "ghp_" + "a1B2" * 9
    clean = redact({"cmd": f"push {fake}", "api_key": "short", "n": [f"x {fake}"]},
                   ctx.config["redact"])
    assert fake not in str(clean) and "short" not in str(clean) and "push" in clean["cmd"]


def test_failed_tests_leave_the_live_build_alone(ctx):
    assert promote.promote(ctx, tests=lambda s: (True, ""))[0]
    current = ctx.state_dir / "live" / "current"
    before = current.read_text()
    assert not promote.promote(ctx, tests=lambda s: (False, "1 failed"))[0]
    assert current.read_text() == before


def test_the_promoted_build_answers_a_real_hook_call(ctx):
    promote.promote(ctx, tests=lambda s: (True, ""))
    event = {"hook_event_name": "PreToolUse", "tool_name": "Read",
             "tool_input": {"file_path": ".env"}}
    done = subprocess.run([sys.executable, str(ctx.state_dir / "live" / "launch.py"), "hook"],
                          input=json.dumps(event), text=True, capture_output=True, check=False,
                          cwd=ctx.root, env={**os.environ, "CLAUDE_PROJECT_DIR": str(ctx.root)})
    assert done.returncode == 2 and "Blocked" in done.stderr


def test_your_own_settings_are_merged_and_promoted(ctx, tmp_path):
    source = tmp_path / "source"
    shutil.copytree(promote.PACKAGE_ROOT / "tumbss", source / "tumbss")
    shutil.copyfile(promote.PACKAGE_ROOT / "config.toml", source / "config.toml")
    own = source / "config.local.toml"
    own.write_text('[tokens]\nbig_read_bytes = 7\n[[job]]\nid = "site_up"\nurl = "https://example.com"\n')
    config = load_context(ctx.root, source).config
    assert config["tokens"]["big_read_bytes"] == 7 and config["tokens"]["long_session_bytes"] > 7
    site = next(j for j in config["job"] if j["id"] == "site_up")
    assert site["url"] == "https://example.com" and site["every_hours"] == 24
    assert len(config["job"]) == len(ctx.config["job"])
    assert promote.promote(ctx, source, tests=lambda s: (True, ""))[0]
    own.write_text('[[check]]\nid = "mine"\ntarget = "nowhere:nothing"\n')
    assert "mistake" in promote.promote(ctx, source, tests=lambda s: (True, ""))[1]

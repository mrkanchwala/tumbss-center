"""Nothing private in this repo. Fake secrets are built in pieces so this file stays clean."""

import shutil
import subprocess
import sys

import leakscan
import pytest
from conftest import ROOT


def test_the_repo_is_clean():
    assert leakscan.scan(ROOT) == []


@pytest.mark.parametrize(("kind", "text"), [
    ("AWS key", "AKIA" + "ABCD1234" * 2),
    ("GitHub token", "ghp_" + "a1B2" * 9),
    ("API key", "sk-" + "abc123XY" * 4),
    ("Google key", "AIza" + "Ab1_x" * 7),
    ("Slack token", "xoxb-" + "1234567890"),
    ("Telegram token", "123456789" + ":" + "Ab1_x" * 7),
    ("web token", "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12),
    ("private key", "-----BEGIN PRIVATE " + "KEY-----MIIE"),
    ("password in a URL", "db:/" + "/admin:hunter2@example.com"),
    ("secret value", "api_key " + "= 'correct-horse-battery'"),
    ("long hex", "0x" + "ab12" * 16),
    ("long random text", "aB3dE5gH" + "7jK9mN1p" * 4),
    ("home folder path", "/Use" + "rs/someone/project"),
    ("email address", "someone" + "@company.org"),
    ("IP address", "8.8." + "4.4"),
    ("web address", "https:/" + "/internal.company.org"),
])
def test_each_kind_of_leak_is_caught(kind, text):
    assert kind in [found for _, found in leakscan.scan_text(f"note: {text} end")]


@pytest.fixture
def repo(tmp_path):
    skip = shutil.ignore_patterns(*leakscan.SKIP_DIRS)
    return shutil.copytree(ROOT, tmp_path / "repo", ignore=skip)


@pytest.mark.parametrize("name", ["YOUR_GITHUB_USER", "YOUR_BACKUP_FOLDER", "YOUR_SITE_URL",
                                  "YOUR_PAID_COMMAND", "YOUR_OLD_NAME", "YOUR_KEY_DATES_FILE",
                                  "YOUR_DOMAIN", "YOUR_SERVER_ADDRESS",
                                  "YOUR_PACKAGE_AUDIT_COMMAND", "YOUR_REVIEW_COMMAND"])
def test_a_filled_in_placeholder_is_caught(repo, name):
    config = repo / "config.toml"
    text = config.read_text()
    assert f'"<{name}>"' in text
    config.write_text(text.replace(f'"<{name}>"', '"filled"'))
    assert any("is not a placeholder" in line for line in leakscan.scan(repo))


def test_private_terms_are_caught_without_being_printed(repo):
    term = "zeb" + "ra"
    (repo / "notes.md").write_text(f"The {term.title()}_bot runs here.\n{term}s is another word.\n")
    assert leakscan.scan(repo, [term]) == ["notes.md:1: private term #1"]


def test_a_missing_terms_file_fails_instead_of_passing(tmp_path):
    script = [sys.executable, str(ROOT / "scripts" / "leakscan.py"), "--private-terms"]
    done = subprocess.run([*script, str(tmp_path / "none.txt")], capture_output=True, check=False)
    assert done.returncode == 1


def test_your_own_settings_are_flagged_only_once_git_tracks_them(repo):
    (repo / "config.local.toml").write_text("owner = 'someone" + "@company.org'\n")
    assert leakscan.scan(repo) == []
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-f", "config.local.toml"], cwd=repo, check=True)
    assert leakscan.scan(repo) == ["config.local.toml:1: email address"]

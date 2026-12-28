"""Finds secrets, personal details and filled-in placeholders before anything is published.

  python3 scripts/leakscan.py                            the general scan (also runs in the tests)
  python3 scripts/leakscan.py --private-terms FILE       adds your own words, one per line

Run the second form before publishing. The words file must stay outside this repo: a list of
your private names is itself a leak. A missing or empty file fails the scan.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", ".tumbss", "__pycache__", ".pytest_cache", ".ruff_cache", ".venv"}
LOCAL_CONFIG = "config.local.toml"
ALLOWED_HOSTS = {"example.com"}
DOC_NETWORKS = [ipaddress.ip_network(n) for n in
                ("127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SECRETS = {
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/]",
    "AWS key": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    "GitHub token": r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})",
    "API key": r"\b(sk|pk|rk)[-_][A-Za-z0-9_-]{20,}",
    "Google key": r"\bAIza[0-9A-Za-z_-]{35}",
    "Slack token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
    "Telegram token": r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b",
    "web token": r"\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{5,}",
    "password in a URL": r"://[^/\s:@]+:[^@\s/]+@",
    "secret value": (r"""(?i)\b\w*(api_?key|secret|password|passwd|token)\w*["']?"""
                     r"""\s*[=:]\s*["'][^"'\s<]{12,}["']"""),
    "long hex": r"\b(0x)?[0-9a-fA-F]{32,}\b",
    "long random text": (r"\b(?=[A-Za-z0-9+/]*\d)(?=[A-Za-z0-9+/]*[A-Z])"
                         r"(?=[A-Za-z0-9+/]*[a-z])[A-Za-z0-9+/]{32,}\b"),
}
PERSONAL = {
    "home folder path": r"(/Users/|/home/|C:\\Users\\)[A-Za-z0-9._-]+",
    "email address": r"\b[\w.+-]+@(?!example\.com\b)[\w-]+\.[A-Za-z]{2,}\b",
}
# Settings that must hold a <YOUR_...> placeholder in the published config.
PLACEHOLDER = re.compile(r"<YOUR_[A-Z_]+>")
MUST_BE_PLACEHOLDER = {
    ("safety", "trusted_owners"), ("guards", "retired_names"), ("backup_fresh", "folder"),
    ("site_up", "url"), ("paid_refresh", "command"), ("key_age", "file"), ("dns_records", "host"),
    ("dns_records", "expected"), ("certificate", "host"), ("package_audit", "command"),
    ("monthly_review", "command"),
}


def _tracked(root: Path, path: Path) -> bool:
    done = subprocess.run(["git", "ls-files", "--error-unmatch", str(path)], cwd=root,
                          capture_output=True, check=False)
    return done.returncode == 0


def files(root: Path) -> list[Path]:
    """Everything that could be published. Your own settings file is skipped only while git
    does not track it."""
    return sorted(p for p in root.rglob("*") if p.is_file()
                  and (p.name != LOCAL_CONFIG or _tracked(root, p))
                  and not set(p.relative_to(root).parts) & SKIP_DIRS)


def _strange_addresses(line: str) -> Iterator[str]:
    for match in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", line):
        try:
            address = ipaddress.ip_address(match)
        except ValueError:
            continue
        if not any(address in network for network in DOC_NETWORKS):
            yield "IP address"
    for host in re.findall(r"https?://([\w.-]+)", line):
        if host.lower() not in ALLOWED_HOSTS:
            yield "web address"


def scan_text(text: str) -> Iterator[tuple[int, str]]:
    """(line number, kind). The matched text is never returned, so logs cannot leak it."""
    for number, line in enumerate(text.splitlines(), 1):
        for kind, pattern in {**SECRETS, **PERSONAL}.items():
            if re.search(pattern, line):
                yield number, kind
        for kind in _strange_addresses(line):
            yield number, kind


def scan_terms(text: str, terms: list[str]) -> Iterator[tuple[int, str]]:
    """Whole words, any case. Underscores and hyphens count as word breaks."""
    for number, line in enumerate(text.splitlines(), 1):
        for index, term in enumerate(terms, 1):
            if re.search(rf"(?i)(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", line):
                yield number, f"private term #{index}"


def scan_config(root: Path) -> list[str]:
    config = tomllib.loads((root / "config.toml").read_text(encoding="utf-8"))
    tables = {"safety": config["safety"], "guards": config["guards"],
              **{job["id"]: job for job in config["job"]}}
    found = []
    for table, key in sorted(MUST_BE_PLACEHOLDER):
        value = tables.get(table, {}).get(key)
        items = value if isinstance(value, list) else [value]
        if not items or not all(PLACEHOLDER.fullmatch(str(item)) for item in items):
            found.append(f"config.toml: {table}.{key} is not a placeholder")
    return found


def scan(root: Path, terms: list[str] | None = None) -> list[str]:
    terms, found = terms or [], scan_config(root)
    for path in files(root):
        name = str(path.relative_to(root))
        found += [f"file name {name}: {kind}" for _, kind in scan_terms(name, terms)]
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            found.append(f"{name}: not a text file, so it cannot be checked")
            continue
        if name == "LICENSE":  # the owner's name belongs on this one line
            text = re.sub(r"(?m)^Copyright \(c\) .*$", "", text)
        found += [f"{name}:{number}: {kind}"
                  for number, kind in [*scan_text(text), *scan_terms(text, terms)]]
    return found


def scan_history(root: Path, terms: list[str]) -> list[str]:
    """Every line and message ever committed. A file removed later is still public."""
    if not (root / ".git").exists():
        return []
    log = subprocess.run(["git", "log", "--all", "-p", "--no-ext-diff", "--format=%B"], cwd=root,
                         capture_output=True, text=True, errors="replace", check=False).stdout
    # Drop git's own "index <hash>" lines and the licence's copyright line, as in scan().
    text = "\n".join(x for x in log.splitlines()
                     if not re.match(r"index |[+-]Copyright \(c\) ", x))
    return sorted({f"git history: {kind}" for _, kind in [*scan_text(text), *scan_terms(text, terms)]})


def read_terms(path: Path) -> list[str]:
    if path.resolve().is_relative_to(ROOT):
        raise ValueError("The private terms file must be outside this repo.")
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    terms = [t.strip() for t in lines if t.strip() and not t.startswith("#")]
    if not terms:
        raise ValueError("The private terms file is missing or empty, so nothing was checked.")
    return terms


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--private-terms", type=Path)
    path = parser.parse_args().private_terms
    try:
        terms = read_terms(path) if path else []
    except ValueError as exc:
        print(exc)
        return 1
    found = scan(ROOT, terms) + scan_history(ROOT, terms)
    print("\n".join(found) or f"Clean: {len(files(ROOT))} files, {len(terms)} private terms.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())

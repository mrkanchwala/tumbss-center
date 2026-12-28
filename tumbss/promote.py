"""Only tested code goes live. Hooks run a promoted copy, never the files being edited."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

from tumbss.core import LOCAL_CONFIG, PACKAGE_ROOT, Context, load_context
from tumbss.engine import load

LAUNCHER = '''"""Runs the promoted build. Written by `promote`; do not edit."""
import runpy
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here / (here / "current").read_text().strip()))
runpy.run_module("tumbss", run_name="__main__")
'''


def build_files(source: Path) -> list[Path]:
    own = source / LOCAL_CONFIG
    return [source / "config.toml", *([own] if own.exists() else []),
            *sorted((source / "tumbss").rglob("*.py"))]


def build_id(source: Path) -> str:
    digest = hashlib.sha256()
    for path in build_files(source):
        digest.update(str(path.relative_to(source)).encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()[:12]


def run_tests(source: Path) -> tuple[bool, str]:
    done = subprocess.run([sys.executable, "-m", "pytest", "-q", str(source / "tests")],
                          cwd=source, capture_output=True, text=True, timeout=600, check=False)
    return done.returncode == 0, "\n".join((done.stdout + done.stderr).splitlines()[-15:])


def promote(ctx: Context, source: Path = PACKAGE_ROOT, tests=run_tests) -> tuple[bool, str]:
    try:
        config = load_context(ctx.root, source).config
        for entry in [*config["check"], *config["job"]]:
            load(entry["target"])
    except Exception as exc:
        return False, f"Your settings have a mistake. The live build did not change.\n{exc!r}"
    build = build_id(source)
    passed, output = tests(source)
    if not passed:
        return False, f"Tests failed. The live build did not change.\n{output}"
    if build_id(source) != build:
        return False, "Files changed while the tests ran. Try again."
    live = ctx.state_dir / "live"
    target = live / build
    shutil.rmtree(target, ignore_errors=True)
    for path in build_files(source):
        copy = target / path.relative_to(source)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, copy)
    (live / "launch.py").write_text(LAUNCHER, encoding="utf-8")
    (live / "current.tmp").write_text(build, encoding="utf-8")
    os.replace(live / "current.tmp", live / "current")
    return True, f"Build {build} is live."

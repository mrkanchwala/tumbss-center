import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

from tumbss.core import load_context  # noqa: E402


@pytest.fixture
def ctx(tmp_path):
    """The shipped config, pointed at an empty project."""
    return load_context(tmp_path, own=False)

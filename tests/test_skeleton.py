"""Guards for the repository skeleton: version sync, import hygiene, registered markers."""

import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

import yakiire

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_MARKERS = {"slow", "oracle", "git", "requires_claude"}


def test_version_matches_pyproject() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert yakiire.__version__ == project["version"]


def test_importing_the_package_loads_only_itself() -> None:
    """The hook emitter imports this package on every event, so import cost and reach matter."""
    code = (
        "import sys; before = set(sys.modules); import yakiire; "
        "extra = sorted(m for m in set(sys.modules) - before if not m.startswith('yakiire')); "
        "print(','.join(extra))"
    )
    # -S skips site-packages so only the standard library is visible; the working directory
    # (src/) supplies the package. Not -I: isolated mode would also drop the working directory.
    result = subprocess.run(
        [sys.executable, "-S", "-c", code],
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT / "src",
    )
    assert result.stdout.strip() == ""


def test_pytest_markers_are_registered(pytestconfig: pytest.Config) -> None:
    registered = {line.split(":")[0].strip() for line in pytestconfig.getini("markers")}
    assert registered >= EXPECTED_MARKERS

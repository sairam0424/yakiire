"""Tranche T7 follow-up: the story clock of two telemetry tests no longer depends on the UTC day.

`support.FixedClock()` takes the wall clock when it is built without an argument, the story of
`test_legacy_spool_replay.py` and of `test_cli_pipeline_ingest.py` puts events up to 100 minutes
before that clock, and the spool files are named by UTC date. Late in the 00:00 to 01:40 UTC window
the story therefore crossed midnight, the drain opened two files and `summary.batches == 1` became
2 (the exact span is worked out at the constants below).

This module runs the two story files in a CHILD pytest process whose `time.time` and `time.time_ns`
are shifted, before collection, to a chosen UTC wall clock (a plugin module written into `tmp_path`
and loaded with `-p`). The shift keeps ticking, so a loop that waits for a deadline still ends. A
case passes when the child exits with 0 and ran at least one passing test; the plugin also prints
the wall clock it set in the header of the child run, so a plugin that did not take effect is seen
and not mistaken for a pass. The child runs in a plain terminal and under an alarm (the timeout of
`subprocess.run` kills it), with its scratch folder under this test's own `tmp_path`.

No conftest and no guard module is imported.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[3]
STORY_TESTS: Final[tuple[str, ...]] = (
    "tests/telemetry/pipeline/test_legacy_spool_replay.py",
    "tests/telemetry/pipeline/test_cli_pipeline_ingest.py",
)
PLUGIN_NAME: Final[str] = "story_wall_clock"
HEADER_LABEL: Final[str] = "story wall clock: "
NS_PER_SECOND: Final[int] = 1_000_000_000
CHILD_TIMEOUT_SECONDS: Final[int] = 300
OUTPUT_TAIL_LINES: Final[int] = 40
# `-I` ignores PYTHONPATH, so the bootstrap puts the plugin folder (argument 1) on the path itself.
BOOTSTRAP: Final[str] = (
    "import sys; sys.path.insert(0, sys.argv[1]); import pytest; "
    "raise SystemExit(pytest.main(sys.argv[2:]))"
)
PLUGIN_SOURCE: Final[str] = '''\
"""Shift the wall clock of this process to a chosen instant before collection."""

import time
from datetime import UTC, datetime

_REAL_TIME_NS = time.time_ns
_OFFSET_NS = {target_ns} - _REAL_TIME_NS()


def _shifted_time_ns() -> int:
    return _REAL_TIME_NS() + _OFFSET_NS


def _shifted_time() -> float:
    return _shifted_time_ns() / 1_000_000_000


time.time_ns = _shifted_time_ns
time.time = _shifted_time


def pytest_report_header(config):
    now = datetime.fromtimestamp(time.time(), UTC)
    return "{header_label}" + now.strftime("%Y-%m-%dT%H:%M:%S")
'''
DROPPED_VARIABLES: Final[frozenset[str]] = frozenset(
    {"CI", "GITHUB_ACTIONS", "FORCE_COLOR", "PY_COLORS", "TERMINAL_WIDTH", "PYTEST_ADDOPTS"}
)
PLAIN_TERMINAL: Final[dict[str, str]] = {"NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "200"}
PASSED_COUNT: Final[re.Pattern[str]] = re.compile(r"(\d+) passed")

# The story of the replay file spans minutes 99 to 54 before its clock and the scenario of the
# ingest file minutes 99 to 73, so on the base a story file opens two spool files when the wall
# clock reads 00:54 to 01:38 (replay) or 01:13 to 01:38 (ingest) UTC. 01:30 is inside both.
JUST_AFTER_MIDNIGHT: Final[datetime] = datetime(2026, 12, 23, 0, 30, tzinfo=UTC)
INSIDE_CROSSING_WINDOW: Final[datetime] = datetime(2026, 12, 23, 1, 30, tzinfo=UTC)
JUST_BEFORE_MIDNIGHT: Final[datetime] = datetime(2026, 12, 22, 23, 50, tzinfo=UTC)


def _child_env() -> dict[str, str]:
    """The environment of this run, in a plain terminal (no CI, colour or width variable)."""
    kept = {k: v for k, v in os.environ.items() if k not in DROPPED_VARIABLES}
    return {**kept, **PLAIN_TERMINAL}


def _write_plugin(folder: Path, wall_clock: datetime) -> None:
    folder.mkdir(parents=True)
    target_ns = int(wall_clock.timestamp()) * NS_PER_SECOND
    source = PLUGIN_SOURCE.format(target_ns=target_ns, header_label=HEADER_LABEL)
    (folder / f"{PLUGIN_NAME}.py").write_text(source, encoding="utf-8")


def _run_story_tests(tmp_path: Path, wall_clock: datetime) -> subprocess.CompletedProcess[str]:
    plugin_dir = tmp_path / "plugin"
    _write_plugin(plugin_dir, wall_clock)
    argv = [
        sys.executable,
        "-I",
        "-c",
        BOOTSTRAP,
        str(plugin_dir),
        "-p",
        PLUGIN_NAME,
        "-p",
        "no:cacheprovider",
        "-o",
        "addopts=",
        "--strict-markers",
        f"--basetemp={tmp_path / 'child-base'}",
        *STORY_TESTS,
    ]
    try:
        return subprocess.run(
            argv,
            cwd=REPO_ROOT,
            env=_child_env(),
            capture_output=True,
            text=True,
            timeout=CHILD_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        pytest.fail(
            f"the child pytest run did not end within {CHILD_TIMEOUT_SECONDS} seconds: {error}"
        )


def _tail(text: str) -> str:
    return "\n".join(text.splitlines()[-OUTPUT_TAIL_LINES:])


def test_story_files_exist() -> None:
    for relative in STORY_TESTS:
        assert (REPO_ROOT / relative).is_file(), relative


@pytest.mark.parametrize(
    "wall_clock",
    [
        pytest.param(JUST_AFTER_MIDNIGHT, id="00-30-utc"),
        pytest.param(INSIDE_CROSSING_WINDOW, id="01-30-utc"),
        pytest.param(JUST_BEFORE_MIDNIGHT, id="23-50-utc"),
    ],
)
def test_story_files_pass_when_the_wall_clock_is_near_the_utc_day_change(
    tmp_path: Path, wall_clock: datetime
) -> None:
    done = _run_story_tests(tmp_path, wall_clock)
    header = HEADER_LABEL + wall_clock.strftime("%Y-%m-%dT%H:%M:")
    assert header in done.stdout, _tail(done.stdout + done.stderr)
    assert done.returncode == 0, _tail(done.stdout + done.stderr)
    counted = PASSED_COUNT.search(done.stdout)
    assert counted is not None, _tail(done.stdout)
    assert int(counted.group(1)) > 0, _tail(done.stdout)

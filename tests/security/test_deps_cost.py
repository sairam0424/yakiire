"""SCAN-DEP-001 reads a hostile line in time that grows with its length, not with its square.

The regular expression that finds the installers runs once over a whole line, and the deadline is
asked only between regex calls (D-S12-7), so a pattern that backtracks on a run of blanks cannot be
stopped by it: `sudo` followed by 20,000 blanks held the scan for tens of seconds, and a line of
1 MiB (the spec's own failure injection) would have run for hours. A timing taken inside this
process would hang the test run on that regression, so each shape runs in a child process that is
killed at a limit far above what a linear scan needs (well under a second on a quiet machine).
"""

import json
import subprocess
import sys
from typing import Final

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from tests.support.paths import SRC
from yakiire.security.rules.deps import dep_001

HOSTILE_CHARS: Final = 1_048_576  # one MiB, the line of the spec's failure injection
TIME_LIMIT_S: Final = 30.0
INSTALL: Final = "pip install requests"

# The child builds `prefix + unit * count + suffix`, so no argument is near the size limit of a
# command line, runs DEP-001 over it as one line and prints how many findings it gave.
PROBE: Final = (
    "import json, sys\n"
    "from yakiire.security.models import ScanOptions\n"
    "from yakiire.security.rules.deps import dep_001\n"
    "from yakiire.security.rules.view import FileView, ScanContext\n"
    "prefix, unit, count, suffix = json.loads(sys.argv[1])\n"
    "view = FileView.of('notes.md', prefix + unit * count + suffix)\n"
    "print(len(dep_001(view, ScanContext.start(ScanOptions()))))\n"
)

type Shape = tuple[str, str, int, str, int]  # prefix, unit, count, suffix, findings expected


def blanks(prefix: str, expected: int = 0, suffix: str = "") -> Shape:
    return (prefix, " ", HOSTILE_CHARS, suffix, expected)


SHAPES: Final[dict[str, Shape]] = {
    # a start of a command that is followed by a run of blanks
    "sudo-and-blanks": blanks("sudo"),
    "sudo-and-tabs": ("sudo", "\t", HOSTILE_CHARS, "", 0),
    "sudo-and-mixed-blanks": ("sudo", " \t", HOSTILE_CHARS // 2, "", 0),
    "sudo-blanks-then-an-install": blanks("sudo", 1, INSTALL),
    "sudo-blanks-then-a-longer-word": blanks("sudo", 0, "pipx install requests"),
    "prompt-and-blanks": blanks("$"),
    "separator-and-blanks": blanks(";"),
    "a-run-of-blanks-only": blanks(""),
    # an installer word that is not finished
    "python-and-dots": ("python", ".", HOSTILE_CHARS, "", 0),
    "python-and-blanks": blanks("python"),
    "python-dash-m-and-blanks": blanks("python -m"),
    "python-dash-m-pip-and-dots": ("python -m pip", ".", HOSTILE_CHARS, "", 0),
    "uv-and-blanks": blanks("uv"),
    # many starts
    "sudo-after-sudo": ("", "sudo ", HOSTILE_CHARS // 5, INSTALL, 1),
    "separators-then-an-install": ("", "& ", HOSTILE_CHARS // 2, INSTALL, 1),
}


@pytest.mark.parametrize("name", list(SHAPES))
def test_a_hostile_line_is_read_in_time_that_grows_with_its_length(name: str) -> None:
    prefix, unit, count, suffix, expected = SHAPES[name]
    try:
        result = subprocess.run(
            [sys.executable, "-c", PROBE, json.dumps([prefix, unit, count, suffix])],
            capture_output=True,
            text=True,
            cwd=SRC,
            check=False,
            timeout=TIME_LIMIT_S,
        )
    except subprocess.TimeoutExpired:
        pytest.fail(
            f"{name}: DEP-001 did not finish a line of {len(prefix + unit * count)} "
            f"characters in {TIME_LIMIT_S} s"
        )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == str(expected)


# --- the lines the installer pattern reads must stay the ones it read before it was linear ------


def found_at(text: str) -> list[int]:
    """The column of each DEP-001 finding in `text`, as one line."""
    view = make_view(text)
    return [each.col for each in dep_001(view, make_ctx())]


@pytest.mark.parametrize(
    ("text", "col"),
    [
        ("sudo pip install requests", 6),
        ("sudo\tpip install requests", 6),
        ("sudo \t \tpip install requests", 9),
        ("sudo" + " " * 50 + "pip install requests", 55),
        ("SUDO PIP INSTALL requests", 6),
        ("x; sudo npm i left-pad", 9),
        ("$ sudo   yarn add left-pad", 10),
    ],
)
def test_a_sudo_followed_by_one_or_more_blanks_starts_a_command(text: str, col: int) -> None:
    assert found_at(text) == [col]


@pytest.mark.parametrize(
    "text",
    [
        "sudopip install requests",
        "sudo",
        "sudo ",
        "sudo pipx install requests",
        "sudo\n",
        "xsudo pip install requests",
        "sudo_pip install requests",
        "sudo -u me pip install requests",
    ],
)
def test_a_sudo_that_is_not_followed_by_blanks_and_an_installer_starts_nothing(text: str) -> None:
    assert found_at(text) == []

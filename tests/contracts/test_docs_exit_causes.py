"""Each cause that the README lists for exit status 2 ends in exit status 2, and is still listed.

The exit tables of "Check a skill folder" and "Scan a skill" name what ends a run in each status.
`test_docs_claims.py` checks that the rows exist and name a usage error; it does not check the list
of causes in a row, so a cause could be dropped from the row (the bad `yakiire-lint.toml`, the
`--home` without `--record`) and the suite stayed green. Here each cause is a phrase of the row and
a real run: the phrase has to be in the row of the document, and the run has to end with the status
of the row, with nothing on standard output.
"""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import Sandbox, skill_text
from tests.contracts.test_docs_scoped import LINT, README, SCAN
from tests.contracts.test_docs_support import KIB, read_doc, section, squash
from yakiire.core.lint.config import MAX_CONFIG_BYTES

USAGE_ERROR: Final = 2
ROW: Final = re.compile(r"^\| 2 \| (.+) \|$", re.MULTILINE)
BAD_TOML: Final = "tier = \n"


@dataclass(frozen=True, slots=True)
class Cause:
    """A phrase of the exit-2 row, and the arguments of a run that has that cause."""

    phrase: str
    arguments: tuple[str, ...]


LINT_CAUSES: Final = (
    Cause("no `PATH`", ("lint", "check")),
    Cause("an empty `PATH`", ("lint", "check", "")),
    Cause("a path that does not exist", ("lint", "check", "missing")),
    Cause("starts with a hyphen", ("lint", "check", "--", "-demo")),
    Cause("no `SKILL.md` found under it", ("lint", "check", "empty")),
    Cause("an unknown tier, target or rule", ("lint", "check", "demo", "--tier", "nope")),
    Cause("an unknown tier, target or rule", ("lint", "check", "demo", "--target", "nope")),
    Cause("an unknown tier, target or rule", ("lint", "check", "demo", "--select", "NOPE-999")),
    Cause("a bad `yakiire-lint.toml`", ("lint", "check", "badtoml")),
    Cause(
        f"a bad `yakiire-lint.toml` (or one over {MAX_CONFIG_BYTES // KIB} KiB)",
        ("lint", "check", "bigtoml"),
    ),
    Cause("an `--output` that is refused", ("lint", "check", "demo", "--output", "empty")),
    Cause("`--home` without `--record`", ("lint", "check", "demo", "--home", "state")),
)
SCAN_CAUSES: Final = (
    Cause("a usage error", ("scan", "skill", "--nope")),
    Cause("a path that cannot be scanned", ("scan", "skill", "missing")),
    Cause("an empty `PATH` is one", ("scan", "skill", "")),
)


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    sandbox = Sandbox.create(tmp_path, monkeypatch)
    (sandbox.work / "empty").mkdir()
    sandbox.write(
        {
            "demo/SKILL.md": skill_text("demo"),
            "badtoml/demo/SKILL.md": skill_text("demo"),
            "badtoml/yakiire-lint.toml": BAD_TOML,
            "bigtoml/demo/SKILL.md": skill_text("demo"),
            "bigtoml/yakiire-lint.toml": "# " + "x" * MAX_CONFIG_BYTES + "\n",
        }
    )
    return sandbox


def _row(title: str) -> str:
    rows = ROW.findall(section(read_doc(README), title))
    assert len(rows) == 1, (title, rows)
    return squash(rows[0])


@pytest.mark.parametrize("cause", LINT_CAUSES, ids=lambda cause: " ".join(cause.arguments[2:]))
def test_each_cause_in_the_lint_row_of_exit_2_is_in_the_row_and_ends_in_2(
    cause: Cause, box: Sandbox
) -> None:
    assert cause.phrase in _row(LINT)
    ran = box.run(*cause.arguments)
    assert (ran.exit_code, ran.stdout) == (USAGE_ERROR, ""), ran.stderr


@pytest.mark.parametrize("cause", SCAN_CAUSES, ids=lambda cause: " ".join(cause.arguments[2:]))
def test_each_cause_in_the_scan_row_of_exit_2_is_in_the_row_and_ends_in_2(
    cause: Cause, box: Sandbox
) -> None:
    assert cause.phrase in _row(SCAN)
    assert box.run(*cause.arguments).exit_code == USAGE_ERROR


def test_the_other_paths_of_a_scan_are_still_scanned_when_one_cannot_be() -> None:
    assert "the other paths are still scanned and printed" in _row(SCAN)


def test_the_other_paths_of_a_scan_are_printed_when_one_cannot_be_scanned(box: Sandbox) -> None:
    ran = box.run("scan", "skill", "missing", "demo")
    assert ran.exit_code == USAGE_ERROR
    assert ran.stdout.splitlines()[0].startswith("skill demo  folder_hash ")
    assert "error: " in ran.stderr


def test_the_reader_of_the_row_takes_the_one_row_of_exit_2_of_a_section() -> None:
    table = "## T\n\n| 0 | fine |\n| 2 | a usage error |\n| 3 | partial |\n"
    assert ROW.findall(table) == ["a usage error"]

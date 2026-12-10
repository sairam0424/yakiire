"""Which exit status wins when a run has two causes, as the documents say it and as it runs.

The README has one sentence for each tool: for `lint`, "the status is 1, not 3" when the gate
fails and the coverage is partial, and for `scan`, "the precedence is 2, then 1, then 3, then 0".
Each test reads the order out of the sentence and then puts every combination of causes to the
real command, so a sentence that is changed, or a command whose order is changed, is a red test.
The changelog states the same orders in its own words and has to agree with the README.
"""

import itertools
import os
import re
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import Sandbox, skill_text
from tests.contracts.test_docs_scoped import CHANGELOG, LINT, README, SCAN
from tests.contracts.test_docs_support import read_doc, section, squash
from tests.support.paths import FIXTURES
from yakiire.security.models import DEFAULT_MAX_FILE_BYTES

LINT_GATE_FAILS: Final = 1
LINT_PARTIAL: Final = 3
SCAN_USAGE_ERROR: Final = 2
SCAN_BAND_REACHED: Final = 1
SCAN_INCOMPLETE: Final = 3
CLEAN: Final = 0
LINT_SENTENCE: Final = re.compile(
    r"When the gate fails and the coverage is partial, the status is (\d), not (\d)\."
)
SCAN_SENTENCE: Final = re.compile(r"The precedence is (\d), then (\d), then (\d), then (\d)\.")
CHANGELOG_LINT: Final = re.compile(r"the coverage is partial \((\d) beats (\d)\)")
CHANGELOG_SCAN: Final = re.compile(r"the precedence is (\d), (\d), (\d), (\d)\.")
BAD_FIXTURE: Final = FIXTURES / "security" / "f02-curlbash"
NO_SUCH_FOLDER: Final = "missing"


def _numbers(pattern: re.Pattern[str], text: str) -> tuple[int, ...]:
    found = pattern.search(squash(text))
    assert found is not None, f"{pattern.pattern!r} is not in the text"
    return tuple(int(group) for group in found.groups())


def _lint_pair() -> tuple[int, int]:
    winner, loser = _numbers(LINT_SENTENCE, section(read_doc(README), LINT))
    return winner, loser


def _scan_order() -> tuple[int, ...]:
    return _numbers(SCAN_SENTENCE, section(read_doc(README), SCAN))


# --- what the sentences say ---------------------------------------------------------------------


def test_the_lint_sentence_names_the_gate_as_the_winner_over_the_partial_coverage() -> None:
    assert _lint_pair() == (LINT_GATE_FAILS, LINT_PARTIAL)


def test_the_scan_sentence_orders_all_four_statuses_and_ends_with_the_clean_one() -> None:
    order = _scan_order()
    assert sorted(order) == [0, 1, 2, 3]
    assert order[-1] == CLEAN


def test_the_changelog_gives_the_same_orders_as_the_readme() -> None:
    text = read_doc(CHANGELOG)
    assert _numbers(CHANGELOG_LINT, text) == _lint_pair()
    assert _numbers(CHANGELOG_SCAN, text) == _scan_order()


# --- lint: a failing gate and a partial coverage in one run --------------------------------------


def _lint_repo(box: Sandbox, name: str, *, gate_fails: bool, partial: bool) -> str:
    """A repository `name` (a `.git` folder marks its root) with a skill, plus the causes asked
    for: a skill with no description (an error, which always blocks) and a link to a skill
    outside the repository (`SK-LAY-003`, which makes the coverage partial)."""
    files = {f"{name}/skills/good/SKILL.md": skill_text("good")}
    if gate_fails:
        files[f"{name}/skills/bad/SKILL.md"] = "---\nname: bad\n---\n# Bad\n"
    if partial:
        files["outside/leave/SKILL.md"] = skill_text("leave")
    box.write(files)
    (box.work / name / ".git").mkdir()
    if partial:
        (box.work / name / "skills" / "leave").symlink_to(
            os.path.relpath(box.work / "outside" / "leave", box.work / name / "skills")
        )
    return name


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox.create(tmp_path, monkeypatch)


def test_lint_exits_with_the_status_the_sentence_names_when_both_causes_are_there(
    box: Sandbox,
) -> None:
    winner, _ = _lint_pair()
    cases = {
        (False, False): CLEAN,
        (True, False): LINT_GATE_FAILS,
        (False, True): LINT_PARTIAL,
        (True, True): winner,
    }
    for (gate_fails, partial), expected in cases.items():
        name = f"repo-{int(gate_fails)}{int(partial)}"
        _lint_repo(box, name, gate_fails=gate_fails, partial=partial)
        ran = box.run("lint", "check", name)
        assert ran.exit_code == expected, (gate_fails, partial, ran.stdout, ran.stderr)
        assert ("SK-LAY-003" in ran.stderr) is partial


# --- scan: every combination of the three causes -------------------------------------------------

CAUSES: Final = (SCAN_USAGE_ERROR, SCAN_BAND_REACHED, SCAN_INCOMPLETE)


def _scan_arguments(box: Sandbox, causes: tuple[int, ...]) -> list[str]:
    """A path for each cause: a folder that does not exist (2), the committed folder with a
    `curl ... | bash` script (1), a folder with a file over the cap (3), or a clean folder."""
    box.write({"clean/SKILL.md": skill_text("clean"), "big/SKILL.md": skill_text("big")})
    with (box.work / "big" / "notes.txt").open("wb") as handle:
        handle.truncate(DEFAULT_MAX_FILE_BYTES + 1)
    paths = {
        SCAN_USAGE_ERROR: NO_SUCH_FOLDER,
        SCAN_BAND_REACHED: str(BAD_FIXTURE),
        SCAN_INCOMPLETE: "big",
    }
    return [paths[cause] for cause in causes] or ["clean"]


def _expected(order: tuple[int, ...], causes: tuple[int, ...]) -> int:
    """The first status of `order` that has a cause present; the clean status when none has."""
    return next((status for status in order if status in causes), CLEAN)


def _subsets() -> list[tuple[int, ...]]:
    return [
        found for size in range(len(CAUSES) + 1) for found in itertools.combinations(CAUSES, size)
    ]


@pytest.mark.parametrize(
    "causes", _subsets(), ids=lambda causes: "+".join(map(str, causes)) or "none"
)
def test_scan_exits_with_the_first_status_of_the_sentence_that_has_a_cause(
    box: Sandbox, causes: tuple[int, ...]
) -> None:
    arguments = _scan_arguments(box, causes)
    ran = box.run("scan", "skill", *arguments)
    assert ran.exit_code == _expected(_scan_order(), causes), (ran.stdout, ran.stderr)


def test_the_eight_combinations_hold_every_pair_of_causes_and_the_clean_run() -> None:
    subsets = _subsets()
    assert len(subsets) == 2 ** len(CAUSES)
    assert {pair for pair in itertools.combinations(CAUSES, 2)} <= set(subsets)
    assert () in subsets


# --- the helpers, on small cases ------------------------------------------------------------------


def test_the_first_status_of_the_order_that_has_a_cause_wins() -> None:
    assert _expected((2, 1, 3, 0), (3, 1)) == 1
    assert _expected((2, 3, 1, 0), (3, 1)) == 3
    assert _expected((2, 1, 3, 0), ()) == CLEAN


def test_a_sentence_that_is_not_in_the_text_fails_the_test() -> None:
    with pytest.raises(AssertionError, match="is not in the text"):
        _numbers(SCAN_SENTENCE, "nothing about a precedence here")

"""J3 fix round: the data module keeps its paragraph on what happens when wave B1 lands.

The independent verifier of the J3 step found (MEDIUM) that commit d32588a had deleted from the
docstring of `owner_approved_edits.py` the paragraph that begins `When wave B1 lands.`, and that no
commit body recorded the deletion. The paragraph is still true after J3, so it is restored, with
`LATE_TEST_EDITS` named beside the other two lists. What is pinned here:

- the docstring has exactly one paragraph that begins `When wave B1 lands.`, and it still makes each
  claim it made before: the three lists are not emptied by hand, they stay on `main` as the frozen
  record of what wave B1 was allowed to change, they excuse nothing of the diff once the diff base
  has moved to the merge, a later wave replaces them in a judge step that the owner approves, and
  the derivation tests stay anchored on `WAVE_A_COMMIT` and not on the diff base;
- the facts behind those claims, on the real data: each list the paragraph names is a non-empty
  mapping, the two files that hold the lists are rows of `TEST_EDITS` with the reason id of the
  judge files and on neither other list (wave 2, plan step 6 (b), changed this: they were on no
  list; the digests and row counts of `test_owner_approved_edits.py` now blame a list that is
  emptied by hand), and `WAVE_A_COMMIT` is a full commit id that `test_owner_approved_edits.py`
  defines.

The wording tests are the ones that fail on d32588a (the paragraph is missing there); the fact tests
pin behaviour that was already true and so could not be red first.
"""

import re
from collections.abc import Mapping
from typing import Final

import pytest

from tests.contracts import owner_approved_edits as approved_module
from tests.contracts import test_owner_approved_edits as derivation

LANDING: Final = "When wave B1 lands."
FULL_COMMIT_ID: Final = re.compile(r"[0-9a-f]{40}")
THE_LISTS: Final = ("TEST_EDITS", "SRC_EDITS", "LATE_TEST_EDITS")
THE_TWO_FILES: Final = (
    "tests/contracts/owner_approved_edits.py",
    "tests/contracts/test_owner_approved_edits.py",
)
CLAIMS: Final = (
    "are NOT emptied by hand",
    "stay on `main` as the frozen record of what wave B1 was allowed to change",
    "The diff base moves to the merge and no listed path differs from it",
    "the lists excuse nothing of that diff",
    "they would excuse a later edit of a listed file",
    "a later wave replaces them in a judge step that the owner approves then",
    "it edits two files that are on no list, which these guards blame",
    "tests assert that the lists are not empty",
    "The derivation tests do not change when wave B1 lands either",
    "an existing file is a file of the wave-A commit",
    "(`WAVE_A_COMMIT` in `test_owner_approved_edits.py`)",
    "not a file of the diff base",
)


def landing_paragraph() -> str:
    """The one paragraph of the docstring that begins `When wave B1 lands.`, on one line."""
    paragraphs = [" ".join(raw.split()) for raw in (approved_module.__doc__ or "").split("\n\n")]
    found = [text for text in paragraphs if text.startswith(LANDING)]
    assert len(found) == 1, f"expected one paragraph that begins {LANDING!r}, found {len(found)}"
    return found[0]


def test_the_docstring_has_one_paragraph_on_what_happens_when_wave_b1_lands() -> None:
    assert landing_paragraph().startswith(LANDING)


@pytest.mark.parametrize("claim", CLAIMS)
def test_the_paragraph_still_makes_each_claim_it_made_before(claim: str) -> None:
    assert claim in landing_paragraph()


@pytest.mark.parametrize("name", THE_LISTS)
def test_the_paragraph_names_each_of_the_three_lists(name: str) -> None:
    assert f"`{name}`" in landing_paragraph()


@pytest.mark.parametrize("name", THE_LISTS)
def test_each_list_the_paragraph_names_is_a_non_empty_mapping(name: str) -> None:
    listed = getattr(approved_module, name)
    assert isinstance(listed, Mapping)
    assert len(listed) > 0


def test_the_two_files_that_hold_the_lists_are_judge_rows_and_on_no_other_list() -> None:
    judge_rows = {
        path
        for path, reason in approved_module.TEST_EDITS.items()
        if reason.startswith(f"{derivation.JUDGE_ID}: ")
    }
    assert set(THE_TWO_FILES) <= set(derivation.JUDGE_FILES)
    assert [path for path in THE_TWO_FILES if path not in judge_rows] == []
    on_another_list = set(approved_module.SRC_EDITS) | set(approved_module.LATE_TEST_EDITS)
    assert [path for path in THE_TWO_FILES if path in on_another_list] == []


def test_the_derivation_is_anchored_on_a_full_commit_of_wave_a_and_not_on_the_diff_base() -> None:
    assert FULL_COMMIT_ID.fullmatch(derivation.WAVE_A_COMMIT)

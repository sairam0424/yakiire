"""Two numbers the lint code cuts at, written out as numbers.

The tests of the workflow rules and of the engine build their input from the constants
(`MAX_FOUND_NUMBERS + 1` items, `MAX_ERROR_CHARS * 2` characters), so a constant that was changed
would move the code and its test together and no test would turn red. These cases use the number
itself: a numbering finding lists at most 50 step numbers, and the text of an internal error is
cut to 200 characters.
"""

from collections.abc import Iterable
from typing import Final

from tests.core.lint.helpers import context, parsed, rule
from tests.core.lint.workflow_helpers import lines, run_wf
from yakiire.core.lint.engine import lint_skill
from yakiire.core.lint.models import Finding, LintContext, SkillCheck, SkillFacts
from yakiire.core.lint.rules.workflow_steps import MAX_FOUND_NUMBERS
from yakiire.core.lint.runner import MAX_ERROR_CHARS

LISTED_NUMBERS: Final = 50
ERROR_TEXT_CHARS: Final = 200


def _numbering(count: int) -> Finding:
    """The numbering finding of a list of `count` items numbered 2, 3, 4, ..."""
    body = lines(*(f"{number}. Check it." for number in range(2, count + 2)))
    (found,) = [
        item for item in run_wf(body, "SK-WF-001").findings if item.data["reason"] == "numbering"
    ]
    return found


def test_the_two_numbers_are_the_ones_of_the_spec() -> None:
    assert MAX_FOUND_NUMBERS == LISTED_NUMBERS
    assert MAX_ERROR_CHARS == ERROR_TEXT_CHARS


def test_a_list_of_fifty_items_is_shown_whole() -> None:
    found = _numbering(50)
    assert dict(found.data) == {"reason": "numbering", "found": tuple(range(2, 52))}
    assert found.message.startswith("the steps are numbered 2, 3, 4, 5, 6,")
    assert found.message.endswith(" 49, 50, 51; they must be numbered 1 to 50")


def test_a_list_of_fifty_one_items_shows_the_first_fifty_and_the_count() -> None:
    found = _numbering(51)
    assert dict(found.data) == {
        "reason": "numbering",
        "found": tuple(range(2, 52)),
        "count": 51,
    }
    assert found.message.startswith("the steps are numbered 2, 3, 4, 5, 6,")
    assert found.message.endswith(" 49, 50, 51, ...; they must be numbered 1 to 51")


def _raising(message: str) -> SkillCheck:
    def check(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
        raise ValueError(message)

    return check


def _error_text(message: str) -> str:
    failing = rule("SK-TST-001", check=_raising(message))
    result = lint_skill(parsed(), context(failing), display="demo")
    (error,) = result.internal_errors
    return error.exception


def test_the_text_of_an_internal_error_is_cut_to_two_hundred_characters() -> None:
    text = _error_text("x" * 1000)
    assert text == "ValueError: " + "x" * 188
    assert len(text) == 200


def test_a_text_of_exactly_two_hundred_characters_is_not_cut() -> None:
    text = _error_text("x" * 188)
    assert text == "ValueError: " + "x" * 188
    assert _error_text("x" * 189) == text

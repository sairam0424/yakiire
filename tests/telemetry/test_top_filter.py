"""The pure part of `top --only`: which rows are kept, what is counted, what is said."""

import pytest
import typer

from yakiire.telemetry import top_filter
from yakiire.telemetry.derive import SkillUsage

ORIGINS = {"alpha": "yours", "beta": "yours", "gamma": "live"}


def row(name: str, *, user: int = 0, agent: int = 0, attempts: int = 0) -> SkillUsage:
    return SkillUsage(name, user + agent, agent, user, attempts, 1 if user + agent else 0)


@pytest.mark.parametrize(
    ("item", "kept", "counted"),
    [
        (row("alpha", user=2), True, 0),
        (row("alpha", user=1, agent=1), False, 0),
        (row("alpha", user=1, attempts=1), False, 0),
        (row("alpha", attempts=1), False, 0),
        (row("alpha", agent=3), False, 0),
        (row("alpha"), False, 0),
        (row("loop", user=2), False, 1),
        (row("loop", user=1, agent=1), False, 0),
        (row("loop"), False, 0),
    ],
)
def test_typed_not_chosen_truth_table(item: SkillUsage, kept: bool, counted: int) -> None:
    rows, unlisted = top_filter.keep([item], top_filter.TYPED_NOT_CHOSEN, ORIGINS)
    assert (rows == [item]) is kept and unlisted == counted


def test_keep_without_only_returns_the_same_list_and_zero() -> None:
    rows = [row("alpha", user=1), row("loop", agent=1)]
    for origins in (ORIGINS, None):
        kept, unlisted = top_filter.keep(rows, None, origins)
        assert kept is rows and unlisted == 0


def test_keep_returns_a_new_list_keeps_order_and_does_not_mutate() -> None:
    rows = [row("beta", user=3), row("loop", user=2), row("alpha", user=1)]
    before = list(rows)
    kept, _ = top_filter.keep(rows, top_filter.TYPED_NOT_CHOSEN, ORIGINS)
    assert rows == before and kept is not rows
    assert [item.skill for item in kept] == ["beta", "alpha"]


def test_keep_and_json_head_refuse_unknown_values_and_missing_origins() -> None:
    rows = [row("alpha", user=1)]
    with pytest.raises(ValueError, match="typed-not-chosen"):
        top_filter.keep(rows, "never-chosen", ORIGINS)
    with pytest.raises(ValueError, match="origins"):
        top_filter.keep(rows, top_filter.TYPED_NOT_CHOSEN, None)
    with pytest.raises(ValueError, match="typed-not-chosen"):
        top_filter.json_head("never-chosen", 0)


def test_unlisted_counts_only_origin_less_rows_that_would_match() -> None:
    rows = [
        row("loop", user=2),  # would match, no origin: counted
        row("other", user=1, agent=1),  # chosen: not a candidate
        row("third", user=1, attempts=1),  # attempted: not a candidate
        row("alpha", user=4),  # has an origin: kept, not counted
        row("zero"),  # a zero row is never a candidate
    ]
    kept, unlisted = top_filter.keep(rows, top_filter.TYPED_NOT_CHOSEN, ORIGINS)
    assert [item.skill for item in kept] == ["alpha"] and unlisted == 1


def test_check_messages_are_exact_and_the_value_is_never_echoed() -> None:
    top_filter.check(None, False)
    top_filter.check(top_filter.TYPED_NOT_CHOSEN, True)
    with pytest.raises(typer.BadParameter) as unknown:
        top_filter.check("never-chosen", True)
    assert unknown.value.message == "--only must be one of: typed-not-chosen"
    with pytest.raises(typer.BadParameter) as needs_all:
        top_filter.check(top_filter.TYPED_NOT_CHOSEN, False)
    assert needs_all.value.message == "--only needs --all: it filters the skills that --all finds"
    with pytest.raises(typer.BadParameter) as first:  # the value is checked before --all
        top_filter.check("bad\x1b[31m", False)
    assert first.value.message == "--only must be one of: typed-not-chosen"
    assert "\x1b" not in first.value.message


def test_footer_lines_are_exact() -> None:
    shown = (
        "(typed in the last 28 days, not chosen or attempted by the model; typing takes the "
        "choice from the model, so this alone does not show a weak description, and skills "
        "you are meant to run yourself are listed too; counts of two or three say little: a "
        "lead, not a verdict)"
    )
    none = "(no skill found on disk matches --only typed-not-chosen in the last 28 days)"
    unlisted = (
        "(not listed because they are not among the skills found: 2 typed name(s) the model did "
        "not choose, such as built-in or plugin commands, switched-off skills, project skills "
        "without --skills-dir)"
    )
    assert top_filter.footer_lines(True, 0, "28 days") == [shown]
    assert top_filter.footer_lines(True, 2, "28 days") == [shown, unlisted]
    assert top_filter.footer_lines(False, 0, "28 days") == [none]
    assert top_filter.footer_lines(False, 2, "28 days") == [none, unlisted]
    assert top_filter.footer_lines(True, 0, "1 day")[0].startswith("(typed in the last 1 day,")


def test_help_and_footer_avoid_the_words_the_tool_does_not_claim() -> None:
    lines = [top_filter.HELP, *top_filter.footer_lines(True, 3, "1 day")]
    lines += top_filter.footer_lines(False, 3, "1 day")
    for text in lines:
        assert "never" not in text.lower() and "experimental" not in text.lower()


def test_json_head_is_empty_without_only_and_has_two_keys_in_order_with_it() -> None:
    assert top_filter.json_head(None, 0) == {}
    head = top_filter.json_head(top_filter.TYPED_NOT_CHOSEN, 2)
    assert list(head) == ["only", "only_without_origin"] and head["only_without_origin"] == 2


def test_the_only_known_value_is_typed_not_chosen() -> None:
    assert top_filter.ONLY_VALUES == ("typed-not-chosen",)

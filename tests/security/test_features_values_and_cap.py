"""Two things of the features that the other tests leave open: the value type of what
`build_features` is given, and the line at which the reader of install lines stops.

`FeatureInputs` holds mappings and sequences, so it is compared by identity (like the other models
that hold a mapping); it is frozen and has no `__dict__`. The reader of a file stops asking the
deadline, and stops reading, at the line that brings the dependencies to `MAX_DEPENDENCIES`: the
clock counts the checks, so a reader that went on one line (or to the end of the file) would spend
more of the budget than the lines up to the cap need.
"""

import dataclasses

import pytest

from tests.security.rule_helpers import StepClock, make_ctx, make_view
from yakiire.security.classify import FileClass
from yakiire.security.features import FeatureInputs, collect_file_facts
from yakiire.security.rules.deps import MAX_DEPENDENCIES
from yakiire.security.text import DeadlineExpired

PAGE = FileClass("text", "instruction", False, None)
EXTRA_LINES = 1000


def _inputs() -> FeatureInputs:
    return FeatureInputs({"SKILL.md": PAGE}, (), ())


def test_the_inputs_of_the_features_are_frozen_and_have_no_dictionary() -> None:
    inputs = _inputs()
    attribute = "files"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(inputs, attribute, ())
    assert not hasattr(inputs, "__dict__")


def test_the_inputs_of_the_features_are_compared_by_identity() -> None:
    inputs = _inputs()
    assert inputs == inputs
    assert inputs != _inputs()
    assert hash(inputs) == hash(inputs)
    assert hash(inputs) != hash(_inputs())


def _install_lines(count: int) -> str:
    return "".join(f"pip install package{number}\n" for number in range(count))


def test_the_reader_stops_at_the_line_that_brings_the_dependencies_to_the_cap() -> None:
    """Measure the clock reads of exactly `MAX_DEPENDENCIES` install lines, then give the same
    lines and a thousand more a budget of exactly those reads: only a reader that stops at the
    cap, not one line after it and not at the end of the file, finishes."""
    counting = StepClock(0.0)
    first = collect_file_facts(
        make_view(_install_lines(MAX_DEPENDENCIES), "notes.md"), make_ctx(clock=counting)
    )
    assert len(first.dependencies) == MAX_DEPENDENCIES
    tight = make_ctx(clock=StepClock(1.0), budget_s=counting.reads - 0.5)
    text = _install_lines(MAX_DEPENDENCIES) + "plain text\n" * EXTRA_LINES
    facts = collect_file_facts(make_view(text, "notes.md"), tight)
    assert facts.dependencies == first.dependencies


def test_one_check_less_than_the_lines_to_the_cap_need_expires() -> None:
    """The measure above is tight: a budget of one check less runs out before the cap."""
    counting = StepClock(0.0)
    text = _install_lines(MAX_DEPENDENCIES)
    collect_file_facts(make_view(text, "notes.md"), make_ctx(clock=counting))
    short = make_ctx(clock=StepClock(1.0), budget_s=counting.reads - 1.5)
    with pytest.raises(DeadlineExpired):
        collect_file_facts(make_view(text, "notes.md"), short)

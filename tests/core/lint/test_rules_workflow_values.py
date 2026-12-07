"""The values of the workflow reading are frozen, slotted and compare by what they hold, and a few
inputs that the other tests do not reach: the character that stands for a lone carriage return, and
a heading of two lines (S01 5.5).

The step reading is cached and shared between the four rules of a run, so a value that one rule
could change would change what the next one reads: every value is a frozen, slotted dataclass.
"""

from dataclasses import FrozenInstanceError, fields

import pytest

from tests.core.lint.workflow_helpers import first_step, lines, rows, steps_of
from yakiire.core.lint.rules.workflow_steps import (
    NumberRun,
    Part,
    Step,
    StepExtraction,
    TableState,
    _Heading,
    _RawList,
    error_table_state,
    extract_steps,
)

type Value = Part | Step | NumberRun | StepExtraction | TableState | _Heading | _RawList

HEADER = "| Failure | Fix |\n|---|---|\n"
STEP = Step(1, "list", 1, 5, 6, (Part("text", "a"),))
VALUES: dict[str, Value] = {
    "Part": Part("fence", "x", "bash"),
    "Step": STEP,
    "NumberRun": NumberRun(5, (1, 2)),
    "StepExtraction": StepExtraction((STEP,), (NumberRun(5, (1,)),)),
    "TableState": TableState("ok", 3, 2, 2),
    "_Heading": _Heading(0, 2, "Step 1", 4, 5, 9),
    "_RawList": _RawList(((1, 3), (4, 6)), "Install"),
}


@pytest.mark.parametrize("name", list(VALUES))
def test_a_value_cannot_be_changed(name: str) -> None:
    value = VALUES[name]
    for field in fields(value):
        with pytest.raises(FrozenInstanceError):
            setattr(value, field.name, getattr(value, field.name))


@pytest.mark.parametrize("name", list(VALUES))
def test_a_value_is_slotted_so_it_has_no_dict(name: str) -> None:
    value = VALUES[name]
    assert isinstance(type(value).__slots__, tuple)
    assert not hasattr(value, "__dict__")


TWINS: dict[str, Value] = {
    "Part": Part("fence", "x", "bash"),
    "Step": Step(1, "list", 1, 5, 6, (Part("text", "a"),)),
    "NumberRun": NumberRun(5, (1, 2)),
    "StepExtraction": StepExtraction((STEP,), (NumberRun(5, (1,)),)),
    "TableState": TableState("ok", 3, 2, 2),
    "_Heading": _Heading(0, 2, "Step 1", 4, 5, 9),
    "_RawList": _RawList(((1, 3), (4, 6)), "Install"),
}


@pytest.mark.parametrize("name", list(VALUES))
def test_a_value_compares_and_hashes_by_what_it_holds(name: str) -> None:
    assert VALUES[name] == TWINS[name]
    assert hash(VALUES[name]) == hash(TWINS[name])


def test_a_part_has_no_text_and_no_language_unless_it_is_given_one() -> None:
    assert (Part("break").text, Part("break").lang) == ("", "")
    assert Part("code", "x").lang == ""


def test_the_reading_of_a_body_is_the_same_object_the_second_time() -> None:
    body = "1. a\n2. b\n"
    assert steps_of(body, 3) is steps_of(body, 3)
    assert steps_of(body, 3) is not steps_of(body, 4)
    table = f"## Troubleshooting\n\n{HEADER}{rows([('a', 'Fix the url')])}"
    assert error_table_state(table, 1) is error_table_state(table, 1)


CACHED_BODIES = 8


def test_the_reading_is_cached_for_a_few_bodies_not_for_all() -> None:
    assert extract_steps.cache_info().maxsize == CACHED_BODIES
    assert error_table_state.cache_info().maxsize == CACHED_BODIES


# --- a lone carriage return ---------------------------------------------------------------------


def _text_of(body: str) -> str:
    return "".join(part.text for part in first_step(body).parts if part.kind == "text")


def test_a_lone_carriage_return_inside_a_line_is_read_as_one_space() -> None:
    assert _text_of("1. Run\rthe tool\n2. b\n") == "Run the tool"
    assert _text_of("1. Run\r\rthe tool\n2. b\n") == "Run  the tool"


def test_a_carriage_return_at_the_end_of_a_line_leaves_the_line_as_it_is() -> None:
    assert _text_of("1. Run it\r\n2. b\r\n") == "Run it"
    assert [step.line for step in steps_of("1. a\r\n2. b\r\n3. c\r\n").steps] == [1, 2, 3]


# --- a heading of two lines ---------------------------------------------------------------------


def test_a_heading_of_two_lines_is_read_with_a_space_where_the_line_ends() -> None:
    table = HEADER + rows([("a", "Fix the url"), ("b", "Read the log")])
    assert error_table_state(f"Error\nrecovery\n-----\n\n{table}", 1).kind == "ok"
    assert error_table_state(f"Error\nrecovery\n=====\n\n{table}", 1).kind == "ok"
    assert error_table_state(f"Error  \nrecovery\n-----\n\n{table}", 1).kind == "ok"
    assert error_table_state(f"Errorrecovery\n-----\n\n{table}", 1).kind == "no_section"


def test_a_step_heading_of_two_lines_is_one_heading_with_its_number() -> None:
    body = lines("Step", "1", "======", "text", "", "Step", "2", "======", "more")
    found = steps_of(body)
    assert [(step.number, step.line) for step in found.steps] == [(1, 1), (2, 6)]

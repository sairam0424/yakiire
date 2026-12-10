"""The in-process event sink: a name validator, a Protocol and a sink that drops everything."""

import pytest

from tests.support.sinks import RecordingSink
from yakiire.core.events import (
    EVENT_NAME_RE,
    NULL_SINK,
    EventSink,
    NullSink,
    validate_event_name,
)


@pytest.mark.parametrize(
    "name",
    [
        "lint.report.ready",
        "lint.gate.failed",
        "security.scan.finished",
        "a.b",
        "a1.b_2.c3",
    ],
)
def test_a_lowercase_dotted_name_with_two_or_more_segments_is_accepted(name: str) -> None:
    assert validate_event_name(name) == name
    assert EVENT_NAME_RE.fullmatch(name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "lint",  # one segment
        "Lint.report",  # upper case
        "lint.Report",
        "lint..x",  # empty segment
        ".lint.x",
        "lint.x.",
        " lint.x",
        "lint.x ",
        "lint.x\n",  # `$` alone would let a trailing newline through
        "lint.1x",  # a segment starts with a letter
        "lint.x-y",
        "lint.é",  # ASCII only
        "lint.x y",
    ],
)
def test_anything_else_is_refused(name: str) -> None:
    with pytest.raises(ValueError):
        validate_event_name(name)


def test_the_null_sink_takes_a_valid_event_without_complaint() -> None:
    NullSink().emit("lint.report.ready", {"skills": 3})
    NULL_SINK.emit("lint.gate.failed", {})


def test_the_null_sink_still_refuses_a_bad_name() -> None:
    """A typo in an event name must fail in tests even when nobody listens."""
    with pytest.raises(ValueError):
        NULL_SINK.emit("lint", {})


def test_the_shared_null_sink_is_a_null_sink_and_an_event_sink() -> None:
    assert isinstance(NULL_SINK, NullSink)
    assert isinstance(NULL_SINK, EventSink)


def test_the_recording_test_helper_satisfies_the_protocol() -> None:
    sink: EventSink = RecordingSink()
    sink.emit("lint.report.ready", {"errors": 0})
    assert isinstance(sink, EventSink)


def test_an_object_without_emit_is_not_a_sink() -> None:
    assert not isinstance(object(), EventSink)

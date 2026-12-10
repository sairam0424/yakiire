"""A minimal in-process event sink, so a context can say where events go (EVENTS.md section 1).

No durable outbox and no subscribers: a command hands events to whatever sink it was given, and
the default sink drops them. Names are lowercase and dotted with at least two segments
(`lint.report.ready`); payloads carry ids, hashes, enums and counts, never file contents.
Standard library only.
"""

import re
from collections.abc import Mapping
from typing import Protocol, runtime_checkable

EVENT_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


def validate_event_name(name: str) -> str:
    """`name` itself if it is a valid event name; ValueError otherwise."""
    # fullmatch, not match: `$` would also accept a name followed by a newline.
    if EVENT_NAME_RE.fullmatch(name) is None:
        raise ValueError(f"not a valid event name: {name!r}")
    return name


@runtime_checkable
class EventSink(Protocol):
    """Anything that can take an event."""

    def emit(self, name: str, payload: Mapping[str, object]) -> None: ...


class NullSink:
    """Checks the name, then drops the event; so a typo in a name fails even with no listener."""

    def emit(self, name: str, payload: Mapping[str, object]) -> None:
        validate_event_name(name)


NULL_SINK: EventSink = NullSink()

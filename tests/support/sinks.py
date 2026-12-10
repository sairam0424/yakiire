"""An event sink that remembers what it was given, for tests of what a command announces."""

from collections.abc import Mapping
from dataclasses import dataclass

from yakiire.core.events import validate_event_name


@dataclass(frozen=True, slots=True)
class RecordedEvent:
    name: str
    payload: Mapping[str, object]


class RecordingSink:
    """An `EventSink` that keeps every event, in order. The name is validated like the real
    sinks do; the payload is copied, so a caller changing its mapping later changes nothing."""

    def __init__(self) -> None:
        self._events: tuple[RecordedEvent, ...] = ()

    @property
    def events(self) -> tuple[RecordedEvent, ...]:
        return self._events

    def names(self) -> tuple[str, ...]:
        return tuple(event.name for event in self._events)

    def emit(self, name: str, payload: Mapping[str, object]) -> None:
        recorded = RecordedEvent(validate_event_name(name), dict(payload))
        self._events = (*self._events, recorded)

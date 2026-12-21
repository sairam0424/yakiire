"""CT-10: the name an install event travels under on the bus.

The `ins_event` outbox (events.py) stores a short kind such as `item_installed`; telemetry and the
bus address the same event as `install.item_installed`. This module is the one place that knows
the mapping, so a producer and a consumer cannot drift apart. It is total over `EVENT_KINDS`
(every kind has a bus name) and injective (no two kinds share a bus name), and any other text is a
`ValueError` whose message never echoes what was passed in (the text may come from a hostile row).

Pure: no I/O and no state beyond two read-only tables built at import.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from yakiire.install.events import EVENT_KINDS, EventKind

BUS_PREFIX: Final = "install."

BUS_NAMES: Final[Mapping[EventKind, str]] = MappingProxyType(
    {kind: f"{BUS_PREFIX}{kind}" for kind in EVENT_KINDS}
)

_NAME_OF_KIND: Final[Mapping[str, str]] = MappingProxyType(
    {str(kind): name for kind, name in BUS_NAMES.items()}
)
_KIND_OF_NAME: Final[Mapping[str, EventKind]] = MappingProxyType(
    {name: kind for kind, name in BUS_NAMES.items()}
)

_UNKNOWN_KIND: Final = "not an install event kind"
_UNKNOWN_NAME: Final = "not an install bus event name"


def bus_name(kind: str) -> str:
    """The bus name of the event kind `kind`; `ValueError` for any text that is not a kind."""
    try:
        return _NAME_OF_KIND[kind]
    except (KeyError, TypeError):
        raise ValueError(_UNKNOWN_KIND) from None


def kind_of(name: str) -> EventKind:
    """The event kind behind the bus name `name`; `ValueError` for any text that is no bus name."""
    try:
        return _KIND_OF_NAME[name]
    except (KeyError, TypeError):
        raise ValueError(_UNKNOWN_NAME) from None

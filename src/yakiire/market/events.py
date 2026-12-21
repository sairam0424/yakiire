"""The event outbox of the marketplace: rows of `mk_events` and one cursor per consumer (S02 4.5).

Producers (`sync` and the gates) call `emit` inside the transaction that causes the event, so a
rollback of that transaction removes the event with the rows it describes. Consumers call
`read_events` with their own name and `ack` the last event they handled; the cursor of a consumer
lives in `mk_event_cursors` and nothing else moves it.

- The six event names and the exact key set of each payload are fixed (`PAYLOAD_KEYS`). A payload
  holds ids, hashes, versions and counts only: every value is an integer (a bool is not one), None,
  or a short token of `[A-Za-z0-9._+:-]` (1 to 128 characters), so no path, user id or free text
  can enter the outbox. The text of an error names the event and the key, never a value.
- `payload_json` is canonical (sorted keys, no spaces), so one payload has one text.
- `read_events` returns the events after the cursor of the consumer (the whole stream while the
  consumer has no cursor row), oldest first by event id text, optionally only some names. It does
  not move the cursor; `ack` does, forward only, and creates the row on the first call. An id that
  is not older than the cursor moves it, an older or equal one changes nothing, and an id that is
  not an event is refused. No consumer is created ahead of its first `ack` (OD-W2-39 A: no
  `security` cursor exists in wave 2).
- Nothing here commits (contract C6): the caller's transaction owns every write. The module is
  pure: the id source and the clock are injected and the connection is open (contract C2).

PROPOSALS where the spec is silent: an integer payload value must stay within +-(2**53 - 1) so any
JSON reader sees the same number; a name filter that is not one of the six names is refused, so a
typo cannot silently read nothing; the payload of a stored row is checked for shape (a flat object
of the three value kinds) but not against `PAYLOAD_KEYS`, so a reader of today still reads an
event name that a later version adds.
"""

import json
import re
import sqlite3
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Final

from yakiire.core.canonical_json import canonical_json
from yakiire.market.errors import MarketError
from yakiire.market.index import TIMESTAMP_FORMAT

__all__ = [
    "CONSUMER_CATALOG",
    "CONSUMER_COST",
    "CONSUMER_GATEWAY",
    "CONSUMER_PAGES",
    "CONSUMER_VERSIONS",
    "EVENT_AREA_CHANGED",
    "EVENT_GATE_EVALUATED",
    "EVENT_INTEGRITY",
    "EVENT_RELEASE_PUBLISHED",
    "EVENT_TIER_CHANGED",
    "EVENT_VERSION_PUBLISHED",
    "MAX_INT_VALUE",
    "PAYLOAD_KEYS",
    "EventError",
    "StoredEvent",
    "ack",
    "emit",
    "read_events",
]

EVENT_RELEASE_PUBLISHED: Final = "market.release.published"
EVENT_VERSION_PUBLISHED: Final = "market.plugin.version_published"
EVENT_TIER_CHANGED: Final = "market.tier.changed"
EVENT_AREA_CHANGED: Final = "market.area.changed"
EVENT_GATE_EVALUATED: Final = "market.gate.evaluated"
EVENT_INTEGRITY: Final = "market.integrity.violation"

CONSUMER_CATALOG: Final = "catalog"
CONSUMER_VERSIONS: Final = "versions"
CONSUMER_COST: Final = "cost"
CONSUMER_PAGES: Final = "pages"
CONSUMER_GATEWAY: Final = "gateway"

PAYLOAD_KEYS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        EVENT_RELEASE_PUBLISHED: ("release_id", "source_commit", "index_sha256", "plugin_count"),
        EVENT_VERSION_PUBLISHED: ("plugin", "version", "content_hash", "tier", "tag"),
        EVENT_TIER_CHANGED: ("plugin", "from_tier", "to_tier", "kind", "evidence_sha256"),
        EVENT_AREA_CHANGED: ("area", "reviewers_count"),
        EVENT_GATE_EVALUATED: ("plugin", "target_tier", "outcome", "evidence_sha256"),
        EVENT_INTEGRITY: ("plugin", "version", "expected_hash", "observed_hash"),
    }
)

MAX_INT_VALUE: Final = 2**53 - 1

_MK_VALUE_TOKEN: Final = re.compile(r"[A-Za-z0-9._+:-]{1,128}")
_MK_CONSUMER_NAME: Final = re.compile(r"[a-z][a-z0-9_]{0,31}")
_MK_TIME_TEXT: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

_INSERT_EVENT: Final = (
    "INSERT INTO mk_events (event_id, name, created_at, payload_json) VALUES (?, ?, ?, ?)"
)
_SELECT_EVENTS: Final = (
    "SELECT event_id, name, created_at, payload_json FROM mk_events WHERE event_id > "
    "COALESCE((SELECT last_event_id FROM mk_event_cursors WHERE consumer = ?), '')"
)
_EVENT_EXISTS: Final = "SELECT 1 FROM mk_events WHERE event_id = ?"
# One statement, so the cursor never moves back even when two writers race: the conflict branch
# only runs when the new id is greater than the stored one.
_MOVE_CURSOR: Final = (
    "INSERT INTO mk_event_cursors (consumer, last_event_id, updated_at) VALUES (?, ?, ?) "
    "ON CONFLICT (consumer) DO UPDATE SET last_event_id = excluded.last_event_id, "
    "updated_at = excluded.updated_at "
    "WHERE excluded.last_event_id > mk_event_cursors.last_event_id"
)


class EventError(MarketError):
    """An event, a payload, a consumer name or an acknowledgement is not valid."""


@dataclass(frozen=True, slots=True)
class StoredEvent:
    """One row of `mk_events`, its payload read back as a read-only mapping."""

    event_id: str
    name: str
    created_at: str
    payload: Mapping[str, str | int | None]


def _check_value(name: str, key: str, value: object) -> None:
    if value is None:
        return
    if isinstance(value, bool):
        raise EventError(f"payload key {key} of {name} is a bool, not a value of the outbox")
    if isinstance(value, int):
        if abs(value) > MAX_INT_VALUE:
            raise EventError(f"payload key {key} of {name} is an integer out of range")
        return
    if isinstance(value, str) and _MK_VALUE_TOKEN.fullmatch(value) is not None:
        return
    raise EventError(
        f"payload key {key} of {name} must be an integer, None or a token of 1 to 128 "
        "letters, digits and . _ + : -"
    )


def _check_payload(name: str, payload: Mapping[str, str | int | None]) -> None:
    keys = PAYLOAD_KEYS.get(name)
    if keys is None:
        raise EventError("unknown event name")
    missing = [key for key in keys if key not in payload]
    if missing:
        raise EventError(f"the payload of {name} lacks key {', '.join(missing)}")
    if len(payload) != len(keys):
        raise EventError(f"the payload of {name} has a key outside its fixed set")
    for key in keys:
        _check_value(name, key, payload[key])


def _check_time(now: str) -> str:
    if _MK_TIME_TEXT.fullmatch(now) is None:
        raise EventError("the time of an event is written YYYY-MM-DDTHH:MM:SSZ")
    try:
        datetime.strptime(now, TIMESTAMP_FORMAT)
    except ValueError:
        raise EventError("the time of an event is not a real instant") from None
    return now


def _check_consumer(consumer: str) -> str:
    if _MK_CONSUMER_NAME.fullmatch(consumer) is None:
        raise EventError(
            "a consumer name is a lowercase letter and up to 31 lowercase letters, digits or _"
        )
    return consumer


def _check_event_id(event_id: object, what: str) -> str:
    if not isinstance(event_id, str) or not event_id:
        raise EventError(f"{what} must be a non-empty text")
    return event_id


def _check_names(names: Collection[str] | None) -> tuple[str, ...] | None:
    if names is None:
        return None
    if isinstance(names, str):
        raise EventError("the event names to read are a collection of names, not one text")
    unknown = [name for name in names if name not in PAYLOAD_KEYS]
    if unknown:
        raise EventError("a name filter holds a name that is not an event name")
    return tuple(sorted(set(names)))


def emit(
    conn: sqlite3.Connection,
    name: str,
    payload: Mapping[str, str | int | None],
    *,
    new_id: Callable[[], str],
    now: str,
) -> str:
    """Write one event in the caller's transaction and return its id; never commits.

    The name, the payload and the time are checked before the id source is called, so a refused
    event consumes no id.
    """
    _check_payload(name, payload)
    created_at = _check_time(now)
    event_id = _check_event_id(new_id(), "the id source of an event")
    body = canonical_json({key: payload[key] for key in PAYLOAD_KEYS[name]}).decode("utf-8")
    try:
        conn.execute(_INSERT_EVENT, (event_id, name, created_at, body))
    except sqlite3.IntegrityError as exc:
        raise EventError("an event with this id already exists") from exc
    return event_id


def _load_payload(body: object) -> Mapping[str, str | int | None]:
    try:
        value = json.loads(str(body))
    except ValueError:
        raise EventError("a stored event has a payload that is not JSON") from None
    if not isinstance(value, dict):
        raise EventError("a stored event has a payload that is not an object")
    flat: dict[str, str | int | None] = {}
    for key, item in value.items():
        is_value = item is None or (isinstance(item, str | int) and not isinstance(item, bool))
        if not is_value:
            raise EventError("a stored event has a payload that is not flat")
        flat[key] = item
    return MappingProxyType(flat)


def read_events(
    conn: sqlite3.Connection,
    consumer: str,
    *,
    limit: int = 100,
    names: Collection[str] | None = None,
) -> tuple[StoredEvent, ...]:
    """The events after the cursor of `consumer`, oldest first, at most `limit` of them.

    A consumer without a cursor row reads from the start of the stream. `names` keeps only those
    events; an empty collection keeps none. The cursor is not moved: `ack` does that.
    """
    _check_consumer(consumer)
    if isinstance(limit, bool) or limit < 1:
        raise EventError("the number of events to read is a positive integer")
    wanted = _check_names(names)
    if wanted is not None and not wanted:
        return ()
    sql = _SELECT_EVENTS
    args: list[str | int] = [consumer]
    if wanted is not None:
        sql += f" AND name IN ({', '.join('?' * len(wanted))})"
        args.extend(wanted)
    sql += " ORDER BY event_id LIMIT ?"
    args.append(limit)
    rows = conn.execute(sql, args).fetchall()
    return tuple(
        StoredEvent(
            event_id=str(row[0]),
            name=str(row[1]),
            created_at=str(row[2]),
            payload=_load_payload(row[3]),
        )
        for row in rows
    )


def ack(conn: sqlite3.Connection, consumer: str, event_id: str, *, now: str) -> None:
    """Move the cursor of `consumer` forward to `event_id`; never commits.

    The first call creates the cursor row. An id that is older than or equal to the cursor
    changes nothing, and an id that is not an event is refused.
    """
    _check_consumer(consumer)
    _check_event_id(event_id, "an event id")
    stamp = _check_time(now)
    if conn.execute(_EVENT_EXISTS, (event_id,)).fetchone() is None:
        raise EventError("cannot acknowledge an event that does not exist")
    conn.execute(_MOVE_CURSOR, (consumer, event_id, stamp))

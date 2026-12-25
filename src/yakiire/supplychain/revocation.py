"""Revocation (S12 4.2, 5.10): the feed, the local list, and the questions the gate asks.

A feed (`yakiire.security.revocations/1`) is parsed strictly: an unknown key, a bad hash or a
`name` target without an `asset_kind` is a `FeedError` that says where and never quotes the input.
An import is one transaction per feed, keyed by the serial the feed carries (S12G-5):

* a feed that is not known to be authentic is rejected before anything is read or written (D-6);
* a lower serial is a rollback: rejected, nothing changes, a `fail` ledger event is requested;
* an equal serial of the same subject is a no-op, and of another subject is rejected the same way;
* a `generated_at` in the future (beyond five minutes of clock skew) is refused;
* the age of the feed is read from the signed `generated_at`, never from the local fetch time, and
  a stored time that lies in the future (a clock set back, a row edited) is stale (infinity).

The module asks nothing of the ledger: a refusal comes back as a `LedgerRequest` for the command
that owns the ledger to append. `is_revoked` matches the five kinds in the order skill hash, file
hash, name with its `asset_kind`, publisher, signer; an installed asset is tested under every hash
it is given (D-X-8); a store that cannot be read raises `StoreError`, it never means "none
revoked" (S12G-6). `StoreRevocations` is the `RevocationView` of the gate over a connection.
A serial is `0 <= serial < MAX_SERIAL`: a feed with the largest value could never be followed, so
the channel would freeze (D-6). `import_feed` takes the caller's word that the feed is authentic.
No verified fetcher exists in segment 2: on the command line only `lock revoke --import` reaches
`import_feed`, on the word of the operator who names the file. With `tighten_only` a `withdrawn`
entry never lifts an active revocation: the row of the same kind, value, asset kind and source is
left as it is and counted in `FeedImport.kept`; without it (the default) the row is withdrawn.
The serial, rollback and reuse checks and the state row belong to one FEED:
the state key is the source class when no `feed_id` is given and `source:feed_id` when one is, so
two marketplaces keep two counters (D-6). The entries of every feed of one class are still stored
under that plain class (the column has a CHECK), so two feeds of a class that name the same target
share its row. Known limits (S12G-5, not built here): the signed `expires` field, the check that a
feed once seen is never missing (needs the lock or the ledger), the monotonic check of `index.json`,
a limit on how far a serial may jump, and the entry rows shared by feeds of one class (documented
for W12).
"""

import hashlib
import json
import math
import re
import sqlite3
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, ClassVar, Final, Literal

from yakiire.core.clock import Clock, format_utc_ms, parse_utc
from yakiire.core.ids import new_ulid
from yakiire.security.redact import redact_text
from yakiire.supplychain.dbguard import IdSource, read_rows, write_transaction
from yakiire.supplychain.errors import StoreError, SupplychainError
from yakiire.supplychain.views import (
    REVOCATION_KINDS,
    RevocationHit,
    RevocationKind,
    RevocationSource,
)

__all__ = [
    "MAX_CLOCK_SKEW_MS",
    "SCHEMA",
    "Feed",
    "FeedError",
    "FeedImport",
    "LedgerRequest",
    "Revocation",
    "StoreRevocations",
    "add_local_revocation",
    "emit_managed_settings",
    "feed_age_hours",
    "import_feed",
    "is_revoked",
    "parse_feed",
]

type RevocationStatus = Literal["active", "withdrawn"]
type ImportStatus = Literal["applied", "noop", "rejected"]

SCHEMA: Final = "yakiire.security.revocations/1"
MAX_CLOCK_SKEW_MS: Final = 300_000
MAX_ENTRIES: Final = 100_000
MAX_SERIAL: Final = 2**63 - 1  # the first value a feed may NOT carry: it would end the serials
_HOUR_MS: Final = 3_600_000
_CHUNK: Final = 500
_NOTE_MAX: Final = 500
_FEED_KEYS: Final = frozenset({"schema", "serial", "generated_at", "entries"})
_ENTRY_KEYS: Final = frozenset({"id", "status", "kind", "summary", "references", "target"})
_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_SHA: Final = re.compile(r"[0-9a-f]{64}")
_FEED_ID: Final = re.compile(r"[A-Za-z0-9._-]{1,64}")
_ASSET_KINDS: Final = ("skill", "plugin")
_TARGET_FIELD: Final[Mapping[str, str]] = {
    "skill_sha256": "sha256",
    "file_sha256": "sha256",
    "name": "name",
    "publisher": "origin",
    "signer": "identity",
}
_WHERE: Final = "revocation feed"
_WHERE_REVOCATION: Final = "sec_revocation"
_WHERE_STATE: Final = "sec_feed_state"

_FIND: Final = (
    "SELECT id FROM sec_revocation WHERE kind = ? AND value = ? "
    "AND COALESCE(asset_kind, '') = ? AND source = ?"
)
_ACTIVE: Final = (
    "SELECT 1 FROM sec_revocation WHERE kind = ? AND value = ? "
    "AND COALESCE(asset_kind, '') = ? AND source = ? AND status = 'active'"
)
_INSERT: Final = (
    "INSERT INTO sec_revocation (id, kind, value, asset_kind, status, source, feed_entry_id, "
    "reason, reference, created_at, fetched_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_UPDATE: Final = (
    "UPDATE sec_revocation SET status = ?, feed_entry_id = ?, reason = ?, reference = ?, "
    "fetched_at = ? WHERE id = ?"
)
_STATE: Final = (
    "INSERT INTO sec_feed_state (source, serial, generated_at, fetched_at, subject_sha256) "
    "VALUES (?, ?, ?, ?, ?) ON CONFLICT(source) DO UPDATE SET serial = excluded.serial, "
    "generated_at = excluded.generated_at, fetched_at = excluded.fetched_at, "
    "subject_sha256 = excluded.subject_sha256"
)
_ORDER: Final = "ORDER BY CASE source WHEN 'local' THEN 0 WHEN 'marketplace' THEN 1 ELSE 2 END, id"


class FeedError(SupplychainError):
    """A revocation feed, or a local revocation, that is not valid. Says where, never the input."""

    reason: ClassVar[str] = "revocation_feed_invalid"
    summary: ClassVar[str] = "the revocation feed is not valid"


@dataclass(frozen=True, slots=True)
class Revocation:
    """One entry of a feed. `value` is the sha256, the name, the origin or the identity."""

    id: str
    status: RevocationStatus
    kind: RevocationKind
    value: str
    asset_kind: str | None
    summary: str
    references: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Feed:
    """A parsed feed. `subject_sha256` is the sha256 of the text it was parsed from."""

    serial: int
    generated_at: str
    subject_sha256: str
    entries: tuple[Revocation, ...]


@dataclass(frozen=True, slots=True)
class LedgerRequest:
    """An event the command that owns the ledger is asked to append (this module never does)."""

    event: str
    subject_key: str
    detail: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class FeedImport:
    """What an import did. `reason` and `ledger_request` are set when it was rejected. `kept`
    counts the withdrawals that a `tighten_only` import did not apply."""

    status: ImportStatus
    reason: str | None
    serial: int
    entries: int
    ledger_request: LedgerRequest | None
    kept: int = 0

    @property
    def accepted(self) -> bool:
        return self.status != "rejected"


# --- parsing ------------------------------------------------------------------------------------


def _mapping(value: object, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise FeedError(where, "is not an object")
    return value


def _exact_keys(body: Mapping[str, object], expected: frozenset[str], where: str) -> None:
    if set(body) != expected:
        raise FeedError(where, "has missing or unknown keys")


def _text(value: object, where: str, limit: int) -> str:
    if not isinstance(value, str) or not value or len(value) > limit or not value.isprintable():
        raise FeedError(where, f"is not a printable text of 1 to {limit} characters")
    return value


def _note(value: object, where: str, limit: int) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise FeedError(where, f"is not a text of at most {limit} characters")
    return value


def _sha(value: object, where: str) -> str:
    if not isinstance(value, str) or _SHA.fullmatch(value) is None:
        raise FeedError(where, "is not 64 lower-case hex characters")
    return value


def _asset_kind(value: object, where: str) -> str:
    for each in _ASSET_KINDS:
        if value == each:
            return each
    raise FeedError(where, "asset_kind is not skill or plugin")


def _status(value: object, where: str) -> RevocationStatus:
    if value == "active":
        return "active"
    if value == "withdrawn":
        return "withdrawn"
    raise FeedError(where, "status is not active or withdrawn")


def _kind(value: object, where: str) -> RevocationKind:
    for each in REVOCATION_KINDS:
        if value == each:
            return each
    raise FeedError(where, "kind is not one of the five kinds")


def _target(kind: RevocationKind, raw: object, where: str) -> tuple[str, str | None]:
    body = _mapping(raw, where)
    if kind in ("skill_sha256", "file_sha256"):
        _exact_keys(body, frozenset({"sha256"}), where)
        return _sha(body["sha256"], where), None
    if kind == "name":
        _exact_keys(body, frozenset({"asset_kind", "name"}), where)
        return _text(body["name"], where, 200), _asset_kind(body["asset_kind"], where)
    field = _TARGET_FIELD[kind]
    _exact_keys(body, frozenset({field}), where)
    return _text(body[field], where, 500 if kind == "signer" else 200), None


def _references(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > 20:
        raise FeedError(where, "references is not a list of at most 20 texts")
    return tuple(_note(each, where, _NOTE_MAX) for each in value)


def _entry(item: object, index: int) -> Revocation:
    where = f"{_WHERE} entries[{index}]"
    body = _mapping(item, where)
    _exact_keys(body, _ENTRY_KEYS, where)
    entry_id = body["id"]
    if not isinstance(entry_id, str) or _ID.fullmatch(entry_id) is None:
        raise FeedError(where, "id is not a short token")
    kind = _kind(body["kind"], where)
    value, asset_kind = _target(kind, body["target"], f"{where} target")
    return Revocation(
        id=entry_id,
        status=_status(body["status"], where),
        kind=kind,
        value=value,
        asset_kind=asset_kind,
        summary=_note(body["summary"], f"{where} summary", 1000),
        references=_references(body["references"], f"{where} references"),
    )


def parse_feed(text: str) -> Feed:
    """The feed in `text`, or a `FeedError`. Nothing of the input is repeated in the error."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise FeedError(_WHERE, "is not valid JSON") from None
    root = _mapping(data, _WHERE)
    _exact_keys(root, _FEED_KEYS, _WHERE)
    if root["schema"] != SCHEMA:
        raise FeedError(_WHERE, f"schema is not {SCHEMA}")
    serial = root["serial"]
    if isinstance(serial, bool) or not isinstance(serial, int) or not 0 <= serial < MAX_SERIAL:
        raise FeedError(_WHERE, "serial is not a non-negative integer below the largest serial")
    generated = root["generated_at"]
    try:
        parse_utc(generated if isinstance(generated, str) else "")
    except ValueError:
        raise FeedError(_WHERE, "generated_at is not a UTC time ending in Z") from None
    listed = root["entries"]
    if not isinstance(listed, list) or len(listed) > MAX_ENTRIES:
        raise FeedError(_WHERE, f"entries is not a list of at most {MAX_ENTRIES} entries")
    entries = tuple(_entry(item, index) for index, item in enumerate(listed))
    keys = {(each.kind, each.value, each.asset_kind or "") for each in entries}
    if len(keys) != len(entries):
        raise FeedError(_WHERE, "an entry repeats another")
    return Feed(
        serial=serial,
        generated_at=str(generated),
        subject_sha256=hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest(),
        entries=entries,
    )


# --- writing ------------------------------------------------------------------------------------


class _ProcessIds:
    def new(self) -> str:
        return new_ulid()


_PROCESS_IDS: Final = _ProcessIds()


def _upsert(
    conn: sqlite3.Connection,
    *,
    kind: RevocationKind,
    value: str,
    asset_kind: str | None,
    status: RevocationStatus,
    source: RevocationSource,
    feed_entry_id: str | None,
    reason: str,
    reference: str | None,
    now_ms: int,
    ids: IdSource,
) -> str:
    stamp = format_utc_ms(now_ms)
    note = redact_text(reason, _NOTE_MAX)
    link = None if reference is None else redact_text(reference, _NOTE_MAX)
    found = conn.execute(_FIND, (kind, value, asset_kind or "", source)).fetchone()
    if found is None:
        row_id = ids.new()
        conn.execute(
            _INSERT,
            (
                row_id,
                kind,
                value,
                asset_kind,
                status,
                source,
                feed_entry_id,
                note,
                link,
                stamp,
                stamp,
            ),
        )
        return row_id
    row_id = str(found[0])
    conn.execute(_UPDATE, (status, feed_entry_id, note, link, stamp, row_id))
    return row_id


def _would_loosen(conn: sqlite3.Connection, entry: Revocation, source: RevocationSource) -> bool:
    """True when `entry` withdraws a revocation of `source` that is active now."""
    if entry.status != "withdrawn":
        return False
    key = (entry.kind, entry.value, entry.asset_kind or "", source)
    return conn.execute(_ACTIVE, key).fetchone() is not None


def _state_key(source: RevocationSource, feed_id: str) -> str:
    """The `sec_feed_state.source` key of one feed: the class itself when `feed_id` is empty, so
    every stored row and call of before is unchanged, else `source:feed_id`. A `feed_id` has no `:`
    and so cannot be, or mimic, a class name. An invalid one is a `FeedError` that does not quote
    it."""
    if feed_id == "":
        return source
    if _FEED_ID.fullmatch(feed_id) is None:
        raise FeedError(_WHERE, "feed_id is not 1 to 64 characters of A-Z, a-z, 0-9, '.', '_', '-'")
    return f"{source}:{feed_id}"


def _rejected(feed: Feed, key: str, reason: str, stored: int | None) -> FeedImport:
    detail: dict[str, object] = {"reason": reason, "serial": feed.serial, "stored_serial": stored}
    request = LedgerRequest("fail", f"feed:{key}", detail)
    return FeedImport("rejected", reason, feed.serial, 0, request)


def _check_serial(conn: sqlite3.Connection, feed: Feed, key: str) -> FeedImport | None:
    rows = conn.execute(
        "SELECT serial, subject_sha256 FROM sec_feed_state WHERE source = ?", (key,)
    ).fetchall()
    if not rows:
        return None
    stored, subject = int(rows[0][0]), str(rows[0][1])
    if feed.serial < stored:
        return _rejected(feed, key, "feed_serial_rollback", stored)
    if feed.serial > stored:
        return None
    if feed.subject_sha256 == subject:
        return FeedImport("noop", None, feed.serial, 0, None)
    return _rejected(feed, key, "feed_serial_reused", stored)


def import_feed(
    conn: sqlite3.Connection,
    feed: Feed,
    source: RevocationSource,
    now_ms: int,
    *,
    authentic: bool,
    feed_id: str = "",
    ids: IdSource | None = None,
    tighten_only: bool = False,
) -> FeedImport:
    """Import `feed` for `source` in one transaction (see the module text for the rules).

    `authentic` has no default and only the value True lets the import go on: anything else is a
    `rejected` import with the reason `feed_not_authentic` and a ledger request, decided before the
    serial, the clock or the database is looked at, with nothing written. It is the caller's own
    word for the feed: no signature is checked here and no verified fetcher exists in segment 2.

    With `tighten_only` a `withdrawn` entry whose row is active is not applied and is counted in
    `kept`; every other entry is applied and the serial still advances.

    `feed_id` names one feed of the class `source` (1 to 64 characters of `A-Za-z0-9._-`): its
    serial, rollback and reuse checks, its state row and the subject `feed:<key>` of a refusal use
    the key `source:feed_id`, or just `source` when it is empty. An invalid `feed_id` is a
    `FeedError`, raised first, so that no refusal ever has to carry it. The revocation rows keep
    the plain class in `source`. `feed_age_hours(configured=...)` takes these keys.
    """
    key = _state_key(source, feed_id)
    if authentic is not True:
        return _rejected(feed, key, "feed_not_authentic", None)
    if parse_utc(feed.generated_at) > now_ms + MAX_CLOCK_SKEW_MS:
        return _rejected(feed, key, "feed_from_future", None)
    source_ids = ids if ids is not None else _PROCESS_IDS
    kept = 0
    with write_transaction(conn, _WHERE_STATE):
        refused = _check_serial(conn, feed, key)
        if refused is not None:
            return refused
        for entry in feed.entries:
            if tighten_only and _would_loosen(conn, entry, source):
                kept += 1
                continue
            _upsert(
                conn,
                kind=entry.kind,
                value=entry.value,
                asset_kind=entry.asset_kind,
                status=entry.status,
                source=source,
                feed_entry_id=entry.id,
                reason=entry.summary,
                reference=entry.references[0] if entry.references else None,
                now_ms=now_ms,
                ids=source_ids,
            )
        conn.execute(
            _STATE,
            (key, feed.serial, feed.generated_at, format_utc_ms(now_ms), feed.subject_sha256),
        )
    return FeedImport("applied", None, feed.serial, len(feed.entries), None, kept)


def add_local_revocation(
    conn: sqlite3.Connection,
    *,
    kind: RevocationKind,
    value: str,
    asset_kind: str | None,
    reason: str,
    reference: str | None,
    now_ms: int,
    ids: IdSource | None = None,
) -> str:
    """Record a revocation the operator made (`lock revoke`, `--ref URL` goes to `reference`).
    Returns the row id. An invalid value is a `FeedError`."""
    target: dict[str, object] = {_TARGET_FIELD[kind]: value}
    if kind == "name":
        target["asset_kind"] = asset_kind
    checked, asset = _target(kind, target, "local revocation")
    with write_transaction(conn, _WHERE_REVOCATION):
        return _upsert(
            conn,
            kind=kind,
            value=checked,
            asset_kind=asset,
            status="active",
            source="local",
            feed_entry_id=None,
            reason=reason,
            reference=reference,
            now_ms=now_ms,
            ids=ids if ids is not None else _PROCESS_IDS,
        )


# --- reading ------------------------------------------------------------------------------------


def _feed_keys(given: str | Collection[str] | None) -> frozenset[str] | None:
    """The configured feed state keys as a set; None, an empty collection or an empty text means
    that no list was given. A bare text is one key, not its letters."""
    if given is None:
        return None
    values = (given,) if isinstance(given, str) else given
    return frozenset(each for each in values if each) or None


def feed_age_hours(
    conn: sqlite3.Connection, *, now_ms: int, configured: Collection[str] | None = None
) -> float | None:
    """Hours since the signed `generated_at` of the OLDEST considered feed (D-6, S12G-5), or None
    when there is no row to consider and no configured feed.

    The oldest stamp decides, so that a fresh feed cannot hide a stale one. Which rows are
    considered depends on `configured`, the state keys the caller has set up (`marketplace`,
    `local`, `import`):

    - Without it every stored row counts, including a one-off `import` made long ago: a caller
      that has a list of feeds MUST pass it (W8/W10 own that list), or an old import ages the
      whole answer.
    - With it only those keys count, and a configured key that has no row was never fetched: the
      answer is `math.inf` (stale) at once. An empty collection is the same as None.

    A stamp in the future beyond the skew is also `math.inf`: the gate treats a non-finite age as
    stale. A considered stored time that is not a UTC time is a `StoreError`.
    """
    keys = _feed_keys(configured)
    stamps: dict[str, int] = {}
    for row in read_rows(conn, _WHERE_STATE, "SELECT source, generated_at FROM sec_feed_state"):
        source = str(row[0])
        if keys is not None and source not in keys:
            continue
        try:
            stamps[source] = parse_utc(str(row[1]))
        except ValueError:
            raise StoreError(_WHERE_STATE, "a stored feed time is not a UTC time") from None
    if keys is not None and not keys <= stamps.keys():
        return math.inf
    if not stamps:
        return None
    if max(stamps.values()) > now_ms + MAX_CLOCK_SKEW_MS:
        return math.inf
    return max(0, now_ms - min(stamps.values())) / _HOUR_MS


def _source_of(value: object) -> RevocationSource:
    if value == "marketplace":
        return "marketplace"
    if value == "local":
        return "local"
    if value == "import":
        return "import"
    raise StoreError(_WHERE_REVOCATION, "a revocation row has an unknown source")


def _texts(given: str | Collection[str] | None) -> tuple[str, ...]:
    if given is None:
        return ()
    values = (given,) if isinstance(given, str) else given
    return tuple(sorted({each for each in values if each}))


def _first_hit(
    conn: sqlite3.Connection, kind: RevocationKind, values: Sequence[str], asset_kind: str | None
) -> RevocationHit | None:
    for start in range(0, len(values), _CHUNK):
        chunk = values[start : start + _CHUNK]
        marks = ", ".join("?" * len(chunk))
        sql = (
            "SELECT value, asset_kind, source, reason, reference FROM sec_revocation "
            f"WHERE status = 'active' AND kind = ? AND value IN ({marks})"
        )
        params: list[object] = [kind, *chunk]
        if kind == "name":
            sql += " AND asset_kind = ?"
            params.append(asset_kind)
        rows = read_rows(conn, _WHERE_REVOCATION, f"{sql} {_ORDER} LIMIT 1", params)
        if rows:
            row = rows[0]
            return RevocationHit(
                kind=kind,
                value=str(row[0]),
                asset_kind=None if row[1] is None else str(row[1]),
                source=_source_of(row[2]),
                reason=None if row[3] is None else str(row[3]),
                reference=None if row[4] is None else str(row[4]),
            )
    return None


def is_revoked(
    conn: sqlite3.Connection,
    *,
    skill_sha256: str | Collection[str] | None,
    file_sha256s: Collection[str],
    name: str | None,
    asset_kind: str | None,
    origin: str | None,
    identity: str | None,
) -> RevocationHit | None:
    """The first active revocation that matches, in the order skill hash, file hash, name,
    publisher, signer, or None. Every argument is required (S12G-6): pass None, or an empty
    collection, for what the caller has not got. `skill_sha256` may hold several hashes of one
    asset (on disk and as published, D-X-8). Raises `StoreError` when the store cannot be read."""
    probes: tuple[tuple[RevocationKind, tuple[str, ...], str | None], ...] = (
        ("skill_sha256", _texts(skill_sha256), None),
        ("file_sha256", _texts(file_sha256s), None),
        ("name", _texts(name) if asset_kind else (), asset_kind),
        ("publisher", _texts(origin), None),
        ("signer", _texts(identity), None),
    )
    for kind, values, asset in probes:
        if values:
            hit = _first_hit(conn, kind, values, asset)
            if hit is not None:
                return hit
    return None


class StoreRevocations:
    """The `RevocationView` of the install gate over a connection to the security store.

    `configured_feeds` are the feed state keys the caller has set up (see `feed_age_hours`): with
    them the age is that of the oldest of those feeds and a configured feed that was never
    fetched is stale; without them (the default) every stored feed row counts. A caller that has
    feeds configured MUST pass them (W8/W10), or a stale one-off import ages the whole view."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        clock: Clock,
        *,
        configured_feeds: Collection[str] = (),
    ) -> None:
        self._conn = conn
        self._clock = clock
        self._configured = _feed_keys(configured_feeds)

    @property
    def feed_age_hours(self) -> float | None:
        return feed_age_hours(self._conn, now_ms=self._clock.now_ms(), configured=self._configured)

    def is_revoked(
        self,
        *,
        skill_sha256: str | Collection[str] | None,
        file_sha256s: Collection[str],
        name: str | None,
        asset_kind: str | None,
        origin: str | None,
        identity: str | None,
    ) -> RevocationHit | None:
        return is_revoked(
            self._conn,
            skill_sha256=skill_sha256,
            file_sha256s=file_sha256s,
            name=name,
            asset_kind=asset_kind,
            origin=origin,
            identity=identity,
        )


def emit_managed_settings(entries: Sequence[Revocation]) -> str:
    """`{"enabledPlugins": {"<plugin>@<marketplace>": false}}` for the active plugin names of
    `entries`, for a fleet's managed settings file (S12 5.10). Only a `name` entry of asset kind
    plugin that is written as `plugin@marketplace` can be expressed there; the others are left
    out."""
    names = sorted(
        {
            each.value
            for each in entries
            if each.status == "active"
            and each.kind == "name"
            and each.asset_kind == "plugin"
            and "@" in each.value
        }
    )
    return (
        json.dumps({"enabledPlugins": dict.fromkeys(names, False)}, sort_keys=True, indent=2) + "\n"
    )

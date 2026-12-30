"""The ledger of S12 (4.2, 5.8): a hash chain in `sec_ledger` and a 0600 JSONL mirror that heals.

One event is one row and one mirror line. `hash = sha256(canonical(event without hash))` with
`prev_hash` the hash of the previous event (64 zeros for the first); the canonical form is that of
`core.canonical_json` (sorted keys, no spaces, UTF-8 text). The chain is walked in `id` order, never
by `ts`: the clock may step back, and an id that would sort before the head is replaced by the
successor of the head inside the transaction (`ulid_next.next_after`).

An append holds an exclusive lock on the mirror file, runs `BEGIN IMMEDIATE` (read the head, insert,
commit) and appends the mirror line AFTER the commit, with fsync. The window between the two leaves
the mirror exactly one line behind: `verify_chain` reports the warning `mirror_behind` (never
tamper) and the NEXT append first writes the missing line, after it re-hashed that row. Nothing else
is healed and nothing is repaired on request (defect S-15): a mirror two lines behind, an edited
line or an extra line is `LedgerTampered` for an append and a named reason for `verify_chain`.

A `remove` row withdraws approvals: `approvals_for` leaves out an approval that a later removal of
the same kind and name at the same folder hash follows, whatever origin or tier the removal names,
and an approval written after the removal stands. A subject key outside the key grammar of
`skills.lock` is withdrawn only by a removal of exactly that key. An approval is keyed by hash and
tier, so another name approved with the same hash (identical content) still passes it.

`approvals_for` returns an event only if the chain verifies up to and including the last approving
row, or the last removal of that hash when it is later (id order, link, hash and mirror line), and
every later row links to the one before it, else it raises `LedgerTampered`: the gate then denies
(S12G-4, owner's option 1: fail closed). A removal is looked for in the rows and in the mirror, so
a removal row that the mirror names and that was edited or dropped is refused. The mirror line of
the last row verified is always required, the head included, so a process that can write the
database but not the mirror cannot have a forged head approval honoured. The price is stated: an
approval or a removal whose append crashed between the commit and the mirror write is refused
(`mirror_truncated`, naming that row) until the next append writes its line. `verify_chain` still
reports a mirror one line behind as the warning `mirror_behind` only.

A reader reads the mirror, then the rows, and takes no lock. Appends that land between the two, or
one that has committed and not yet written its line, look like a cut mirror, so on a
`mirror_truncated` verdict alone both are read again under the appender's lock (shared, on a
read-only descriptor: no write right is needed). Only that second reading may say the mirror was
cut; a lock that is not granted in time is `StoreError`, not tamper.

An append only adds rows at the end, so the second reading must hold every row of the first,
unchanged and in place, else the verdict is `rows_changed_during_read`: a reader can be made to
wait, and a row that left meanwhile is not forgotten. For the same reason `approvals_for` returns
events of the reading it verified, never the rows of an earlier SELECT.

The limit of any unkeyed chain stays: a process
with the user's file rights that recomputes hash, link and mirror line of the forged row and of
every row after it, and the mirror, extends or rewrites the ledger undetected. Only `anchor` (the
head hash kept somewhere the user cannot rewrite) or signed approvals reveal that case (S12 5.8).

Standard library plus `core.canonical_json`, `core.clock`, `core.ids`, the S05 redactor, this
package's errors and, to read a removal, the key grammar of `lockfile`.
"""

import fcntl
import hashlib
import json
import os
import sqlite3
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType
from typing import Final, Protocol

from yakiire.core.canonical_json import canonical_json
from yakiire.core.clock import Clock, format_utc_seconds
from yakiire.core.ids import is_ulid
from yakiire.security.redact import redact_text
from yakiire.supplychain.errors import LedgerTampered, StoreError
from yakiire.supplychain.ulid_next import next_after

__all__ = [
    "EVENTS",
    "GENESIS_PREV_HASH",
    "ChainReport",
    "IdSource",
    "Ledger",
    "LedgerEvent",
    "resolve_actor",
]

GENESIS_PREV_HASH: Final = "0" * 64
# The CHECK list of `sec_ledger.event` (S12 4.3), in the order of the table.
EVENTS: Final = (
    "install",
    "update",
    "remove",
    "verify",
    "scan",
    "approve",
    "baseline",
    "revoke",
    "drift",
    "fail",
    "override",
    "integrity_violation",
)

ROW_MALFORMED: Final = "row_malformed"
PREV_HASH_MISMATCH: Final = "prev_hash_mismatch"
HASH_MISMATCH: Final = "hash_mismatch"
MIRROR_LINE_MISMATCH: Final = "mirror_line_mismatch"
MIRROR_TRUNCATED: Final = "mirror_truncated"
MIRROR_EXTRA: Final = "mirror_extra"
MIRROR_BEHIND: Final = "mirror_behind"
ANCHOR_MISMATCH: Final = "anchor_mismatch"
ROWS_CHANGED: Final = "rows_changed_during_read"

_FREE_TEXT_KEYS: Final = ("note", "reason", "ref")
_COLUMNS: Final = (
    "id, ts, event, subject_key, folder_hash, tier, actor, detail_json, prev_hash, hash"
)
_INSERT: Final = f"INSERT INTO sec_ledger ({_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
_MIRROR_MODE: Final = 0o600
_MIRROR_FOLDER_MODE: Final = 0o700
_LOCK_TIMEOUT_SECONDS: Final = 5.0
_LOCK_POLL_SECONDS: Final = 0.01
_LINE_END: Final = b"\n"
_WHERE_TABLE: Final = "sec_ledger"
_WHERE_MIRROR: Final = "ledger mirror"
_DEFAULT_ACTOR: Final = "local"

type _Raw = tuple[object, ...]


class IdSource(Protocol):
    """What the ledger needs to make an id: `core.ids.UlidGenerator` fits."""

    def new(self) -> str: ...


@dataclass(frozen=True, slots=True)
class LedgerEvent:
    """One ledger line (S12 4.2). `detail` is read-only; every text field is untrusted when the
    event was read back from a store that may have been edited."""

    id: str
    ts: str
    event: str
    subject_key: str
    folder_hash: str | None
    tier: str | None
    actor: str
    detail: Mapping[str, object]
    prev_hash: str
    hash: str

    def body(self) -> dict[str, object]:
        """The hashed form: every field but `hash`."""
        return {
            "id": self.id,
            "ts": self.ts,
            "event": self.event,
            "subject_key": self.subject_key,
            "folder_hash": self.folder_hash,
            "tier": self.tier,
            "actor": self.actor,
            "detail": dict(self.detail),
            "prev_hash": self.prev_hash,
        }

    def digest(self) -> str:
        """What `hash` must be: the sha256 of the canonical body."""
        return hashlib.sha256(canonical_json(self.body())).hexdigest()

    def mirror_line(self) -> bytes:
        """The line of the mirror, without its line end."""
        return canonical_json({**self.body(), "hash": self.hash})


@dataclass(frozen=True, slots=True)
class ChainReport:
    """The answer of `verify_chain`. `tampered` is the only failure; `warnings` never fail.

    `bad_id` is the first bad row in id order, or the id a stray mirror line carries: it comes from
    the store, so print it through `core.terminal.printable`.
    """

    rows: int
    head_hash: str
    tampered: bool
    reason: str | None = None
    bad_id: str | None = None
    warnings: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.tampered


@dataclass(frozen=True, slots=True)
class _Reading:
    """One look at mirror and table: the verdict, the rows it is about, and the id, link and hash
    of the rows after `upto` (none without it)."""

    report: ChainReport
    rows: list[_Raw]
    later: list[_Raw]

    def extends(self, earlier: "_Reading") -> bool:
        """True when every row of `earlier` is still here, unchanged and in its place."""
        return (
            self.rows[: len(earlier.rows)] == earlier.rows
            and self.later[: len(earlier.later)] == earlier.later
        )


@dataclass(frozen=True, slots=True)
class _Draft:
    event: str
    subject_key: str
    folder_hash: str | None
    tier: str | None
    actor: str
    ts: str
    detail_text: str
    detail: dict[str, object]


def resolve_actor(as_name: str | None, environ: Mapping[str, str]) -> str:
    """`--as`, else `$YAKIIRE_ACTOR`, else `local`: never the name of the OS account (D-S12-16)."""
    for candidate in (as_name, environ.get("YAKIIRE_ACTOR")):
        if candidate is not None and candidate.strip():
            return candidate.strip()
    return _DEFAULT_ACTOR


def _tampered(reason: str, bad_id: str | None = None) -> LedgerTampered:
    """A reason of ours, and the id only when it is a well-formed ULID: never row content."""
    named = f"{reason} at {bad_id}" if bad_id is not None and is_ulid(bad_id) else reason
    return LedgerTampered(_WHERE_TABLE, named)


def _text_of(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _parse(raw: _Raw) -> LedgerEvent | None:
    """A row as an event, or None when it cannot be one (wrong type, id that is no ULID, detail that
    is not a JSON object)."""
    if len(raw) != 10:
        return None
    id_, ts, event, subject_key, folder_hash, tier, actor, detail_json, prev_hash, digest = raw
    texts = (id_, ts, event, subject_key, actor, detail_json, prev_hash, digest)
    if not all(isinstance(value, str) for value in texts):
        return None
    if not all(value is None or isinstance(value, str) for value in (folder_hash, tier)):
        return None
    if not is_ulid(str(id_)):
        return None
    try:
        detail = json.loads(str(detail_json))
    except (ValueError, RecursionError):
        return None
    if not isinstance(detail, dict):
        return None
    return LedgerEvent(
        id=str(id_),
        ts=str(ts),
        event=str(event),
        subject_key=str(subject_key),
        folder_hash=None if folder_hash is None else str(folder_hash),
        tier=None if tier is None else str(tier),
        actor=str(actor),
        detail=MappingProxyType(detail),
        prev_hash=str(prev_hash),
        hash=str(digest),
    )


def _sealed(event: LedgerEvent) -> bool:
    """True when the stored hash is the hash of the other fields."""
    try:
        return event.digest() == event.hash
    except (TypeError, ValueError, RecursionError):
        return False


def _checked(raw: _Raw) -> LedgerEvent:
    event = _parse(raw)
    if event is None:
        raise _tampered(ROW_MALFORMED, _text_of(raw[0]))
    if not _sealed(event):
        raise _tampered(HASH_MISMATCH, event.id)
    return event


def _id_in_line(line: bytes) -> str | None:
    try:
        value = json.loads(line)
    except (ValueError, RecursionError):
        return None
    found = value.get("id") if isinstance(value, dict) else None
    return found if isinstance(found, str) else None


def _split_lines(data: bytes) -> tuple[list[bytes], bytes]:
    """The complete lines of the mirror and the text after the last line end (a torn last line)."""
    parts = data.split(_LINE_END)
    return parts[:-1], parts[-1]


def _check_chain(
    raw_rows: list[_Raw],
    lines: list[bytes],
    torn: bytes,
    *,
    partial: bool,
    settled: bool,
    anchor: str | None,
) -> ChainReport:
    """Walk the rows in id order: link, hash, mirror line. `partial` stops after the rows given and
    asks of the mirror only that it holds every line but the last of them; `settled` asks for the
    line of the last one too (`approvals_for` always asks, S12G-4)."""
    previous = GENESIS_PREV_HASH
    events: list[LedgerEvent] = []

    def failed(reason: str, bad_id: str | None) -> ChainReport:
        return ChainReport(len(raw_rows), previous, True, reason, bad_id)

    for index, raw in enumerate(raw_rows):
        event = _parse(raw)
        if event is None:
            return failed(ROW_MALFORMED, _text_of(raw[0]))
        if event.prev_hash != previous:
            return failed(PREV_HASH_MISMATCH, event.id)
        if not _sealed(event):
            return failed(HASH_MISMATCH, event.id)
        if index < len(lines) and lines[index] != event.mirror_line():
            return failed(MIRROR_LINE_MISMATCH, event.id)
        events.append(event)
        previous = event.hash
    total, mirrored = len(events), len(lines)
    if partial:
        if mirrored < total - (0 if settled else 1):
            return failed(MIRROR_TRUNCATED, events[mirrored].id)
        return ChainReport(total, previous, False)
    if mirrored > total:
        return failed(MIRROR_EXTRA, _id_in_line(lines[total]))
    if total - mirrored > 1:
        return failed(MIRROR_TRUNCATED, events[mirrored].id)
    if torn:
        if mirrored == total:
            return failed(MIRROR_EXTRA, None)
        expected = events[mirrored].mirror_line() + _LINE_END
        if len(torn) >= len(expected) or not expected.startswith(torn):
            return failed(MIRROR_LINE_MISMATCH, events[mirrored].id)
    if anchor is not None and previous != anchor.strip().lower():
        return failed(ANCHOR_MISMATCH, events[-1].id if events else None)
    warnings = (MIRROR_BEHIND,) if total - mirrored == 1 else ()
    return ChainReport(total, previous, False, warnings=warnings)


def _require_linked(later: list[_Raw], head_hash: str) -> None:
    """Every row of `later` (id, link, hash) must link, by its stored fields, to the row before it.

    A row spliced into the middle of the chain breaks the link of the row that follows it, and a
    forger then has to re-seal every later row, not one. Their hashes and mirror lines are not
    re-checked here (that is `verify_chain`, with the anchor).
    """
    previous: object = head_hash
    for row_id, prev_hash, digest in later:
        if prev_hash != previous:
            raise _tampered(PREV_HASH_MISMATCH, _text_of(row_id))
        previous = digest


def _removal_in_line(line: bytes, folder_hash: str) -> str | None:
    """The id of a mirror line that records a removal of this hash, else None."""
    try:
        value = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, dict):
        return None
    if (value.get("event"), value.get("folder_hash")) != ("remove", folder_hash):
        return None
    found = value.get("id")
    return found if isinstance(found, str) and is_ulid(found) else None


def _approves(event: LedgerEvent, folder_hash: str, tier_class: str) -> bool:
    return (event.event, event.folder_hash, event.tier) == ("approve", folder_hash, tier_class)


def _named_by(subject_key: str) -> tuple[str, ...]:
    """What a subject key names for a withdrawal: the kind and the name of a `skills.lock` key
    (`<kind>:<name>@<origin>`), whatever its origin; any other key names only itself. In that
    grammar a name holds no `@` or `:`, so where it ends is never in doubt."""
    from yakiire.supplychain.lockfile import _KEY

    matched = _KEY.fullmatch(subject_key)
    return (subject_key,) if matched is None else (matched[1], matched[2])


def _standing(
    events: tuple[LedgerEvent, ...], folder_hash: str, tier_class: str
) -> tuple[LedgerEvent, ...]:
    """The approvals of this hash and tier that no later removal of the same kind and name at this
    hash follows. `events` are in id order; neither the origin nor the tier of a removal is
    compared."""
    standing: tuple[LedgerEvent, ...] = ()
    for event in events:
        if _approves(event, folder_hash, tier_class):
            standing = (*standing, event)
        elif (event.event, event.folder_hash) == ("remove", folder_hash):
            removed = _named_by(event.subject_key)
            standing = tuple(each for each in standing if _named_by(each.subject_key) != removed)
    return standing


def _require_text(name: str, value: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty text")


def _normalised(detail: Mapping[str, object]) -> tuple[str, dict[str, object]]:
    """The detail as canonical JSON text and as the value that text parses to, with the free-text
    fields redacted first. The caller's mapping is not changed."""
    cleaned = dict(detail)
    for key in _FREE_TEXT_KEYS:
        text = cleaned.get(key)
        if isinstance(text, str):
            cleaned[key] = redact_text(text)
    try:
        canonical = canonical_json(cleaned).decode("utf-8")
        parsed: dict[str, object] = json.loads(canonical)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("a ledger detail must be a JSON object of plain values") from exc
    return canonical, parsed


def _open_mirror(path: Path) -> int:
    """The mirror, created 0600 (its folder 0700), never through a symbolic link."""
    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
    try:
        path.parent.mkdir(mode=_MIRROR_FOLDER_MODE, parents=True, exist_ok=True)
        fd = os.open(path, flags, _MIRROR_MODE)
    except OSError as exc:
        raise StoreError(_WHERE_MIRROR, "cannot be opened") from exc
    try:
        os.fchmod(fd, _MIRROR_MODE)
    except OSError as exc:
        os.close(fd)
        raise StoreError(_WHERE_MIRROR, "cannot be given mode 0600") from exc
    return fd


def _lock(fd: int, kind: int = fcntl.LOCK_EX) -> None:
    """A lock on the mirror (exclusive to append, shared to read), waited for at most five
    seconds; closing the file releases it."""
    deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
    while True:
        try:
            fcntl.flock(fd, kind | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise StoreError(_WHERE_MIRROR, "is locked by another process") from None
            time.sleep(_LOCK_POLL_SECONDS)
        except OSError as exc:
            raise StoreError(_WHERE_MIRROR, "cannot be locked") from exc


def _read_all(fd: int) -> bytes:
    size = os.fstat(fd).st_size
    chunks: list[bytes] = []
    offset = 0
    while offset < size:
        chunk = os.pread(fd, size - offset, offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
    return b"".join(chunks)


def _open_to_read(path: Path) -> int | None:
    """The mirror opened read-only, never through a symbolic link, or None when there is none.
    Nothing is created and no mode is changed."""
    try:
        return os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise StoreError(_WHERE_MIRROR, "cannot be read") from exc


def _read_mirror(path: Path) -> tuple[list[bytes], bytes]:
    """The lines of the mirror and its torn tail; a missing file is an empty mirror."""
    fd = _open_to_read(path)
    if fd is None:
        return [], b""
    try:
        return _split_lines(_read_all(fd))
    except OSError as exc:
        raise StoreError(_WHERE_MIRROR, "cannot be read") from exc
    finally:
        os.close(fd)


def _write_mirror(fd: int, data: bytes) -> None:
    """Append `data` to the mirror and fsync it (a module-level seam for the crash tests)."""
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]
    os.fsync(fd)


class Ledger:
    """The ledger over one connection and one mirror file (S12 4.4). The head is the only state."""

    def __init__(
        self, conn: sqlite3.Connection, mirror_path: Path, clock: Clock, ids: IdSource
    ) -> None:
        self._conn = conn
        self._mirror_path = mirror_path
        self._clock = clock
        self._ids = ids

    def append(
        self,
        event: str,
        subject_key: str,
        *,
        folder_hash: str | None,
        tier: str | None,
        actor: str,
        detail: Mapping[str, object],
    ) -> LedgerEvent:
        """Add one event and return it. `actor`, and `note`, `reason` and `ref` in `detail`, are
        redacted first.

        Raises ValueError for a name outside `EVENTS`, an empty subject or actor, a detail that is
        not plain JSON or an id source that gives no ULID; `StoreError` for a connection with an
        open transaction, a store or mirror that cannot be written (a mirror write that fails after
        the commit leaves the row stored: the next append writes its line); `LedgerTampered` for a
        head or mirror that does not verify.
        """
        if event not in EVENTS:
            raise ValueError(f"unknown ledger event {event!r}")
        _require_text("subject_key", subject_key)
        _require_text("actor", actor)
        detail_text, detail_value = _normalised(detail)
        draft = _Draft(
            event=event,
            subject_key=subject_key,
            folder_hash=folder_hash,
            tier=tier,
            actor=redact_text(actor),
            ts=format_utc_seconds(self._clock.now_ms()),
            detail_text=detail_text,
            detail=detail_value,
        )
        if self._conn.in_transaction:
            raise StoreError(_WHERE_TABLE, "an append needs a connection with no open transaction")
        fd = _open_mirror(self._mirror_path)
        try:
            _lock(fd)
            try:
                stored = self._insert(fd, draft)
            except (sqlite3.Error, OSError) as exc:
                raise StoreError(_WHERE_TABLE, "cannot be written") from exc
            try:
                _write_mirror(fd, stored.mirror_line() + _LINE_END)
            except OSError as exc:
                raise StoreError(
                    _WHERE_MIRROR,
                    "the row is stored and its line is not: the next append writes it",
                ) from exc
            return stored
        finally:
            os.close(fd)

    def approvals_for(self, folder_hash: str, tier_class: str) -> tuple[LedgerEvent, ...]:
        """The `approve` events for exactly this tree hash and tier that stand, oldest first (a
        later `remove` of the same kind, name and hash withdraws one), if the chain verifies up
        to and including the last approving row or removal; `LedgerTampered` otherwise (S12G-4).

        The mirror line of the last row verified is always required, the head included (S12G-4,
        fail closed): a head approval or removal whose line is missing raises `LedgerTampered`
        (`mirror_truncated`, naming that row). That also refuses an append that crashed before
        its mirror write, until the next append writes the line. An append that is still writing
        is waited for; `StoreError` when its lock is not released in time."""
        newest = self._newest_approval(folder_hash, tier_class)
        if newest is None:
            return ()
        upto = max([newest, *self._removal_ids(folder_hash)])
        reading = self._verify(upto=upto, anchor=None, settled=True)
        report = reading.report
        if report.tampered:
            raise _tampered(report.reason or ROW_MALFORMED, report.bad_id)
        events = tuple(event for event in map(_parse, reading.rows) if event is not None)
        if newest not in {each.id for each in events if _approves(each, folder_hash, tier_class)}:
            raise _tampered(ROWS_CHANGED, newest)
        if events[-1].id != upto:
            raise _tampered(MIRROR_EXTRA, upto)
        _require_linked(reading.later, report.head_hash)
        return _standing(events, folder_hash, tier_class)

    def _removal_ids(self, folder_hash: str) -> list[str]:
        """The ids of the removals of this hash, as the rows and the mirror name them: how far
        the chain must verify. Nothing else of them is believed here."""
        try:
            cursor = self._conn.execute(
                "SELECT id FROM sec_ledger WHERE event = 'remove' AND folder_hash = ?",
                (folder_hash,),
            )
            in_rows = [str(row[0]) for row in cursor.fetchall()]
        except sqlite3.Error as exc:
            raise StoreError(_WHERE_TABLE, "cannot be read") from exc
        lines, _torn = _read_mirror(self._mirror_path)
        in_mirror = (_removal_in_line(line, folder_hash) for line in lines)
        return [*in_rows, *(each for each in in_mirror if each is not None)]

    def _newest_approval(self, folder_hash: str, tier_class: str) -> str | None:
        """The id of the last `approve` row of this hash and tier: the least the chain must verify.
        Nothing else of this SELECT is believed."""
        try:
            cursor = self._conn.execute(
                f"SELECT {_COLUMNS} FROM sec_ledger "
                "WHERE event = 'approve' AND folder_hash = ? AND tier = ? ORDER BY id DESC LIMIT 1",
                (folder_hash, tier_class),
            )
            raw = cursor.fetchone()
        except sqlite3.Error as exc:
            raise StoreError(_WHERE_TABLE, "cannot be read") from exc
        if raw is None:
            return None
        event = _parse(tuple(raw))
        if event is None:
            raise _tampered(ROW_MALFORMED)
        return event.id

    def _rows_after(self, last_id: str) -> list[_Raw]:
        """The id, link and hash of every row after `last_id`, in id order."""
        try:
            cursor = self._conn.execute(
                "SELECT id, prev_hash, hash FROM sec_ledger WHERE id > ? ORDER BY id", (last_id,)
            )
            return [tuple(row) for row in cursor.fetchall()]
        except sqlite3.Error as exc:
            raise StoreError(_WHERE_TABLE, "cannot be read") from exc

    def verify_chain(self, *, anchor: str | None = None) -> ChainReport:
        """Recompute every hash and link in id order and compare the mirror line by line.

        With `anchor` (64 hex characters) the head hash must equal it. A mirror exactly one line
        behind is the warning `mirror_behind`, not tamper.
        """
        return self._verify(upto=None, anchor=anchor).report

    def _verify(self, *, upto: str | None, anchor: str | None, settled: bool = False) -> _Reading:
        """One reading of mirror and rows; a second one, with no append in flight, before the
        mirror may be called cut."""
        first = self._read_and_check(upto=upto, anchor=anchor, settled=settled)
        if first.report.reason != MIRROR_TRUNCATED:
            return first
        fd = _open_to_read(self._mirror_path)
        if fd is None:
            return first
        try:
            _lock(fd, fcntl.LOCK_SH)
            second = self._read_and_check(upto=upto, anchor=anchor, settled=settled)
        finally:
            os.close(fd)
        if second.report.tampered or second.extends(first):
            return second
        changed = replace(second.report, tampered=True, reason=ROWS_CHANGED)
        return replace(second, report=changed)

    def _read_and_check(self, *, upto: str | None, anchor: str | None, settled: bool) -> _Reading:
        lines, torn = _read_mirror(self._mirror_path)  # the mirror first: rows only ever lead it
        where = "" if upto is None else "WHERE id <= ? "
        params: tuple[str, ...] = () if upto is None else (upto,)
        try:
            cursor = self._conn.execute(
                f"SELECT {_COLUMNS} FROM sec_ledger {where}ORDER BY id", params
            )
            rows = [tuple(row) for row in cursor.fetchall()]
        except sqlite3.Error as exc:
            raise StoreError(_WHERE_TABLE, "cannot be read") from exc
        later = [] if upto is None else self._rows_after(upto)
        report = _check_chain(
            rows, lines, torn, partial=upto is not None, settled=settled, anchor=anchor
        )
        return _Reading(report, rows, later)

    def _insert(self, fd: int, draft: _Draft) -> LedgerEvent:
        """One `BEGIN IMMEDIATE` transaction: heal the mirror, read the head, insert, commit."""
        conn = self._conn
        try:
            conn.execute("BEGIN IMMEDIATE")
            head = self._heal(fd)
            event_id = self._ids.new()
            if not is_ulid(event_id):
                raise ValueError("the id source gave something that is not a ULID")
            if head is not None:
                event_id = max(event_id, next_after(head.id))
            unsealed = LedgerEvent(
                id=event_id,
                ts=draft.ts,
                event=draft.event,
                subject_key=draft.subject_key,
                folder_hash=draft.folder_hash,
                tier=draft.tier,
                actor=draft.actor,
                detail=MappingProxyType(draft.detail),
                prev_hash=GENESIS_PREV_HASH if head is None else head.hash,
                hash="",
            )
            stored = replace(unsealed, hash=unsealed.digest())
            conn.execute(
                _INSERT,
                (
                    stored.id,
                    stored.ts,
                    stored.event,
                    stored.subject_key,
                    stored.folder_hash,
                    stored.tier,
                    stored.actor,
                    draft.detail_text,
                    stored.prev_hash,
                    stored.hash,
                ),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        return stored

    def _heal(self, fd: int) -> LedgerEvent | None:
        """Write the one missing mirror line, if any, and return the head (None when empty).

        Called inside the transaction and under the lock. The head and the row after the last
        mirrored line are re-hashed first; a mirror that is not exactly the rows, or one line
        behind them, raises `LedgerTampered` and is left as it is.
        """
        lines, torn = _split_lines(_read_all(fd))
        mirrored = len(lines)
        total = int(self._conn.execute("SELECT COUNT(*) FROM sec_ledger").fetchone()[0])
        if mirrored > total:
            raise _tampered(MIRROR_EXTRA)
        if total - mirrored > 1:
            raise _tampered(MIRROR_TRUNCATED)
        cursor = self._conn.execute(
            f"SELECT {_COLUMNS} FROM sec_ledger ORDER BY id LIMIT 2 OFFSET ?",
            (max(mirrored - 1, 0),),
        )
        window = [_checked(tuple(row)) for row in cursor.fetchall()]
        last = window[0] if mirrored else None
        pending = window[1 if mirrored else 0] if len(window) > (1 if mirrored else 0) else None
        if last is not None and last.mirror_line() != lines[-1]:
            raise _tampered(MIRROR_LINE_MISMATCH, last.id)
        if pending is None:
            if torn:
                raise _tampered(MIRROR_EXTRA)
            return last
        link = GENESIS_PREV_HASH if last is None else last.hash
        if pending.prev_hash != link:
            raise _tampered(PREV_HASH_MISMATCH, pending.id)
        line = pending.mirror_line() + _LINE_END
        if torn:
            if len(torn) >= len(line) or not line.startswith(torn):
                raise _tampered(MIRROR_LINE_MISMATCH, pending.id)
            os.ftruncate(fd, os.fstat(fd).st_size - len(torn))
        _write_mirror(fd, line)
        return pending

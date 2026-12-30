"""The approval of a scan baseline in the ledger, and the one reader that trusts it (S12G-3, D-7).

A baseline file may suppress findings only when its sha256 is the `baseline_sha256` of a `baseline`
event of the yakiire home ledger that the chain vouches for. This module fixes that event's shape,
writes it (`record_baseline_approval`, used by tests now and by the later `scan baseline` command)
and reads it back (`is_baseline_approved`). It adds no table and no column and does not edit
`ledger.py`.

The event is exactly:

    event        baseline
    subject_key  baseline:<64 lowercase hex>  (the same hash as `detail.baseline_sha256`)
    folder_hash  None          tier column  None
    actor        non-empty
    detail       exactly {baseline_sha256, tier, ruleset_version, entries, reason}, where `tier` is
                 `domain` or `external` (the tiers a baseline can touch), `ruleset_version` is the
                 text of the ruleset the baseline was written for, `entries` is a non-negative
                 integer and `reason` is text (redacted by the ledger before it is stored)

A row of event `baseline` with any other shape (another key set, a subject that does not match its
hash, a folder hash or a tier column, a tier outside the two, a wrong type) is ignored: it approves
nothing. Only the exact shape, for exactly this hash, tier and ruleset, is an approval.

`is_baseline_approved` is not `approvals_for`: that one verifies as far as the last approving row
or removal of the hash and checks only the links of the rows after it. This one
fails closed on the WHOLE chain, in six steps. (1) One read-only SELECT of the ten ledger columns
of every `baseline` row, in id order. (2) `Ledger.verify_chain`: a tampered chain raises
`LedgerTampered`, and so does the warning `mirror_behind` (a head row whose mirror line is missing
may be a forged one, and the one tolerance of `approvals_for` is not extended here). (3) The same
SELECT again: another answer is `LedgerTampered` (`rows_changed_during_read`). (4) Every row must
parse and its hash must recompute. (5) Only a row of the reading that was verified is honoured: the
first rows of the table, as many as the report counts, must link from the start to its head hash,
and every row of (1) must be one of them (`rows_changed_during_read`). (6) The shape rules, then
membership. A store that cannot be read is `StoreError`, never "not approved" (S12G-6). The limit of
any unkeyed chain stays: a writer that recomputes every hash and every mirror line from the forged
row on is not seen (S12 5.8).

These two SELECTs are the one direct SQL of the supply-chain wave. The private helpers of
`ledger.py` it shares with `approvals_for` (`_COLUMNS`, `_parse`, `_sealed`, `_tampered`) are
imported by name, so that a rename there fails the import and the pin test loudly, not silently
here.

A read opens the database without creating anything: `ledger_for(write=False)` answers None when
`yakiire.db` is missing, never opens the mirror for writing and never creates the folder `security`.
The database is in WAL mode, and SQLite's plain read-only open still creates `yakiire.db-wal` and
`yakiire.db-shm` beside it. So when no WAL file holds frames the database is opened `immutable`
(no file, no lock, nothing written), and when one does (a writer is open, or one crashed) it is
opened read-only so that the committed frames are seen and the two files that already exist are the
only ones used. A writer that starts between the check and the open can only make the read see the
database as it was: fewer rows (nobody is approved) or a mirror that leads the rows (tampered), and
both fail closed.

Standard library plus this package and `core.clock`, `core.db`.
"""

import os
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.clock import Clock
from yakiire.core.db import BUSY_TIMEOUT_MS
from yakiire.supplychain.dbguard import IdSource, read_rows
from yakiire.supplychain.errors import StoreError
from yakiire.supplychain.homecheck import ledger_mirror_path, store_file_path
from yakiire.supplychain.ledger import (
    _COLUMNS,
    GENESIS_PREV_HASH,
    HASH_MISMATCH,
    MIRROR_BEHIND,
    ROW_MALFORMED,
    ChainReport,
    Ledger,
    LedgerEvent,
    _parse,
    _sealed,
    _tampered,
)
from yakiire.supplychain.store import open_store

__all__ = [
    "APPROVABLE_TIERS",
    "BASELINE_EVENT",
    "DETAIL_KEYS",
    "ROWS_CHANGED",
    "SUBJECT_PREFIX",
    "LedgerHandle",
    "is_baseline_approved",
    "ledger_for",
    "record_baseline_approval",
    "subject_key_for",
]

BASELINE_EVENT: Final = "baseline"
SUBJECT_PREFIX: Final = "baseline:"
DETAIL_KEYS: Final = frozenset({"baseline_sha256", "tier", "ruleset_version", "entries", "reason"})
APPROVABLE_TIERS: Final = ("domain", "external")
ROWS_CHANGED: Final = "rows_changed_during_read"

_HEX: Final = frozenset("0123456789abcdef")
_SHA256_LENGTH: Final = 64
_WHERE_TABLE: Final = "sec_ledger"
_WHERE_OPEN: Final = "security store"
_SELECT: Final = f"SELECT {_COLUMNS} FROM sec_ledger WHERE event = 'baseline' ORDER BY id"
_SELECT_CHAIN: Final = f"SELECT {_COLUMNS} FROM sec_ledger ORDER BY id"
_READ_ONLY: Final = "?mode=ro"
_READ_IMMUTABLE: Final = "?mode=ro&immutable=1"
_WAL_SUFFIX: Final = "-wal"

type _Raw = tuple[object, ...]


@dataclass(frozen=True, slots=True)
class LedgerHandle:
    """A connection and the ledger over it. `close` ends the connection; call it in a `finally`."""

    conn: sqlite3.Connection
    ledger: Ledger

    def close(self) -> None:
        self.conn.close()


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and len(value) == _SHA256_LENGTH and _HEX.issuperset(value)


def _require_sha256(value: object) -> None:
    if not _is_sha256(value):
        raise ValueError("baseline_sha256 must be 64 lowercase hex characters")


def _require_text(name: str, value: object) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty text")


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def subject_key_for(baseline_sha256: str) -> str:
    """The subject key of the approval of the baseline with this hash: `baseline:<hash>`."""
    _require_sha256(baseline_sha256)
    return SUBJECT_PREFIX + baseline_sha256


def record_baseline_approval(
    ledger: Ledger,
    *,
    baseline_sha256: str,
    tier: str,
    ruleset_version: str,
    entries: int,
    actor: str,
    reason: str,
) -> LedgerEvent:
    """Append the approval of one baseline and return the stored event.

    Raises ValueError, appending nothing, for a hash that is not 64 lowercase hex characters, a tier
    other than `domain` and `external`, an empty ruleset or actor, an `entries` that is not a
    non-negative integer or a `reason` that is not text. Store and chain errors are the ledger's.
    """
    subject = subject_key_for(baseline_sha256)
    if tier not in APPROVABLE_TIERS:
        raise ValueError("a baseline approval is for the tier domain or external")
    _require_text("ruleset_version", ruleset_version)
    _require_text("actor", actor)
    if not _is_count(entries):
        raise ValueError("entries must be a non-negative integer")
    if not isinstance(reason, str):
        raise ValueError("reason must be text")
    return ledger.append(
        BASELINE_EVENT,
        subject,
        folder_hash=None,
        tier=None,
        actor=actor,
        detail={
            "baseline_sha256": baseline_sha256,
            "tier": tier,
            "ruleset_version": ruleset_version,
            "entries": entries,
            "reason": reason,
        },
    )


def _baseline_rows(handle: LedgerHandle) -> list[_Raw]:
    return [tuple(row) for row in read_rows(handle.conn, _WHERE_TABLE, _SELECT)]


def _verified(raw: _Raw) -> LedgerEvent:
    """The row as an event whose hash recomputes; `LedgerTampered` for one that is not."""
    event = _parse(raw)
    if event is None:
        found = raw[0] if raw else None
        raise _tampered(ROW_MALFORMED, found if isinstance(found, str) else None)
    if not _sealed(event):
        raise _tampered(HASH_MISMATCH, event.id)
    return event


def _verified_reading(handle: LedgerHandle, report: ChainReport) -> frozenset[_Raw]:
    """The rows `report` is about, read again and held to its row count and head hash;
    `LedgerTampered` when the table no longer holds them."""
    found = read_rows(handle.conn, _WHERE_TABLE, _SELECT_CHAIN)
    rows = [tuple(row) for row in found][: report.rows]
    head = GENESIS_PREV_HASH
    for raw in rows:
        event = _verified(raw)
        if event.prev_hash != head:
            raise _tampered(ROWS_CHANGED, event.id)
        head = event.hash
    if len(rows) != report.rows or head != report.head_hash:
        raise _tampered(ROWS_CHANGED)
    return frozenset(rows)


def _is_approval(
    event: LedgerEvent, *, baseline_sha256: str, tier: str, ruleset_version: str
) -> bool:
    """True when `event` has the exact shape of an approval of this hash, tier and ruleset."""
    if event.folder_hash is not None or event.tier is not None or not event.actor.strip():
        return False
    detail: Mapping[str, object] = event.detail
    if set(detail) != DETAIL_KEYS:
        return False
    found = detail["baseline_sha256"]
    if not _is_sha256(found) or event.subject_key != SUBJECT_PREFIX + str(found):
        return False
    row_tier, row_ruleset = detail["tier"], detail["ruleset_version"]
    if row_tier not in APPROVABLE_TIERS:
        return False
    if not isinstance(row_ruleset, str) or not row_ruleset.strip():
        return False
    if not _is_count(detail["entries"]) or not isinstance(detail["reason"], str):
        return False
    return found == baseline_sha256 and row_tier == tier and row_ruleset == ruleset_version


def is_baseline_approved(
    handle: LedgerHandle, *, baseline_sha256: str, tier: str, ruleset_version: str
) -> bool:
    """True when a `baseline` event of the verified reading approves this hash, tier and ruleset.

    Raises `LedgerTampered` for a chain that does not verify, a mirror that is one line behind, a
    row that is malformed or not sealed, or `baseline` rows that changed during the read;
    `StoreError` for a store that cannot be read; ValueError for a hash that is not 64 lowercase hex
    characters. False means only that no such approval exists.
    """
    _require_sha256(baseline_sha256)
    first = _baseline_rows(handle)
    report = handle.ledger.verify_chain()
    if report.tampered:
        raise _tampered(report.reason or ROW_MALFORMED, report.bad_id)
    if MIRROR_BEHIND in report.warnings:
        raise _tampered(MIRROR_BEHIND)
    if _baseline_rows(handle) != first:
        raise _tampered(ROWS_CHANGED)
    events = [_verified(raw) for raw in first]
    if not _verified_reading(handle, report).issuperset(first):
        raise _tampered(ROWS_CHANGED)
    return any(
        _is_approval(
            event, baseline_sha256=baseline_sha256, tier=tier, ruleset_version=ruleset_version
        )
        for event in events
    )


def _exists(path: Path) -> bool:
    """Whether the final component exists (a link counts, whatever it points at)."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError):
        raise StoreError(_WHERE_OPEN, "the store cannot be examined") from None
    return True


def _holds_wal_frames(database: Path) -> bool:
    """True unless the write-ahead log is absent or empty (a log that cannot be examined holds)."""
    try:
        return os.stat(f"{database}{_WAL_SUFFIX}").st_size > 0
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True


def _open_read_only(database: Path) -> sqlite3.Connection:
    mode = _READ_ONLY if _holds_wal_frames(database) else _READ_IMMUTABLE
    try:
        return sqlite3.connect(database.as_uri() + mode, uri=True, timeout=BUSY_TIMEOUT_MS / 1000)
    except (sqlite3.Error, ValueError):
        raise StoreError(_WHERE_OPEN, "the store cannot be opened") from None


def ledger_for(home: Path, clock: Clock, ids: IdSource, *, write: bool) -> LedgerHandle | None:
    """The ledger of the yakiire `home`, for a read or for a write.

    `write=True` opens (creating if needed) the store like `store.open_store`, and the mirror and
    its folder are made by the first append. `write=False` returns None when `yakiire.db` does not
    exist and otherwise opens it read-only (see the module text): it never creates the database, the
    folder `security` or the mirror, and a mirror that is missing reads as empty and fails the
    chain. `home` must be absolute (ValueError); a store that cannot be examined or opened is
    `StoreError`.
    """
    if not home.is_absolute():
        raise ValueError("home must be an absolute path")
    mirror = ledger_mirror_path(home)
    if write:
        conn = open_store(home)
        return LedgerHandle(conn, Ledger(conn, mirror, clock, ids))
    database = store_file_path(home)
    if not _exists(database):
        return None
    conn = _open_read_only(database)
    return LedgerHandle(conn, Ledger(conn, mirror, clock, ids))

"""Builders for the ledger tests of S12 step 5: a store, a ledger, clocks, and an independent hash.

The code under test (`yakiire.supplychain.ledger`) is imported inside the builders and the test
bodies, never at the top of a file, so that each test fails on its own while the module is absent.
`canonical`, `digest` and `expected_line` are the tests' own few lines of the canonical form of
S12 4.2: they share no code with the ledger, so a change of the form in one place shows in the
other.
"""

import hashlib
import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from tests.contracts.w2_pins import BASIC_FOLDER_HASH
from yakiire.core.clock import FixedClock, parse_utc
from yakiire.core.db import open_db
from yakiire.core.ids import UlidGenerator

if TYPE_CHECKING:
    from yakiire.core.clock import Clock
    from yakiire.supplychain.ledger import IdSource, Ledger, LedgerEvent

GENESIS: Final = "0" * 64
GOLDEN_1: Final = "f93e11b34db4725775e76e1e80d8124f8b8a0812cf48b80533c5d4671c22eb34"
GOLDEN_2: Final = "9800974b123466eb2522db584d4101d48b1c43a3a7f1fe98196f09685c96c876"
ID_1: Final = "01KB0000000000000000000001"
ID_2: Final = "01KB0000000000000000000002"
T0: Final = parse_utc("2026-11-26T10:00:00Z")
MINUTE: Final = 60_000
BASIC: Final = BASIC_FOLDER_HASH
SUBJECT: Final = "skill:basic@local"
COLUMNS: Final = (
    "id",
    "ts",
    "event",
    "subject_key",
    "folder_hash",
    "tier",
    "actor",
    "detail_json",
    "prev_hash",
    "hash",
)
MAX_RANDOM: Final = (1 << 80) - 1
MAX_MS: Final = (1 << 48) - 1
_ALPHABET: Final = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_ID_PREFIX: Final = "01KB" + "0" * 20


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def body_of(row: Mapping[str, Any]) -> dict[str, Any]:
    """The hashed form of a stored row: every column but `hash`, with the detail parsed."""
    body = {key: row[key] for key in COLUMNS if key not in ("detail_json", "hash")}
    body["detail"] = json.loads(row["detail_json"])
    return body


def digest(row: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical(body_of(row))).hexdigest()


def expected_line(row: Mapping[str, Any]) -> bytes:
    """The mirror line a stored row must have, without the line end."""
    return canonical({**body_of(row), "hash": row["hash"]})


def sealed(row: Mapping[str, Any]) -> dict[str, Any]:
    return {**row, "hash": digest(row)}


def ulid_of_value(value: int) -> str:
    chars = []
    for _ in range(26):
        chars.append(_ALPHABET[value & 31])
        value >>= 5
    return "".join(reversed(chars))


def value_of(ulid: str) -> int:
    result = 0
    for char in ulid:
        result = (result << 5) | _ALPHABET.index(char)
    return result


def spaced_id(index: int) -> str:
    """01KB...10, 01KB...20, ...: ids with room between them for an edit that keeps the order."""
    return f"{_ID_PREFIX}{10 * index:02d}"


class ScriptedIds:
    def __init__(self, *ids: str) -> None:
        self._ids = list(ids)

    def new(self) -> str:
        return self._ids.pop(0)


class StepClock:
    """Each reading is `step_ms` later than the one before; the first is `start_ms`."""

    def __init__(self, start_ms: int, step_ms: int = MINUTE) -> None:
        self._next = start_ms
        self._step = step_ms

    def now_ms(self) -> int:
        current = self._next
        self._next += self._step
        return current


@dataclass
class Store:
    conn: sqlite3.Connection
    db_path: Path
    mirror: Path


def make_store(tmp_path: Path) -> Store:
    db_path = tmp_path / "state" / "yakiire.db"
    return Store(open_db(db_path), db_path, tmp_path / "state" / "security" / "ledger.jsonl")


def open_ledger(
    store: Store,
    *,
    clock: "Clock | None" = None,
    ids: "IdSource | None" = None,
    conn: sqlite3.Connection | None = None,
) -> "Ledger":
    from yakiire.supplychain.ledger import Ledger

    use_clock = clock if clock is not None else StepClock(T0)
    use_ids = ids if ids is not None else UlidGenerator(FixedClock(T0))
    return Ledger(conn if conn is not None else store.conn, store.mirror, use_clock, use_ids)


def fill(ledger: "Ledger", count: int, *, event: str = "scan") -> "list[LedgerEvent]":
    return [
        ledger.append(
            event,
            f"skill:s{index}@local",
            folder_hash=BASIC,
            tier="external",
            actor="local",
            detail={"n": index},
        )
        for index in range(count)
    ]


def six_events(store: Store) -> "list[LedgerEvent]":
    """Six events with ids 10, 20, ... 60 and one minute between them."""
    ids = ScriptedIds(*(spaced_id(index) for index in range(1, 7)))
    return fill(open_ledger(store, ids=ids), 6)


def stored_rows(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    cursor = conn.execute(f"SELECT {', '.join(COLUMNS)} FROM sec_ledger ORDER BY id")
    return [dict(zip(COLUMNS, row, strict=True)) for row in cursor.fetchall()]


def mirror_lines(path: Path) -> list[bytes]:
    if not path.exists():
        return []
    return path.read_bytes().split(b"\n")[:-1]


def edit_column(conn: sqlite3.Connection, row_id: str, column: str, value: object) -> None:
    conn.execute(f"UPDATE sec_ledger SET {column} = ? WHERE id = ?", (value, row_id))
    conn.commit()


def delete_row(conn: sqlite3.Connection, row_id: str) -> None:
    conn.execute("DELETE FROM sec_ledger WHERE id = ?", (row_id,))
    conn.commit()


def insert_row(conn: sqlite3.Connection, row: Mapping[str, Any]) -> None:
    conn.execute(
        f"INSERT INTO sec_ledger ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})",
        tuple(row[column] for column in COLUMNS),
    )
    conn.commit()


def approve_row(
    *,
    row_id: str,
    prev_hash: str,
    actor: str = "mallory",
    tier: str = "external",
    folder_hash: str = BASIC,
) -> dict[str, Any]:
    """An `approve` row with the right own hash for the given link: what a forger can compute."""
    return sealed(
        {
            "id": row_id,
            "ts": "2026-11-26T12:00:00Z",
            "event": "approve",
            "subject_key": SUBJECT,
            "folder_hash": folder_hash,
            "tier": tier,
            "actor": actor,
            "detail_json": '{"note":"forged"}',
            "prev_hash": prev_hash,
        }
    )

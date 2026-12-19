"""S12 step 5 (S12 4.2, 6.4): the two ledger goldens and the canonical form of a stored event.

Event 1 (`install`, id ...01) hashes to f93e11b3... and event 2 (`approve`, id ...02, actor alice,
prev_hash = event 1) to 9800974b...; the genesis `prev_hash` is 64 zeros. The tests recompute both
with their own canonical-JSON function (`ledger_support.canonical`: sorted keys, `(",", ":")`,
`ensure_ascii=False`), compare the stored row, the returned event and the mirror line with it, and
pin that non-ASCII text is hashed as UTF-8 and never as `\\u` escapes.
"""

import json
from pathlib import Path
from typing import TYPE_CHECKING

from tests.supplychain.ledger_support import (
    BASIC,
    GENESIS,
    GOLDEN_1,
    GOLDEN_2,
    ID_1,
    ID_2,
    SUBJECT,
    T0,
    ScriptedIds,
    StepClock,
    Store,
    digest,
    expected_line,
    make_store,
    open_ledger,
    stored_rows,
)

if TYPE_CHECKING:
    from yakiire.supplychain.ledger import LedgerEvent


def _golden_pair(tmp_path: Path) -> "tuple[Store, LedgerEvent, LedgerEvent]":
    store = make_store(tmp_path)
    ledger = open_ledger(store, clock=StepClock(T0), ids=ScriptedIds(ID_1, ID_2))
    first = ledger.append(
        "install",
        SUBJECT,
        folder_hash=BASIC,
        tier="external",
        actor="local",
        detail={"decision": "ask"},
    )
    second = ledger.append(
        "approve",
        SUBJECT,
        folder_hash=BASIC,
        tier="external",
        actor="alice",
        detail={"note": "reviewed scripts/run.sh"},
    )
    return store, first, second


def test_event_1_hashes_to_the_golden_and_links_to_the_genesis(tmp_path: Path) -> None:
    _, first, _ = _golden_pair(tmp_path)
    assert first.id == ID_1
    assert first.ts == "2026-11-26T10:00:00Z"
    assert first.prev_hash == GENESIS
    assert first.hash == GOLDEN_1


def test_event_2_hashes_to_the_golden_and_links_to_event_1(tmp_path: Path) -> None:
    _, _, second = _golden_pair(tmp_path)
    assert second.id == ID_2
    assert second.ts == "2026-11-26T10:01:00Z"
    assert second.prev_hash == GOLDEN_1
    assert second.hash == GOLDEN_2


def test_the_stored_rows_recompute_to_the_goldens_with_the_testers_own_function(
    tmp_path: Path,
) -> None:
    store, _, _ = _golden_pair(tmp_path)
    rows = stored_rows(store.conn)
    assert [digest(row) for row in rows] == [GOLDEN_1, GOLDEN_2]
    assert [row["hash"] for row in rows] == [GOLDEN_1, GOLDEN_2]
    assert [row["prev_hash"] for row in rows] == [GENESIS, GOLDEN_1]


def test_the_mirror_holds_the_canonical_line_of_each_event(tmp_path: Path) -> None:
    store, _, _ = _golden_pair(tmp_path)
    rows = stored_rows(store.conn)
    assert store.mirror.read_bytes() == b"".join(expected_line(row) + b"\n" for row in rows)
    first = json.loads(store.mirror.read_bytes().split(b"\n")[0])
    assert first["hash"] == GOLDEN_1
    assert first["detail"] == {"decision": "ask"}


def test_detail_is_stored_as_canonical_json_text(tmp_path: Path) -> None:
    store, _, _ = _golden_pair(tmp_path)
    rows = stored_rows(store.conn)
    assert rows[0]["detail_json"] == '{"decision":"ask"}'
    assert rows[1]["detail_json"] == '{"note":"reviewed scripts/run.sh"}'


def test_non_ascii_text_is_hashed_as_utf8_and_never_as_escapes(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    event = open_ledger(store).append(
        "approve",
        "skill:café@local",
        folder_hash=BASIC,
        tier="external",
        actor="zoë",
        detail={"note": "résumé ✓", "ключ": "значение"},
    )
    row = stored_rows(store.conn)[0]
    assert "\\u" not in row["detail_json"]
    assert "résumé" in row["detail_json"]
    assert digest(row) == row["hash"] == event.hash
    mirror = store.mirror.read_bytes()
    assert b"\\u" not in mirror
    assert expected_line(row) + b"\n" == mirror
    escaped = json.dumps(
        {
            "actor": row["actor"],
            "detail": json.loads(row["detail_json"]),
            "event": row["event"],
            "folder_hash": row["folder_hash"],
            "id": row["id"],
            "prev_hash": row["prev_hash"],
            "subject_key": row["subject_key"],
            "tier": row["tier"],
            "ts": row["ts"],
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    assert "\\u" in escaped  # the form that the ledger must not use

"""S12 step 5 (S12 5.8, 6.4): the tamper table of `verify_chain`.

`verify_chain` walks `sec_ledger` in `id` order and names the FIRST bad `id` with a reason: the
link to the previous hash (`prev_hash_mismatch`), the hash of the row itself (`hash_mismatch`), the
mirror line (`mirror_line_mismatch`, `mirror_truncated`, `mirror_extra`), a row that cannot be read
as an event (`row_malformed`) and the external anchor (`anchor_mismatch`). A mirror exactly one line
behind is the warning `mirror_behind` and never tamper (the crash window, test_ledger_mirror.py).

The table over six events (ids 10 ... 60): each of the ten columns edited in turn on the third
event, a deleted middle row, two rows with swapped ids, the mirror truncated, a line edited, a blank
line, a line added, and the anchor. Each case is built so that a verifier that skips the link
comparison, compares only the length of the mirror, escapes non-ASCII text, or orders by `ts`
instead of `id` gives another answer (the first two here, the others in test_ledger_golden.py and
test_ledger_ids.py).

The third fix round adds the type refusal of the two nullable text columns: a BLOB in `folder_hash`
or `tier` (the table has no typeof CHECK on them) is `row_malformed` for `verify_chain` and for the
heal of an append, also when a forger re-seals the hash and the mirror line over `str(blob)`; a
parser that accepts the blob gives `hash_mismatch` for a plain edit and passes the re-sealed row.
"""

from pathlib import Path

import pytest

from tests.supplychain.ledger_support import (
    SUBJECT,
    Store,
    canonical,
    delete_row,
    edit_column,
    expected_line,
    make_store,
    mirror_lines,
    open_ledger,
    sealed,
    six_events,
    spaced_id,
    stored_rows,
)

THIRD = 2
NEW_VALUES = {
    "ts": "2026-11-26T11:11:11Z",
    "event": "verify",
    "subject_key": "skill:other@local",
    "folder_hash": "f" * 64,
    "tier": "core",
    "actor": "mallory",
    "detail_json": '{"n":99}',
    "prev_hash": "1" * 64,
    "hash": "2" * 64,
}


def _write_mirror(store: Store, lines: list[bytes]) -> None:
    store.mirror.write_bytes(b"".join(line + b"\n" for line in lines))


@pytest.mark.parametrize("column", ["id", *NEW_VALUES])
def test_editing_any_stored_field_names_that_row_first(tmp_path: Path, column: str) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    target = events[THIRD].id
    value = f"{target[:-1]}1" if column == "id" else NEW_VALUES[column]
    edit_column(store.conn, target, column, value)
    report = open_ledger(store).verify_chain()
    assert not report.ok
    assert report.bad_id == (value if column == "id" else target)
    assert report.reason == ("prev_hash_mismatch" if column == "prev_hash" else "hash_mismatch")


def test_deleting_a_middle_row_names_the_row_after_it_by_its_broken_link(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    delete_row(store.conn, events[THIRD].id)
    report = open_ledger(store).verify_chain()
    assert (report.ok, report.bad_id, report.reason) == (
        False,
        events[THIRD + 1].id,
        "prev_hash_mismatch",
    )


def test_two_rows_with_swapped_ids_are_named_at_the_first_position(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    first, second = events[THIRD].id, events[THIRD + 1].id
    store.conn.execute("UPDATE sec_ledger SET id = 'tmp' WHERE id = ?", (first,))
    store.conn.execute("UPDATE sec_ledger SET id = ? WHERE id = ?", (first, second))
    store.conn.execute("UPDATE sec_ledger SET id = ? WHERE id = 'tmp'", (second,))
    store.conn.commit()
    report = open_ledger(store).verify_chain()
    assert (report.ok, report.bad_id, report.reason) == (False, first, "prev_hash_mismatch")


def test_a_row_that_is_not_an_event_is_malformed_and_named(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    edit_column(store.conn, events[THIRD].id, "detail_json", "[1]")
    report = open_ledger(store).verify_chain()
    assert (report.bad_id, report.reason) == (events[THIRD].id, "row_malformed")
    edit_column(store.conn, events[THIRD].id, "detail_json", '{"n":2}')
    edit_column(store.conn, events[THIRD].id, "actor", b"bytes")
    report = open_ledger(store).verify_chain()
    assert (report.bad_id, report.reason) == (events[THIRD].id, "row_malformed")
    edit_column(store.conn, events[THIRD].id, "actor", "local")
    assert open_ledger(store).verify_chain().ok
    edit_column(store.conn, events[-1].id, "id", "not-a-ulid")
    report = open_ledger(store).verify_chain()
    assert (report.bad_id, report.reason) == ("not-a-ulid", "row_malformed")


def _head_with_a_blob(store: Store, column: str, *, resealed: bool) -> str:
    """Put a BLOB into `folder_hash` or `tier` of the head row (the table has no typeof CHECK on
    them) and return that row's id. With `resealed` the row also gets the hash and the mirror line
    that a forger computes over the text form of the blob, `str(blob)`, so that the row passes every
    other check of the walk and only its type can refuse it."""
    head = stored_rows(store.conn)[-1]
    edit_column(store.conn, head["id"], column, b"\x00\xffsmuggled")
    if resealed:
        forged = sealed({**head, column: str(b"\x00\xffsmuggled")})
        edit_column(store.conn, head["id"], "hash", forged["hash"])
        lines = mirror_lines(store.mirror)
        _write_mirror(store, [*lines[:-1], expected_line(forged)])
    return str(head["id"])


@pytest.mark.parametrize("resealed", [False, True])
@pytest.mark.parametrize("column", ["folder_hash", "tier"])
def test_a_blob_in_a_text_column_is_a_malformed_row_not_a_hash_mismatch(
    tmp_path: Path, column: str, resealed: bool
) -> None:
    store = make_store(tmp_path)
    six_events(store)
    head_id = _head_with_a_blob(store, column, resealed=resealed)
    report = open_ledger(store).verify_chain()
    assert (report.ok, report.bad_id, report.reason) == (False, head_id, "row_malformed")


@pytest.mark.parametrize("resealed", [False, True])
@pytest.mark.parametrize("column", ["folder_hash", "tier"])
def test_the_heal_refuses_an_append_over_a_blob_in_a_text_column_and_writes_nothing(
    tmp_path: Path, column: str, resealed: bool
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    six_events(store)
    _head_with_a_blob(store, column, resealed=resealed)
    before_rows, before_mirror = stored_rows(store.conn), store.mirror.read_bytes()
    with pytest.raises(LedgerTampered, match="row_malformed"):
        open_ledger(store).append(
            "scan", SUBJECT, folder_hash=None, tier=None, actor="local", detail={}
        )
    assert stored_rows(store.conn) == before_rows
    assert store.mirror.read_bytes() == before_mirror


def test_a_mirror_one_line_behind_is_a_warning_and_never_tamper(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    six_events(store)
    _write_mirror(store, mirror_lines(store.mirror)[:-1])
    report = open_ledger(store).verify_chain()
    assert report.ok
    assert (report.warnings, report.bad_id, report.reason) == (("mirror_behind",), None, None)


@pytest.mark.parametrize("kept", [4, 3, 1, 0])
def test_a_mirror_two_or_more_lines_behind_is_tamper_naming_the_first_unmirrored_row(
    tmp_path: Path, kept: int
) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    _write_mirror(store, mirror_lines(store.mirror)[:kept])
    report = open_ledger(store).verify_chain()
    assert (report.ok, report.bad_id, report.reason) == (False, events[kept].id, "mirror_truncated")


def test_a_deleted_mirror_under_several_rows_is_tamper_and_under_one_row_a_warning(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    store.mirror.unlink()
    report = open_ledger(store).verify_chain()
    assert (report.ok, report.bad_id, report.reason) == (False, events[0].id, "mirror_truncated")
    for event in events[1:]:
        delete_row(store.conn, event.id)
    assert open_ledger(store).verify_chain().warnings == ("mirror_behind",)


def test_an_edited_mirror_line_with_the_same_line_count_is_named(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    lines = mirror_lines(store.mirror)
    lines[THIRD] = lines[THIRD].replace(b'"actor":"local"', b'"actor":"zzzzz"')
    _write_mirror(store, lines)
    report = open_ledger(store).verify_chain()
    assert (report.ok, report.bad_id, report.reason) == (
        False,
        events[THIRD].id,
        "mirror_line_mismatch",
    )


def test_two_swapped_mirror_lines_and_a_blank_line_are_named_at_the_first_difference(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    original = mirror_lines(store.mirror)
    swapped = list(original)
    swapped[THIRD], swapped[THIRD + 1] = swapped[THIRD + 1], swapped[THIRD]
    _write_mirror(store, swapped)
    assert open_ledger(store).verify_chain().bad_id == events[THIRD].id
    _write_mirror(store, [*original[:3], b"", *original[3:]])
    report = open_ledger(store).verify_chain()
    assert (report.bad_id, report.reason) == (events[3].id, "mirror_line_mismatch")


def test_an_extra_mirror_line_is_tamper_and_names_the_id_it_carries_when_it_has_one(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    six_events(store)
    original = store.mirror.read_bytes()
    store.mirror.write_bytes(original + b"garbage\n")
    report = open_ledger(store).verify_chain()
    assert (report.ok, report.bad_id, report.reason) == (False, None, "mirror_extra")
    extra_id = spaced_id(9)
    store.mirror.write_bytes(original + canonical({"id": extra_id, "x": 1}) + b"\n")
    report = open_ledger(store).verify_chain()
    assert (report.bad_id, report.reason) == (extra_id, "mirror_extra")
    store.mirror.write_bytes(original + b"partial")
    report = open_ledger(store).verify_chain()
    assert (report.ok, report.reason) == (False, "mirror_extra")


def test_a_deleted_last_row_leaves_an_extra_mirror_line(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    delete_row(store.conn, events[-1].id)
    report = open_ledger(store).verify_chain()
    assert (report.ok, report.bad_id, report.reason) == (False, events[-1].id, "mirror_extra")


def test_the_anchor_must_equal_the_head_hash(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    ledger = open_ledger(store)
    assert ledger.verify_chain(anchor=events[-1].hash).ok
    assert ledger.verify_chain(anchor=f" {events[-1].hash.upper()}\n").ok
    wrong = ledger.verify_chain(anchor="0" * 64)
    assert (wrong.ok, wrong.bad_id, wrong.reason) == (False, events[-1].id, "anchor_mismatch")
    rewound = ledger.verify_chain(anchor=events[3].hash)
    assert (rewound.ok, rewound.reason) == (False, "anchor_mismatch")
    assert ledger.verify_chain(anchor="not a hash").reason == "anchor_mismatch"


def test_the_anchor_of_an_empty_ledger_is_the_genesis(tmp_path: Path) -> None:
    ledger = open_ledger(make_store(tmp_path))
    assert ledger.verify_chain(anchor="0" * 64).ok
    assert ledger.verify_chain(anchor="1" * 64).reason == "anchor_mismatch"


def test_a_tail_deleted_together_with_its_mirror_line_shows_only_against_the_anchor(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    delete_row(store.conn, events[-1].id)
    _write_mirror(store, mirror_lines(store.mirror)[:-1])
    ledger = open_ledger(store)
    assert ledger.verify_chain().ok  # the residual of an unkeyed chain (S12 5.8)
    report = ledger.verify_chain(anchor=events[-1].hash)
    assert (report.ok, report.bad_id, report.reason) == (False, events[-2].id, "anchor_mismatch")


def test_a_tamper_before_any_mirror_difference_is_reported_first(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    events = six_events(store)
    lines = mirror_lines(store.mirror)
    lines[4] = lines[4].replace(b'"actor":"local"', b'"actor":"zzzzz"')
    _write_mirror(store, lines)
    edit_column(store.conn, events[1].id, "tier", "core")
    report = open_ledger(store).verify_chain()
    assert (report.bad_id, report.reason) == (events[1].id, "hash_mismatch")

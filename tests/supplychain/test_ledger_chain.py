"""S12 step 5 (S12 4.2, 5.8, S12G-4): appending, the chain, the approvals and what is stored.

What is pinned: the event names are the CHECK list of the table; an append is one `BEGIN IMMEDIATE`
transaction that reads the head before it inserts; a connection with an open transaction is refused;
an event is a frozen value; free text (`note`, `reason`) is redacted before storage and nothing else
is touched; the default actor is `--as`, then `$YAKIIRE_ACTOR`, then `local` and never the OS
account; `approvals_for` returns exactly the `approve` events of one (hash, tier) pair and raises
`LedgerTampered` whenever the chain up to the last of them does not verify (a forged row with a made
up hash, with a wrong link, an edited mirror line); two appenders at once keep the chain linear.
The limit that no unkeyed chain can remove is pinned too: a forger who recomputes hash, link and
mirror line extends the chain undetected, and only the external anchor reveals it.
"""

import dataclasses
import os
import re
import threading
from collections.abc import MutableMapping
from pathlib import Path
from typing import TYPE_CHECKING, cast

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    GENESIS,
    SUBJECT,
    approve_row,
    edit_column,
    expected_line,
    fill,
    insert_row,
    make_store,
    mirror_lines,
    open_ledger,
    six_events,
    stored_rows,
    ulid_of_value,
    value_of,
)
from yakiire.core.clock import SystemClock
from yakiire.core.db import open_db
from yakiire.core.ids import UlidGenerator
from yakiire.core.redact import redact_text

if TYPE_CHECKING:
    from yakiire.supplychain.ledger import Ledger
    from yakiire.supplychain.views import ApprovalSource

TOKEN = "".join(("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"))
OTHER_HASH = "f" * 64


def _approve(
    ledger: "Ledger", actor: str, *, folder_hash: str = BASIC, tier: str = "external"
) -> None:
    ledger.append(
        "approve", SUBJECT, folder_hash=folder_hash, tier=tier, actor=actor, detail={"by": actor}
    )


def test_an_empty_ledger_verifies_and_its_head_is_the_genesis(tmp_path: Path) -> None:
    report = open_ledger(make_store(tmp_path)).verify_chain()
    assert report.ok
    assert (report.rows, report.head_hash, report.warnings) == (0, GENESIS, ())


def test_events_chain_from_the_genesis_and_the_report_names_the_head(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    events = fill(ledger, 5)
    assert events[0].prev_hash == GENESIS
    assert [e.prev_hash for e in events[1:]] == [e.hash for e in events[:-1]]
    report = ledger.verify_chain()
    assert report.ok
    assert (report.rows, report.head_hash, report.warnings) == (5, events[-1].hash, ())
    assert [row["id"] for row in stored_rows(store.conn)] == sorted(e.id for e in events)


def test_the_event_names_are_exactly_the_check_list_of_the_table(tmp_path: Path) -> None:
    from yakiire.supplychain.ledger import EVENTS

    store = make_store(tmp_path)
    row = store.conn.execute("SELECT sql FROM sqlite_master WHERE name = 'sec_ledger'").fetchone()
    match = re.search(r"event IN \(([^)]*)\)", row[0])
    assert match is not None
    assert tuple(re.findall(r"'([a-z_]+)'", match.group(1))) == EVENTS
    ledger = open_ledger(store)
    for name in EVENTS:
        ledger.append(name, SUBJECT, folder_hash=None, tier=None, actor="local", detail={})
    assert ledger.verify_chain().rows == len(EVENTS)


@pytest.mark.parametrize("name", ["", "approved", "APPROVE", "approve ", "install\n"])
def test_an_unknown_event_name_stores_nothing(tmp_path: Path, name: str) -> None:
    store = make_store(tmp_path)
    with pytest.raises(ValueError, match="event"):
        open_ledger(store).append(
            name, SUBJECT, folder_hash=None, tier=None, actor="local", detail={}
        )
    assert stored_rows(store.conn) == []


@pytest.mark.parametrize(
    ("subject", "actor"), [("", "local"), ("  ", "local"), (SUBJECT, ""), (SUBJECT, " ")]
)
def test_an_empty_subject_or_actor_stores_nothing(tmp_path: Path, subject: str, actor: str) -> None:
    store = make_store(tmp_path)
    with pytest.raises(ValueError, match="non-empty"):
        open_ledger(store).append(
            "scan", subject, folder_hash=None, tier=None, actor=actor, detail={}
        )
    assert stored_rows(store.conn) == []


def test_a_detail_that_is_not_json_stores_nothing(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    for detail in ({"x": float("nan")}, {"x": object()}, {"x": {1, 2}}):
        with pytest.raises(ValueError, match="detail"):
            ledger.append("scan", SUBJECT, folder_hash=None, tier=None, actor="a", detail=detail)
    assert stored_rows(store.conn) == []


def test_append_is_one_begin_immediate_transaction_that_reads_the_head_first(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    statements: list[str] = []
    store.conn.set_trace_callback(statements.append)
    fill(ledger, 1)
    store.conn.set_trace_callback(None)
    upper = [text.strip().upper() for text in statements]
    assert upper.count("BEGIN IMMEDIATE") == 1
    assert upper.count("COMMIT") == 1
    begin = upper.index("BEGIN IMMEDIATE")
    insert = next(i for i, text in enumerate(upper) if text.startswith("INSERT INTO SEC_LEDGER"))
    commit = upper.index("COMMIT")
    reads = [
        i for i, text in enumerate(upper) if text.startswith("SELECT") and "SEC_LEDGER" in text
    ]
    assert reads
    assert begin < min(reads) < insert < commit


def test_a_connection_with_an_open_transaction_is_refused_and_left_alone(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import StoreError

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    store.conn.execute("BEGIN")
    with pytest.raises(StoreError):
        fill(ledger, 1)
    assert store.conn.in_transaction
    store.conn.rollback()
    assert stored_rows(store.conn) == []


def test_an_event_is_a_frozen_value_with_a_read_only_detail(tmp_path: Path) -> None:
    event = fill(open_ledger(make_store(tmp_path)), 1)[0]
    for name in ("actor", "hash", "detail"):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(event, name, "changed")
    with pytest.raises(TypeError):
        cast(MutableMapping[str, object], event.detail)["n"] = 99
    assert event.detail == {"n": 0}


def test_free_text_is_redacted_before_it_is_stored_and_nothing_else_is(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    assert redact_text(TOKEN) != TOKEN  # the fixture is a token the redactor knows
    detail = {"note": f"see {TOKEN}", "reason": f"{TOKEN} leaked", "baseline_sha256": BASIC, "n": 3}
    event = open_ledger(store).append(
        "baseline", SUBJECT, folder_hash=BASIC, tier="external", actor="alice", detail=detail
    )
    row = stored_rows(store.conn)[0]
    assert TOKEN not in row["detail_json"]
    assert TOKEN.encode() not in store.mirror.read_bytes()
    assert TOKEN not in str(event.detail)
    assert event.detail["baseline_sha256"] == BASIC
    assert event.detail["n"] == 3
    assert event.detail["note"] == redact_text(f"see {TOKEN}")
    assert detail["note"] == f"see {TOKEN}"  # the caller's mapping is not changed


def test_the_default_actor_is_as_then_the_environment_then_local_never_the_os_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import getpass
    import pwd

    from yakiire.supplychain.ledger import resolve_actor

    def refuse(*args: object, **kwargs: object) -> str:
        raise AssertionError("the OS account was read")

    monkeypatch.setattr(getpass, "getuser", refuse)
    monkeypatch.setattr(pwd, "getpwuid", refuse)
    monkeypatch.setattr(os, "getlogin", refuse)
    assert resolve_actor("alice", {"YAKIIRE_ACTOR": "bob"}) == "alice"
    assert resolve_actor(None, {"YAKIIRE_ACTOR": "bob"}) == "bob"
    assert resolve_actor(None, {}) == "local"
    assert resolve_actor("  ", {"YAKIIRE_ACTOR": ""}) == "local"
    assert resolve_actor(" alice ", {}) == "alice"


def test_approvals_for_returns_only_the_approve_events_of_exactly_that_pair(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    _approve(ledger, "alice")
    _approve(ledger, "bob")
    _approve(ledger, "alice")
    _approve(ledger, "carol", tier="core")
    _approve(ledger, "dave", folder_hash=OTHER_HASH)
    ledger.append("scan", SUBJECT, folder_hash=BASIC, tier="external", actor="erin", detail={})
    ledger.append("baseline", SUBJECT, folder_hash=BASIC, tier="external", actor="gil", detail={})
    source: ApprovalSource = ledger
    found = source.approvals_for(BASIC, "external")
    assert [e.actor for e in found] == ["alice", "bob", "alice"]
    assert len({e.actor for e in found}) == 2  # the approval count is the distinct actors
    assert [e.id for e in found] == sorted(e.id for e in found)
    assert {e.event for e in found} == {"approve"}
    assert [e.actor for e in source.approvals_for(BASIC, "core")] == ["carol"]
    assert source.approvals_for(BASIC, "domain") == ()
    assert source.approvals_for("e" * 64, "external") == ()


def test_a_forged_approve_row_with_a_made_up_hash_is_refused_with_or_without_a_mirror_line(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    head = fill(ledger, 2)[-1]
    forged = approve_row(row_id=ulid_of_value(value_of(head.id) + 1), prev_hash=head.hash)
    forged["hash"] = "ab" * 32
    insert_row(store.conn, forged)
    with pytest.raises(LedgerTampered, match="hash_mismatch"):
        ledger.approvals_for(BASIC, "external")
    with store.mirror.open("ab") as handle:
        handle.write(expected_line(forged) + b"\n")
    with pytest.raises(LedgerTampered, match="hash_mismatch"):
        ledger.approvals_for(BASIC, "external")


def test_a_forged_approve_row_with_the_right_own_hash_but_a_wrong_link_is_refused(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    head = fill(ledger, 2)[-1]
    forged = approve_row(row_id=ulid_of_value(value_of(head.id) + 1), prev_hash=GENESIS)
    insert_row(store.conn, forged)
    with pytest.raises(LedgerTampered, match="prev_hash_mismatch"):
        ledger.approvals_for(BASIC, "external")


def test_a_forger_who_recomputes_hash_link_and_mirror_line_is_the_limit_the_anchor_reveals(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    head = fill(ledger, 2)[-1]
    forged = approve_row(row_id=ulid_of_value(value_of(head.id) + 1), prev_hash=head.hash)
    insert_row(store.conn, forged)
    with store.mirror.open("ab") as handle:
        handle.write(expected_line(forged) + b"\n")
    assert ledger.verify_chain().ok  # no unkeyed chain can tell: this is why the anchor exists
    assert [e.actor for e in ledger.approvals_for(BASIC, "external")] == ["mallory"]
    report = ledger.verify_chain(anchor=head.hash)
    assert not report.ok
    assert report.reason == "anchor_mismatch"


def test_approvals_for_verifies_the_chain_up_to_the_approving_row_and_no_further(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    events = six_events(store)
    _approve(ledger, "alice")  # the seventh event
    approving = stored_rows(store.conn)[-1]["id"]
    edit_column(store.conn, events[5].id, "actor", "mallory")
    with pytest.raises(LedgerTampered):
        ledger.approvals_for(BASIC, "external")  # a row before the approval was edited
    edit_column(store.conn, events[5].id, "actor", "local")
    assert [e.id for e in ledger.approvals_for(BASIC, "external")] == [approving]
    _approve(ledger, "bob", tier="core")
    edit_column(store.conn, stored_rows(store.conn)[-1]["id"], "actor", "mallory")
    assert [e.id for e in ledger.approvals_for(BASIC, "external")] == [approving]
    assert not ledger.verify_chain().ok  # the later edit is still reported by the full check


def test_an_edited_mirror_line_before_the_approval_refuses_it(tmp_path: Path) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    fill(ledger, 3)
    _approve(ledger, "alice")
    lines = mirror_lines(store.mirror)
    lines[1] = lines[1].replace(b'"actor":"local"', b'"actor":"zzzzz"')
    store.mirror.write_bytes(b"".join(line + b"\n" for line in lines))
    with pytest.raises(LedgerTampered, match="mirror_line_mismatch"):
        ledger.approvals_for(BASIC, "external")


def test_the_error_of_a_tampered_ledger_names_the_reason_and_never_the_content(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import LedgerTampered

    store = make_store(tmp_path)
    ledger = open_ledger(store)
    fill(ledger, 1)
    _approve(ledger, "alice")
    rows = stored_rows(store.conn)
    edit_column(store.conn, rows[1]["id"], "actor", "evil\x1b[31m-" + TOKEN)
    with pytest.raises(LedgerTampered) as caught:
        ledger.approvals_for(BASIC, "external")
    text = str(caught.value)
    assert "hash_mismatch" in text
    assert "\x1b" not in text
    assert TOKEN not in text
    assert rows[1]["id"] in text  # an id that is a well-formed ULID may be named


def test_two_parallel_appenders_keep_the_chain_linear(tmp_path: Path) -> None:
    from yakiire.supplychain.ledger import Ledger

    store = make_store(tmp_path)
    errors: list[Exception] = []

    def work(tag: str) -> None:
        try:
            conn = open_db(store.db_path)
            ledger = Ledger(conn, store.mirror, SystemClock(), UlidGenerator())
            for index in range(15):
                ledger.append(
                    "scan", f"skill:{tag}{index}@local", folder_hash=None, tier=None,
                    actor=tag, detail={"i": index},
                )  # fmt: skip
            conn.close()
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(tag,)) for tag in ("a", "b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    rows = stored_rows(store.conn)
    assert len(rows) == 30
    assert rows[0]["prev_hash"] == GENESIS
    assert all(rows[i]["prev_hash"] == rows[i - 1]["hash"] for i in range(1, 30))
    assert mirror_lines(store.mirror) == [expected_line(row) for row in rows]
    report = open_ledger(store).verify_chain()
    assert report.ok
    assert report.warnings == ()

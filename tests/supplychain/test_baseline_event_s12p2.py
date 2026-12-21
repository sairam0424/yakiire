"""S12G-3 (D-7): the approval of a scan baseline in the ledger, and the one chain-verified reader.

A baseline file may suppress findings only if a `baseline` event of the home ledger approves its
sha256 for the scan tier and ruleset, and the chain vouches for that row. The event shape is written
out here as plain literals (`baseline:<hash>`, five detail keys), so a change of the shape in
`baseline_event.py` shows in this file. The reader reads and verifies; it never creates a file. The
code under test is imported inside the test bodies, so that each test fails on its own while the
module is absent.
"""

import dataclasses
import hashlib
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    COLUMNS,
    GENESIS,
    ID_1,
    SUBJECT,
    T0,
    StepClock,
    Store,
    canonical,
    delete_row,
    edit_column,
    expected_line,
    insert_row,
    make_store,
    mirror_lines,
    open_ledger,
    sealed,
    stored_rows,
    ulid_of_value,
    value_of,
)
from yakiire.core.clock import FixedClock
from yakiire.core.ids import UlidGenerator
from yakiire.supplychain.errors import LedgerTampered, StoreError

if TYPE_CHECKING:
    from yakiire.supplychain.baseline_event import LedgerHandle
    from yakiire.supplychain.ledger import ChainReport, Ledger, LedgerEvent

SHA = hashlib.sha256(b"baseline one").hexdigest()
OTHER = hashlib.sha256(b"baseline two").hexdigest()
RULESET = "1.0.0-test"
SUBJECT_OF_SHA = f"baseline:{SHA}"
TOKEN = "".join(("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"))
Rows = list[dict[str, Any]]


def _good(**changes: object) -> dict[str, object]:
    detail: dict[str, object] = {
        "baseline_sha256": SHA,
        "tier": "domain",
        "ruleset_version": RULESET,
        "entries": 3,
        "reason": "reviewed",
    }
    detail.update(changes)
    return detail


def _without(key: str) -> dict[str, object]:
    return {name: value for name, value in _good().items() if name != key}


def _approve(
    store: Store,
    *,
    sha: str = SHA,
    tier: str = "domain",
    ruleset: str = RULESET,
    entries: int = 3,
    actor: str = "alice",
    reason: str = "reviewed",
) -> "LedgerEvent":
    from yakiire.supplychain.baseline_event import record_baseline_approval

    return record_baseline_approval(
        open_ledger(store),
        baseline_sha256=sha,
        tier=tier,
        ruleset_version=ruleset,
        entries=entries,
        actor=actor,
        reason=reason,
    )


def _handle(store: Store) -> "LedgerHandle":
    from yakiire.supplychain.baseline_event import ledger_for

    found = ledger_for(
        store.db_path.parent, StepClock(T0), UlidGenerator(FixedClock(T0)), write=False
    )
    assert found is not None
    return found


def _approved(
    store: Store, *, sha: str = SHA, tier: str = "domain", ruleset: str = RULESET
) -> bool:
    from yakiire.supplychain.baseline_event import is_baseline_approved

    handle = _handle(store)
    try:
        return is_baseline_approved(handle, baseline_sha256=sha, tier=tier, ruleset_version=ruleset)
    finally:
        handle.close()


def _listing(folder: Path) -> list[str]:
    return sorted(str(each.relative_to(folder)) for each in folder.rglob("*"))


def _file_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _three(store: Store) -> Rows:
    """scan, baseline approval, scan: three rows and three mirror lines."""
    from yakiire.supplychain.baseline_event import record_baseline_approval

    ledger = open_ledger(store)
    for subject in ("scan:r1",):
        ledger.append("scan", subject, folder_hash=None, tier=None, actor="local", detail={"n": 1})
    record_baseline_approval(
        ledger,
        baseline_sha256=SHA,
        tier="domain",
        ruleset_version=RULESET,
        entries=3,
        actor="alice",
        reason="reviewed",
    )
    ledger.append("scan", "scan:r2", folder_hash=None, tier=None, actor="local", detail={"n": 2})
    return stored_rows(store.conn)


def _forge(
    store: Store,
    *,
    actor: str = "carol",
    detail: dict[str, object] | None = None,
    mirror: bool = True,
) -> None:
    """A sealed `baseline` row with the right link: what a chain-recomputing writer makes."""
    rows = stored_rows(store.conn)
    row_id = ID_1 if not rows else ulid_of_value(value_of(rows[-1]["id"]) + 1)
    row = sealed(
        {
            "id": row_id,
            "ts": "2026-11-26T12:00:00Z",
            "event": "baseline",
            "subject_key": SUBJECT_OF_SHA,
            "folder_hash": None,
            "tier": None,
            "actor": actor,
            "detail_json": canonical(_good() if detail is None else detail).decode(),
            "prev_hash": rows[-1]["hash"] if rows else GENESIS,
        }
    )
    insert_row(store.conn, row)
    if mirror:
        store.mirror.parent.mkdir(parents=True, exist_ok=True)
        with store.mirror.open("ab") as handle:
            handle.write(expected_line(row) + b"\n")


class _Spy:
    """Stands in for the ledger of a handle: the report is real or fixed, `after` runs after it."""

    def __init__(
        self,
        real: "Ledger",
        *,
        report: "ChainReport | None" = None,
        after: Callable[[], None] | None = None,
    ) -> None:
        self._real = real
        self._report = report
        self._after = after

    def verify_chain(self, *, anchor: str | None = None) -> "ChainReport":
        report = (
            self._report if self._report is not None else self._real.verify_chain(anchor=anchor)
        )
        if self._after is not None:
            self._after()
        return report


def _with_ledger(handle: "LedgerHandle", ledger: _Spy) -> "LedgerHandle":
    return dataclasses.replace(handle, ledger=cast("Ledger", ledger))


# --- the shape of the event and the writer ---------------------------------------------------


def test_the_constants_and_the_subject_key_are_the_literal_shape() -> None:
    from yakiire.supplychain.baseline_event import (
        APPROVABLE_TIERS,
        BASELINE_EVENT,
        DETAIL_KEYS,
        SUBJECT_PREFIX,
        subject_key_for,
    )

    assert BASELINE_EVENT == "baseline"
    assert SUBJECT_PREFIX == "baseline:"
    assert APPROVABLE_TIERS == ("domain", "external")
    assert set(DETAIL_KEYS) == set(_good())
    assert subject_key_for(SHA) == SUBJECT_OF_SHA


@pytest.mark.parametrize("bad", [SHA.upper(), SHA[:63], SHA + "0", "g" * 64, "", " " * 64])
def test_subject_key_refuses_a_hash_that_is_not_64_lowercase_hex(bad: str) -> None:
    from yakiire.supplychain.baseline_event import subject_key_for

    with pytest.raises(ValueError):
        subject_key_for(bad)
    with pytest.raises(ValueError):
        subject_key_for(cast(str, None))


def test_the_recorded_event_has_exactly_the_documented_shape(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    event = _approve(store, tier="external", entries=0, actor="dana", reason="all reviewed")
    assert event.event == "baseline"
    assert event.subject_key == SUBJECT_OF_SHA
    assert event.folder_hash is None
    assert event.tier is None
    assert event.actor == "dana"
    assert dict(event.detail) == _good(tier="external", entries=0, reason="all reviewed")
    assert [row["id"] for row in stored_rows(store.conn)] == [event.id]


@pytest.mark.parametrize(
    "bad",
    [
        {"sha": SHA.upper()},
        {"sha": SHA[:63]},
        {"sha": "g" * 64},
        {"sha": ""},
        {"tier": "core"},
        {"tier": "always-on"},
        {"tier": "unknown"},
        {"tier": ""},
        {"ruleset": ""},
        {"ruleset": "   "},
        {"actor": ""},
        {"actor": "  "},
        {"entries": -1},
        {"entries": True},
        {"entries": "3"},
        {"entries": 1.5},
        {"reason": 5},
    ],
)
def test_record_refuses_a_bad_value_and_appends_nothing(
    tmp_path: Path, bad: dict[str, Any]
) -> None:
    store = make_store(tmp_path)
    with pytest.raises(ValueError):
        _approve(store, **bad)
    assert stored_rows(store.conn) == []
    assert not store.mirror.exists()


def test_a_secret_shaped_reason_is_redacted_in_the_row_and_the_mirror(tmp_path: Path) -> None:
    from yakiire.security.redact import redact_text

    assert redact_text(TOKEN) != TOKEN  # the fixture is a token the redactor knows
    store = make_store(tmp_path)
    event = _approve(store, reason=f"saw {TOKEN} in the review")
    assert TOKEN not in stored_rows(store.conn)[0]["detail_json"]
    assert TOKEN.encode() not in store.mirror.read_bytes()
    assert TOKEN not in str(event.detail["reason"])
    assert _approved(store)


# --- membership: exactly this hash, tier and ruleset ------------------------------------------


def test_the_approval_holds_for_exactly_the_same_hash_tier_and_ruleset(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    _approve(store)
    assert _approved(store)
    assert not _approved(store, sha=OTHER)
    assert not _approved(store, tier="external")
    assert not _approved(store, ruleset="another-ruleset")
    assert not _approved(store, tier="core")
    assert not _approved(store, tier="always-on")


def test_two_tiers_and_two_hashes_are_approved_one_by_one(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    _approve(store, tier="domain")
    _approve(store, tier="external")
    _approve(store, sha=OTHER, tier="external", entries=0)
    assert _approved(store, tier="domain")
    assert _approved(store, tier="external")
    assert _approved(store, sha=OTHER, tier="external")
    assert not _approved(store, sha=OTHER, tier="domain")


def test_the_reader_refuses_a_hash_that_is_not_64_lowercase_hex(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    _approve(store)
    with pytest.raises(ValueError):
        _approved(store, sha=SHA.upper())
    with pytest.raises(ValueError):
        _approved(store, sha=SHA[:63])


def test_an_empty_ledger_approves_nothing_and_a_read_makes_no_mirror(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.conn.close()
    before = _listing(store.db_path.parent)
    assert not _approved(store)
    assert _listing(store.db_path.parent) == before
    assert not store.mirror.parent.exists()


@pytest.mark.parametrize("event", ["approve", "scan", "override", "verify"])
@pytest.mark.parametrize(
    ("folder_hash", "tier"), [(None, None), (SHA, None), (SHA, "domain"), (BASIC, "external")]
)
def test_only_the_event_baseline_approves(
    tmp_path: Path, event: str, folder_hash: str | None, tier: str | None
) -> None:
    store = make_store(tmp_path)
    open_ledger(store).append(
        event, SUBJECT_OF_SHA, folder_hash=folder_hash, tier=tier, actor="mallory", detail=_good()
    )
    assert not _approved(store)


def test_the_forgery_helper_builds_a_valid_approval_when_nothing_is_changed(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    open_ledger(store).append(
        "baseline", SUBJECT_OF_SHA, folder_hash=None, tier=None, actor="carol", detail=_good()
    )
    assert _approved(store)


_FORGERIES = [
    pytest.param(SUBJECT_OF_SHA, None, None, _good(extra="x"), "domain", RULESET, id="extra_key"),
    pytest.param(SUBJECT_OF_SHA, None, None, _without("reason"), "domain", RULESET, id="no_reason"),
    pytest.param(SUBJECT_OF_SHA, None, None, _without("entries"), "domain", RULESET, id="no_count"),
    pytest.param(SUBJECT_OF_SHA, None, None, {}, "domain", RULESET, id="empty_detail"),
    pytest.param(f"baseline:{OTHER}", None, None, _good(), "domain", RULESET, id="other_subject"),
    pytest.param(SHA, None, None, _good(), "domain", RULESET, id="subject_without_prefix"),
    pytest.param(f"approve:{SHA}", None, None, _good(), "domain", RULESET, id="wrong_prefix"),
    pytest.param(
        f"baseline:{SHA.upper()}",
        None,
        None,
        _good(baseline_sha256=SHA.upper()),
        "domain",
        RULESET,
        id="uppercase_hash",
    ),
    pytest.param(
        f"baseline:{SHA[:63]}",
        None,
        None,
        _good(baseline_sha256=SHA[:63]),
        "domain",
        RULESET,
        id="short_hash",
    ),
    pytest.param(SUBJECT_OF_SHA, BASIC, None, _good(), "domain", RULESET, id="folder_hash"),
    pytest.param(SUBJECT_OF_SHA, SHA, None, _good(), "domain", RULESET, id="folder_hash_is_it"),
    pytest.param(SUBJECT_OF_SHA, None, "domain", _good(), "domain", RULESET, id="tier_column"),
    pytest.param(SUBJECT_OF_SHA, None, "external", _good(), "domain", RULESET, id="tier_column_2"),
    pytest.param(
        SUBJECT_OF_SHA, None, None, _good(tier="core"), "core", RULESET, id="detail_tier_core"
    ),
    pytest.param(
        SUBJECT_OF_SHA, None, None, _good(tier="always-on"), "always-on", RULESET, id="always_on"
    ),
    pytest.param(SUBJECT_OF_SHA, None, None, _good(entries="3"), "domain", RULESET, id="text_n"),
    pytest.param(SUBJECT_OF_SHA, None, None, _good(entries=True), "domain", RULESET, id="bool_n"),
    pytest.param(SUBJECT_OF_SHA, None, None, _good(entries=-1), "domain", RULESET, id="negative_n"),
    pytest.param(SUBJECT_OF_SHA, None, None, _good(entries=3.0), "domain", RULESET, id="float_n"),
    pytest.param(
        SUBJECT_OF_SHA, None, None, _good(reason=7), "domain", RULESET, id="number_reason"
    ),
    pytest.param(SUBJECT_OF_SHA, None, None, _good(reason=None), "domain", RULESET, id="no_text"),
    pytest.param(
        SUBJECT_OF_SHA, None, None, _good(ruleset_version=" "), "domain", " ", id="blank_ruleset"
    ),
]


@pytest.mark.parametrize(
    ("subject", "folder_hash", "tier_column", "detail", "ask_tier", "ask_ruleset"), _FORGERIES
)
def test_a_baseline_row_of_another_shape_approves_nothing(
    tmp_path: Path,
    subject: str,
    folder_hash: str | None,
    tier_column: str | None,
    detail: dict[str, object],
    ask_tier: str,
    ask_ruleset: str,
) -> None:
    store = make_store(tmp_path)
    open_ledger(store).append(
        "baseline",
        subject,
        folder_hash=folder_hash,
        tier=tier_column,
        actor="mallory",
        detail=detail,
    )
    assert _approved(store, tier=ask_tier, ruleset=ask_ruleset) is False


def test_a_row_with_an_empty_actor_approves_nothing(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    _forge(store, actor="")
    assert not _approved(store)


def test_a_row_with_every_hash_link_and_mirror_line_recomputed_is_the_documented_limit(
    tmp_path: Path,
) -> None:
    """An unkeyed chain cannot stop a writer that recomputes all of it (S12 5.8): stated."""
    store = make_store(tmp_path)
    _forge(store, actor="mallory")
    assert open_ledger(store).verify_chain().ok
    assert _approved(store)


def test_baseline_events_leave_approvals_for_alone_and_a_scan_event_is_no_approval(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    ledger = open_ledger(store)
    approve = ledger.append(
        "approve", SUBJECT, folder_hash=BASIC, tier="external", actor="alice", detail={"note": "ok"}
    )
    _approve(store)
    _approve(store, sha=OTHER, tier="external")
    ledger.append(
        "scan",
        "scan:run1",
        folder_hash=None,
        tier=None,
        actor="local",
        detail={
            "run_id": "run1",
            "tier": "domain",
            "baseline_sha256": SHA,
            "ruleset_version": RULESET,
        },
    )
    assert [event.id for event in open_ledger(store).approvals_for(BASIC, "external")] == [
        approve.id
    ]
    assert open_ledger(store).approvals_for(BASIC, "domain") == ()
    assert open_ledger(store).verify_chain().ok
    assert _approved(store)
    assert not _approved(store, sha=BASIC)


# --- the chain must verify ----------------------------------------------------------------------


def _tamper_hash(store: Store, rows: Rows) -> None:
    edit_column(store.conn, rows[1]["id"], "actor", "mallory")


def _tamper_link(store: Store, rows: Rows) -> None:
    edit_column(store.conn, rows[2]["id"], "prev_hash", "1" * 64)


def _tamper_delete_first(store: Store, rows: Rows) -> None:
    delete_row(store.conn, rows[0]["id"])


def _tamper_mirror_line(store: Store, rows: Rows) -> None:
    lines = mirror_lines(store.mirror)
    changed = lines[1].replace(b"alice", b"carol")
    assert changed != lines[1]
    lines[1] = changed
    store.mirror.write_bytes(b"\n".join(lines) + b"\n")


def _tamper_mirror_two_behind(store: Store, rows: Rows) -> None:
    store.mirror.write_bytes(mirror_lines(store.mirror)[0] + b"\n")


def _tamper_mirror_gone(store: Store, rows: Rows) -> None:
    store.mirror.unlink()


def _tamper_mirror_extra(store: Store, rows: Rows) -> None:
    store.mirror.write_bytes(store.mirror.read_bytes() + b'{"id":"x"}\n')


def _tamper_id(store: Store, rows: Rows) -> None:
    edit_column(store.conn, rows[2]["id"], "id", "zzz-not-a-ulid")


def _tamper_detail(store: Store, rows: Rows) -> None:
    edit_column(store.conn, rows[1]["id"], "detail_json", "[1]")


@pytest.mark.parametrize(
    ("tamper", "reason"),
    [
        pytest.param(_tamper_hash, "hash_mismatch", id="row_edited"),
        pytest.param(_tamper_link, "prev_hash_mismatch", id="link_edited"),
        pytest.param(_tamper_delete_first, "prev_hash_mismatch", id="row_deleted"),
        pytest.param(_tamper_mirror_line, "mirror_line_mismatch", id="mirror_line_edited"),
        pytest.param(_tamper_mirror_two_behind, "mirror_truncated", id="mirror_two_behind"),
        pytest.param(_tamper_mirror_gone, "mirror_truncated", id="mirror_gone"),
        pytest.param(_tamper_mirror_extra, "mirror_extra", id="mirror_extra"),
        pytest.param(_tamper_id, "row_malformed", id="id_not_a_ulid"),
        pytest.param(_tamper_detail, "row_malformed", id="detail_not_an_object"),
    ],
)
def test_a_chain_that_does_not_verify_is_refused_with_its_reason_and_nothing_is_repaired(
    tmp_path: Path, tamper: Callable[[Store, Rows], None], reason: str
) -> None:
    store = make_store(tmp_path)
    rows = _three(store)
    assert _approved(store)
    tamper(store, rows)
    before = (_listing(store.db_path.parent), _file_sha(store.db_path))
    with pytest.raises(LedgerTampered) as caught:
        _approved(store)
    assert reason in str(caught.value)
    assert (_listing(store.db_path.parent), _file_sha(store.db_path)) == before


def test_a_mirror_one_line_behind_fails_closed_whoever_asks_and_for_what(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    _three(store)
    store.mirror.write_bytes(b"\n".join(mirror_lines(store.mirror)[:-1]) + b"\n")
    for sha in (SHA, OTHER):
        with pytest.raises(LedgerTampered) as caught:
            _approved(store, sha=sha)
        assert "mirror_behind" in str(caught.value)


def test_a_forged_head_approval_without_its_mirror_line_is_refused(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    _three(store)
    other = {**_good(), "baseline_sha256": OTHER}
    _forge(store, detail=other, mirror=False)
    with pytest.raises(LedgerTampered) as caught:
        _approved(store, sha=OTHER)
    assert "mirror_behind" in str(caught.value)


def test_a_missing_mirror_is_refused_and_a_read_does_not_make_one(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    _approve(store)
    store.conn.close()
    store.mirror.unlink()
    store.mirror.parent.rmdir()
    before = _listing(store.db_path.parent)
    with pytest.raises(LedgerTampered):
        _approved(store)
    assert _listing(store.db_path.parent) == before


def test_baseline_rows_that_change_during_the_read_are_refused(tmp_path: Path) -> None:
    from yakiire.supplychain.baseline_event import is_baseline_approved

    store = make_store(tmp_path)
    _approve(store)
    handle = _handle(store)
    try:

        def add_one() -> None:
            _approve(store, sha=OTHER, tier="external")

        spy = _Spy(handle.ledger, after=add_one)
        with pytest.raises(LedgerTampered) as caught:
            is_baseline_approved(
                _with_ledger(handle, spy),
                baseline_sha256=SHA,
                tier="domain",
                ruleset_version=RULESET,
            )
        assert "rows_changed_during_read" in str(caught.value)
    finally:
        handle.close()


def _fixed_ok_report() -> "ChainReport":
    from yakiire.supplychain.ledger import ChainReport

    return ChainReport(rows=3, head_hash="0" * 64, tampered=False)


@pytest.mark.parametrize(
    ("column", "value", "reason"),
    [("hash", "e" * 64, "hash_mismatch"), ("detail_json", "[1]", "row_malformed")],
)
def test_every_baseline_row_must_parse_and_recompute_even_if_the_report_is_ok(
    tmp_path: Path, column: str, value: str, reason: str
) -> None:
    from yakiire.supplychain.baseline_event import is_baseline_approved

    store = make_store(tmp_path)
    rows = _three(store)
    edit_column(store.conn, rows[1]["id"], column, value)
    handle = _handle(store)
    try:
        spy = _Spy(handle.ledger, report=_fixed_ok_report())
        with pytest.raises(LedgerTampered) as caught:
            is_baseline_approved(
                _with_ledger(handle, spy),
                baseline_sha256=SHA,
                tier="domain",
                ruleset_version=RULESET,
            )
        assert reason in str(caught.value)
    finally:
        handle.close()


# --- the store: unreadable is an error, never "not approved" --------------------------------------


def test_a_file_that_is_not_a_database_is_a_store_error_not_false(tmp_path: Path) -> None:
    from yakiire.supplychain.baseline_event import is_baseline_approved, ledger_for

    home = tmp_path / "home"
    home.mkdir()
    (home / "yakiire.db").write_bytes(b"this is not a sqlite database " * 40)
    handle = ledger_for(home, StepClock(T0), UlidGenerator(FixedClock(T0)), write=False)
    assert handle is not None
    try:
        with pytest.raises(StoreError):
            is_baseline_approved(
                handle, baseline_sha256=SHA, tier="domain", ruleset_version=RULESET
            )
    finally:
        handle.close()


def test_a_database_without_the_ledger_table_is_a_store_error_not_false(tmp_path: Path) -> None:
    from yakiire.supplychain.baseline_event import is_baseline_approved, ledger_for

    home = tmp_path / "home"
    home.mkdir()
    other = sqlite3.connect(home / "yakiire.db")
    other.execute("CREATE TABLE unrelated (x INTEGER)")
    other.commit()
    other.close()
    handle = ledger_for(home, StepClock(T0), UlidGenerator(FixedClock(T0)), write=False)
    assert handle is not None
    try:
        with pytest.raises(StoreError):
            is_baseline_approved(
                handle, baseline_sha256=SHA, tier="domain", ruleset_version=RULESET
            )
    finally:
        handle.close()


# --- ledger_for -------------------------------------------------------------------------------


def test_a_read_finds_no_ledger_and_creates_nothing_when_the_database_is_missing(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.baseline_event import ledger_for

    home = tmp_path / "home"
    home.mkdir()
    clock, ids = StepClock(T0), UlidGenerator(FixedClock(T0))
    assert ledger_for(home, clock, ids, write=False) is None
    assert _listing(home) == []
    assert ledger_for(tmp_path / "nowhere", clock, ids, write=False) is None
    assert not (tmp_path / "nowhere").exists()
    (tmp_path / "file").write_text("x")
    assert ledger_for(tmp_path / "file" / "home", clock, ids, write=False) is None


def test_a_relative_home_is_refused(tmp_path: Path) -> None:
    from yakiire.supplychain.baseline_event import ledger_for

    for write in (False, True):
        with pytest.raises(ValueError):
            ledger_for(
                Path("relative/home"), StepClock(T0), UlidGenerator(FixedClock(T0)), write=write
            )
    assert _listing(tmp_path) == []


def test_the_layout_is_the_one_of_the_store_and_of_the_ledger_tests(tmp_path: Path) -> None:
    from yakiire.supplychain.baseline_event import ledger_for
    from yakiire.supplychain.homecheck import ledger_mirror_path, store_file_path
    from yakiire.supplychain.store import STORE_FILE

    reference = make_store(tmp_path / "reference")
    state = reference.db_path.parent
    assert store_file_path(state) == reference.db_path
    assert store_file_path(state).name == STORE_FILE
    assert ledger_mirror_path(state) == reference.mirror
    reference.conn.close()

    home = tmp_path / "home"
    handle = ledger_for(home, StepClock(T0), UlidGenerator(FixedClock(T0)), write=True)
    assert handle is not None
    try:
        handle.ledger.append("scan", "scan:r1", folder_hash=None, tier=None, actor="a", detail={})
    finally:
        handle.close()
    assert _listing(home) == ["security", "security/ledger.jsonl", "yakiire.db"]
    assert store_file_path(home).is_file()
    assert ledger_mirror_path(home).is_file()


def test_a_write_handle_records_and_a_read_handle_sees_it(tmp_path: Path) -> None:
    from yakiire.supplychain.baseline_event import (
        is_baseline_approved,
        ledger_for,
        record_baseline_approval,
    )

    home = tmp_path / "home"
    clock, ids = StepClock(T0), UlidGenerator(FixedClock(T0))
    writer = ledger_for(home, clock, ids, write=True)
    assert writer is not None
    try:
        record_baseline_approval(
            writer.ledger,
            baseline_sha256=SHA,
            tier="external",
            ruleset_version=RULESET,
            entries=1,
            actor="alice",
            reason="r",
        )
        reader = ledger_for(home, clock, ids, write=False)
        assert reader is not None
        try:
            assert is_baseline_approved(
                reader, baseline_sha256=SHA, tier="external", ruleset_version=RULESET
            )
        finally:
            reader.close()
    finally:
        writer.close()


@pytest.mark.parametrize("writer_open", [True, False])
def test_a_read_changes_neither_the_database_nor_the_mirror_and_adds_no_file(
    tmp_path: Path, writer_open: bool
) -> None:
    store = make_store(tmp_path)
    _three(store)
    home = store.db_path.parent
    wal = home / "yakiire.db-wal"
    if writer_open:
        assert wal.stat().st_size > 0  # the premise: committed frames wait in the log
    else:
        store.conn.close()
        assert not wal.exists()  # the premise: a clean close removed the log
    before = (_listing(home), _file_sha(store.db_path), _file_sha(store.mirror))
    assert _approved(store)
    assert not _approved(store, sha=OTHER)
    assert (_listing(home), _file_sha(store.db_path), _file_sha(store.mirror)) == before


def test_a_read_works_in_a_folder_whose_name_has_uri_characters(tmp_path: Path) -> None:
    store = make_store(tmp_path / "odd #1 ?x%20y")
    _approve(store)
    assert _approved(store)
    store.conn.close()
    assert _approved(store)


@pytest.mark.parametrize("writer_open", [True, False])
def test_a_read_handle_cannot_append(tmp_path: Path, writer_open: bool) -> None:
    store = make_store(tmp_path)
    _approve(store)
    if not writer_open:
        store.conn.close()
    before = (_file_sha(store.db_path), _file_sha(store.mirror))
    handle = _handle(store)
    try:
        with pytest.raises(StoreError):
            handle.ledger.append(
                "scan", "scan:x", folder_hash=None, tier=None, actor="a", detail={}
            )
    finally:
        handle.close()
    assert (_file_sha(store.db_path), _file_sha(store.mirror)) == before
    assert len(mirror_lines(store.mirror)) == 1


def test_close_ends_the_connection_and_may_be_repeated(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    handle = _handle(store)
    handle.close()
    handle.close()
    with pytest.raises(sqlite3.ProgrammingError):
        handle.conn.execute("SELECT 1")


# --- the private helpers of the ledger that the reader shares ----------------------------


def test_the_private_helpers_of_the_ledger_are_still_what_the_reader_expects(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain import baseline_event, ledger

    advice = (
        "baseline_event.py imports private names from ledger.py (_COLUMNS, _parse, _sealed, "
        "_tampered, ROW_MALFORMED, HASH_MISMATCH, MIRROR_BEHIND) that approvals_for relies on. A "
        "rename or a new shape there must be followed in baseline_event.py on purpose: fix the "
        "reader, do not loosen this test."
    )
    for name in (
        "_COLUMNS",
        "_parse",
        "_sealed",
        "_tampered",
        "ROW_MALFORMED",
        "HASH_MISMATCH",
        "MIRROR_BEHIND",
    ):
        assert hasattr(ledger, name), f"ledger.{name} is gone: {advice}"
        assert getattr(baseline_event, name) is getattr(ledger, name), f"{name}: {advice}"
    assert ", ".join(COLUMNS) == ledger._COLUMNS, advice
    assert (ledger.ROW_MALFORMED, ledger.HASH_MISMATCH, ledger.MIRROR_BEHIND) == (
        "row_malformed",
        "hash_mismatch",
        "mirror_behind",
    ), advice

    store = make_store(tmp_path)
    event = _approve(store)
    cursor = store.conn.execute(f"SELECT {ledger._COLUMNS} FROM sec_ledger")
    raw = tuple(cursor.fetchone())
    parsed = ledger._parse(raw)
    assert parsed is not None and parsed.id == event.id, advice
    assert ledger._parse(raw[:9]) is None, advice
    assert ledger._sealed(parsed) is True, advice
    assert ledger._sealed(dataclasses.replace(parsed, actor="mallory")) is False, advice
    error = ledger._tampered("some_reason", event.id)
    assert isinstance(error, LedgerTampered), advice
    assert f"some_reason at {event.id}" in str(error), advice
    assert " at " not in str(ledger._tampered("some_reason", "not-a-ulid")), advice

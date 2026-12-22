"""The gate evaluation store (`yakiire.market.store.record_gate_evaluation`).

What is pinned here, against this file's own copy of S02 4.2, 4.4, 4.5 and OD-W2-32 A:

- a passing and a failing graduation are both stored (`kind` from the result, `outcome` `pass`
  or `fail`), a demotion is stored as `triggered` or `clear`; the rows, the signals and the
  digests are canonical JSON and BARE hashes, and the event `market.gate.evaluated` is written
  in the same transaction with exactly the four payload keys;
- the same evaluation twice (same plugin, target tier and evidence digest) adds no row and no
  event and leaves every table as it was; another target tier or another digest is a new row;
- ids: the evaluation id first, the event id second; a failing event id source leaves no row;
- a rollback removes the row and its event together (the function never commits);
- a refused call (kind and outcome that do not pair, a digest that is not 64 lowercase hex, a bad
  stamp) writes nothing and consumes no id, and its message holds no value;
- no row is written unless the caller records: evaluating and rendering touch no table;
- no stored text holds a path, prompt text, an e-mail address or a per-user figure: the signals
  of a row parse back into the evidence and hold counts only.

Mutation check, each turns the named tests red: the ON CONFLICT clause removed (the repeat
test), the event emitted when no row was added (the repeat and event-count tests), the outcome
stored as pass for every graduation (the fail test), the digest stored with its prefix (the
bare-hash test), a `conn.commit()` in the function (the rollback test), the delete after a failed
event removed (the id-failure test).
"""

import dataclasses
import hashlib
import json
import re
import sqlite3
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final

import pytest

from tests.market import oracles
from tests.market.support import fixtures, m3db, m3world
from yakiire.core.canonical_json import canonical_json
from yakiire.market.config_load import load_config
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.errors import exit_code_of
from yakiire.market.events import CONSUMER_CATALOG, EVENT_GATE_EVALUATED, read_events
from yakiire.market.gate_models import (
    ErrorEvidence,
    EvalEvidence,
    GateEvidence,
    GateResult,
    LintEvidence,
    RetentionEvidence,
    ScanEvidence,
    SkillAblation,
    UsageEvidence,
    WeeklyQuality,
)
from yakiire.market.gates import evaluate_gates
from yakiire.market.gates_render import render_gate_lines
from yakiire.market.models import AblationVerdict, Tier
from yakiire.market.signals import gate_evidence_to_dict, parse_gate_evidence
from yakiire.market.store import StoreError, record_gate_evaluation

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
STAMP: Final = "2026-12-21T09:00:00Z"
EVENT_STAMP: Final = "2026-12-21T09:00:05Z"
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
MODEL: Final = "us.anthropic.claude-sonnet-5-5"
ONE_DAY: Final = timedelta(days=1)
LAST_MONDAY: Final = date(2026, 12, 14)
CONFIG_DIGEST: Final = "ef" * 32
EVALUATION_TABLE: Final = "mk_gate_evaluations"
PAYLOAD_KEYS: Final = {"plugin", "target_tier", "outcome", "evidence_sha256"}
EMAIL: Final = re.compile(r"[^\s@\"]+@[^\s@\"]+\.[a-z]{2,}")
# A path starts a token with a slash, a dot-slash, a tilde-slash or a drive letter, or holds a
# backslash; a team handle such as "@acme/data-team" holds a slash inside a word and is not one.
PATH_START: Final = re.compile(r"(?:^|[\s\"\[,:=])(?:\.{1,2}/|~/|/)[^\s\"]|[A-Za-z]:\\|\\")


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = m3db.open_memory_db()
    try:
        yield connection
    finally:
        connection.close()


def _evidence(name: str) -> GateEvidence:
    return parse_gate_evidence((SIGNALS / f"{name}.json").read_bytes())


def _digest(ev: GateEvidence, label: str = "") -> str:
    return hashlib.sha256(canonical_json(gate_evidence_to_dict(ev)) + label.encode()).hexdigest()


def _graduation(name: str) -> tuple[GateResult, GateEvidence]:
    ev = _evidence(name)
    return evaluate_gates(Tier.CORE, ev, load_config(oracles.FIXTURE_ROOT), now=NOW), ev


def _core_plugin(*, failed: int = 0) -> GateEvidence:
    """A core plugin no demotion trigger fires on (`failed` of 100000 calls failed)."""
    weeks = tuple(WeeklyQuality(LAST_MONDAY - 7 * ONE_DAY * back, 0.9, False) for back in range(4))
    return dataclasses.replace(
        _evidence("data-analyst-pass"),
        current_tier=Tier.CORE,
        lint=LintEvidence(0, 20, 20),
        eval=EvalEvidence(1000, 1000, NOW),
        ablation=(SkillAblation("run-query", {MODEL: AblationVerdict.HELPS}),),
        supported_models=(MODEL,),
        usage=UsageEvidence(1000, 50, 2000, 1000),
        retention=RetentionEvidence(1000, 1000),
        errors=ErrorEvidence(100_000, failed),
        scan=ScanEvidence("SAFE", True),
        weekly_quality=weeks,
    )


def _demotion(*, failed: int) -> tuple[GateResult, GateEvidence]:
    ev = _core_plugin(failed=failed)
    return evaluate_demotion(ev, DEFAULT_CONFIG, now=NOW), ev


def _record(
    conn: sqlite3.Connection,
    ids: m3world.FakeIds,
    pair: tuple[GateResult, GateEvidence],
    **overrides: Any,
) -> bool:
    result, ev = pair
    arguments: dict[str, Any] = {
        "result": result,
        "ev": ev,
        "config_sha256": CONFIG_DIGEST,
        "evidence_sha256": _digest(ev),
        "evaluated_at": STAMP,
        "new_id": ids,
        "now": EVENT_STAMP,
    }
    arguments.update(overrides)
    return record_gate_evaluation(conn, **arguments)


def _rows(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(f"SELECT * FROM {EVALUATION_TABLE} ORDER BY rowid").fetchall()


def test_a_passing_graduation_is_stored_with_its_rows_signals_and_bare_digests(
    conn: sqlite3.Connection,
) -> None:
    result, ev = _graduation("data-analyst-pass")
    assert result.outcome == "pass"
    ids = m3world.FakeIds()

    assert _record(conn, ids, (result, ev)) is True

    (row,) = _rows(conn)
    assert (row["kind"], row["outcome"], row["target_tier"]) == ("graduation", "pass", "core")
    assert (row["plugin"], row["version"]) == (ev.plugin, ev.version)
    assert row["content_hash"] == ev.content_hash.removeprefix("sha256:")
    assert (row["config_sha256"], row["evidence_sha256"]) == (CONFIG_DIGEST, _digest(ev))
    assert row["evaluated_at"] == STAMP
    assert row["signals_json"] == canonical_json(gate_evidence_to_dict(ev)).decode()
    stored_rows = json.loads(row["gates_json"])
    assert [entry["id"] for entry in stored_rows] == [gate.id for gate in result.rows]
    assert all(entry["passed"] is True for entry in stored_rows)
    assert row["gates_json"] == canonical_json(stored_rows).decode()
    assert ids.calls == 2
    assert row["evaluation_id"] == m3world.ID_PREFIX + "0" * 19 + "1"


def test_a_failing_graduation_is_stored_with_outcome_fail(conn: sqlite3.Connection) -> None:
    result, ev = _graduation("data-analyst-fail-error")
    assert result.outcome == "fail"

    assert _record(conn, m3world.FakeIds(), (result, ev)) is True

    (row,) = _rows(conn)
    assert (row["kind"], row["outcome"]) == ("graduation", "fail")
    assert [entry["passed"] for entry in json.loads(row["gates_json"])].count(False) == 1
    (event,) = read_events(conn, CONSUMER_CATALOG)
    assert event.payload["outcome"] == "fail"


@pytest.mark.parametrize(("failed", "outcome"), [(50_000, "triggered"), (0, "clear")])
def test_a_demotion_is_stored_as_triggered_or_clear(
    conn: sqlite3.Connection, failed: int, outcome: str
) -> None:
    result, ev = _demotion(failed=failed)
    assert result.outcome == outcome

    assert _record(conn, m3world.FakeIds(), (result, ev)) is True

    (row,) = _rows(conn)
    assert (row["kind"], row["outcome"], row["target_tier"]) == ("demotion", outcome, "domain")
    assert [entry["id"] for entry in json.loads(row["gates_json"])] == ["D1", "D2", "D3"]


def test_an_added_row_emits_one_gate_event_with_exactly_four_payload_keys(
    conn: sqlite3.Connection,
) -> None:
    pair = _graduation("data-analyst-pass")
    ids = m3world.FakeIds()
    _record(conn, ids, pair)

    (event,) = read_events(conn, CONSUMER_CATALOG)
    assert event.name == EVENT_GATE_EVALUATED
    assert event.created_at == EVENT_STAMP
    assert dict(event.payload) == {
        "plugin": pair[1].plugin,
        "target_tier": "core",
        "outcome": "pass",
        "evidence_sha256": _digest(pair[1]),
    }
    assert set(event.payload) == PAYLOAD_KEYS
    assert event.event_id == m3world.ID_PREFIX + "0" * 19 + "2"


def test_the_same_evaluation_twice_adds_no_row_and_no_event(conn: sqlite3.Connection) -> None:
    pair = _graduation("data-analyst-pass")
    ids = m3world.FakeIds()
    assert _record(conn, ids, pair) is True
    before = m3db.table_rows(conn)

    assert _record(conn, ids, pair, evaluated_at="2026-12-22T09:00:00Z") is False

    assert m3db.table_rows(conn) == before
    assert len(read_events(conn, CONSUMER_CATALOG)) == 1


def test_another_target_tier_or_another_digest_is_a_new_row(conn: sqlite3.Connection) -> None:
    result, ev = _graduation("data-analyst-pass")
    ids = m3world.FakeIds()
    assert _record(conn, ids, (result, ev)) is True
    other_tier = dataclasses.replace(result, target=Tier.ALWAYS_ON)

    assert _record(conn, ids, (other_tier, ev)) is True
    assert _record(conn, ids, (result, ev), evidence_sha256=_digest(ev, "later")) is True

    assert [(row["target_tier"], row["evidence_sha256"] == _digest(ev)) for row in _rows(conn)] == [
        ("core", True),
        ("always-on", True),
        ("core", False),
    ]
    assert len(read_events(conn, CONSUMER_CATALOG)) == 3


def test_digests_are_stored_bare_even_when_given_with_the_prefix(conn: sqlite3.Connection) -> None:
    pair = _graduation("data-analyst-pass")
    _record(
        conn,
        m3world.FakeIds(),
        pair,
        config_sha256="sha256:" + CONFIG_DIGEST,
        evidence_sha256="sha256:" + _digest(pair[1]),
    )

    (row,) = _rows(conn)
    assert (row["config_sha256"], row["evidence_sha256"]) == (CONFIG_DIGEST, _digest(pair[1]))
    (event,) = read_events(conn, CONSUMER_CATALOG)
    assert event.payload["evidence_sha256"] == _digest(pair[1])
    texts = [str(value) for stored in _rows(conn) for value in tuple(stored)]
    assert all("sha256:" not in text for text in texts if not text.startswith("{"))


def test_a_rollback_removes_the_row_and_its_event_together(conn: sqlite3.Connection) -> None:
    before = m3db.table_rows(conn)

    _record(conn, m3world.FakeIds(), _graduation("data-analyst-pass"))
    assert conn.in_transaction
    assert len(_rows(conn)) == 1
    conn.rollback()

    assert m3db.table_rows(conn) == before
    assert read_events(conn, CONSUMER_CATALOG) == ()


def test_a_failing_event_id_source_leaves_no_row_even_without_a_rollback(
    conn: sqlite3.Connection,
) -> None:
    before = m3db.table_rows(conn)
    ids = m3world.FakeIds(fail_on_call=2)

    with pytest.raises(m3world.PlannedIdFailure):
        _record(conn, ids, _graduation("data-analyst-pass"))

    assert m3db.table_rows(conn) == before


def test_without_a_call_to_record_nothing_is_written(conn: sqlite3.Connection) -> None:
    before = m3db.table_rows(conn)
    result, ev = _graduation("data-analyst-pass")

    lines = render_gate_lines(result, evidence_sha256=_digest(ev))

    assert lines.endswith(f"evidence_sha256={_digest(ev)}")
    assert m3db.table_rows(conn) == before
    assert _rows(conn) == []


def test_only_the_evaluation_and_event_tables_change(conn: sqlite3.Connection) -> None:
    before = m3db.table_rows(conn)
    _record(conn, m3world.FakeIds(), _graduation("data-analyst-pass"))
    after = m3db.table_rows(conn)

    assert {name for name in before if before[name] != after[name]} == {
        EVALUATION_TABLE,
        "mk_events",
    }


@pytest.mark.parametrize(
    ("kind", "outcome"),
    [
        ("graduation", "triggered"),
        ("graduation", "clear"),
        ("demotion", "pass"),
        ("demotion", "fail"),
    ],
)
def test_a_kind_and_outcome_that_do_not_pair_are_refused(
    conn: sqlite3.Connection, kind: str, outcome: str
) -> None:
    result, ev = _graduation("data-analyst-pass")
    changes: dict[str, Any] = {"kind": kind, "outcome": outcome}
    forged = dataclasses.replace(result, **changes)
    ids = m3world.FakeIds()

    with pytest.raises(StoreError, match="outcome") as raised:
        _record(conn, ids, (forged, ev))

    assert exit_code_of(raised.value) == 2
    assert _rows(conn) == []
    assert ids.calls == 0


@pytest.mark.parametrize(
    ("key", "bad"),
    [
        ("evidence_sha256", ""),
        ("evidence_sha256", "ab" * 31),
        ("evidence_sha256", "AB" * 32),
        ("evidence_sha256", "zz" * 32),
        ("evidence_sha256", "sha256:sha256:" + "ab" * 32),
        ("config_sha256", "ab" * 33),
        ("config_sha256", "sha256:"),
        ("evaluated_at", "2026-12-21"),
        ("evaluated_at", "2026-12-21T09:00:00+00:00"),
        ("now", "yesterday"),
    ],
)
def test_a_digest_or_stamp_that_is_not_valid_is_refused_with_nothing_written(
    conn: sqlite3.Connection, key: str, bad: str
) -> None:
    ids = m3world.FakeIds()

    with pytest.raises(StoreError, match=key) as raised:
        _record(conn, ids, _graduation("data-analyst-pass"), **{key: bad})

    assert bad == "" or bad not in str(raised.value)
    assert m3db.table_rows(conn)["mk_events"] == ()
    assert _rows(conn) == []
    assert ids.calls == 0


def test_no_stored_text_holds_a_path_prompt_text_an_address_or_a_per_user_figure(
    conn: sqlite3.Connection,
) -> None:
    ids = m3world.FakeIds()
    for pair in (
        _graduation("data-analyst-pass"),
        _graduation("data-analyst-fail-error"),
        _demotion(failed=50_000),
    ):
        _record(conn, ids, pair)

    tables = m3db.table_rows(conn)
    texts = [
        value
        for name in (EVALUATION_TABLE, "mk_events")
        for stored in tables[name]
        for value in stored
        if isinstance(value, str)
    ]
    assert texts
    for text in texts:
        assert PATH_START.search(text) is None
        assert "prompt" not in text.lower()
        assert EMAIL.search(text) is None
    for stored in _rows(conn):
        signals = json.loads(stored["signals_json"])
        assert set(signals) == set(gate_evidence_to_dict(_evidence("data-analyst-pass")))
        assert all(isinstance(figure, int | None) for figure in signals["usage"].values())
        assert all(isinstance(figure, int) for figure in signals["errors"].values())
        assert parse_gate_evidence(stored["signals_json"]) is not None
        assert gate_evidence_to_dict(parse_gate_evidence(stored["signals_json"])) == signals

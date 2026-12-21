"""S05 pipeline M2, unit U02: constants, `norm_ts`, `DeriveConfig`, row types, the session loader.

Every expected value is typed by hand from the spec, never computed by the code under test. Rows are
written with plain SQL (a local helper per table) so the loader is read against exactly the data a
test states; rows are inserted in many orders (forward, reversed and six seeded shuffles) to show
that ingest order cannot change a result. No guard module is imported and nothing is mocked.
"""

from __future__ import annotations

import dataclasses
import random
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from types import MappingProxyType
from typing import Any

import pytest

from tests.telemetry.pipeline.store_support import add_batch, memory_db
from yakiire.telemetry import invocations
from yakiire.telemetry.invocations import (
    JOIN_TOL_MS,
    KINDS,
    QUALITIES,
    SEAL_DAYS,
    SKILLS_PER_USER_DAY,
    DeriveConfig,
    EventRow,
    Invocation,
    RequestRow,
    SessionRows,
    lane_chains,
    lane_of,
    load_session,
    norm_ts,
)

T0 = "2026-11-26T10:00:00.000Z"
T500 = "2026-11-26T10:00:00.500Z"
T1000 = "2026-11-26T10:00:01.000Z"
NOW = "2026-11-26T10:10:00.000Z"
ORDER_NAMES = ("forward", "reversed", "seed1", "seed2", "seed3", "seed4", "seed5", "seed6")


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    add_batch(conn)
    conn.commit()
    try:
        yield conn
    finally:
        conn.close()


def _add_session(
    conn: sqlite3.Connection,
    session_id: str = "S1",
    *,
    user_key: str | None = "u_1",
    team_key: str | None = None,
    agent: str = "claude-code",
    is_eval: int = 0,
    has_hook: int = 0,
    has_otel: int = 1,
) -> None:
    conn.execute(
        "INSERT INTO tel_session (id, session_id, user_key, team_key, agent, started_at,"
        " last_event_at, is_eval, has_hook, has_otel) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            f"ses-{session_id}",
            session_id,
            user_key,
            team_key,
            agent,
            T0,
            T0,
            is_eval,
            has_hook,
            has_otel,
        ),
    )
    conn.commit()


def _add_event(
    conn: sqlite3.Connection,
    key: str,
    *,
    ts: str = T0,
    seq: int | None = None,
    session: str = "S1",
    attrs_json: str | None = "{}",
    **columns: str | None,
) -> None:
    """One `tel_event` row; `columns` may set source, agent, event_name, prompt_id and the ids."""
    values: dict[str, Any] = {
        "source": "otel",
        "agent": "claude-code",
        "event_name": "skill_activated",
        "prompt_id": None,
        "agent_id": None,
        "parent_agent_id": None,
        "tool_use_id": None,
        "request_id": None,
        "skill_key": None,
    }
    values.update(columns)
    conn.execute(
        "INSERT INTO tel_event (id, dedupe_key, ts, received_at, batch_id, source, agent,"
        " event_name, session_id, prompt_id, agent_id, parent_agent_id, tool_use_id, request_id,"
        " skill_key, seq, attrs_json)"
        " VALUES (?, ?, ?, ?, 'b1', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            f"ev-{key}",
            key,
            ts,
            ts,
            values["source"],
            values["agent"],
            values["event_name"],
            session,
            values["prompt_id"],
            values["agent_id"],
            values["parent_agent_id"],
            values["tool_use_id"],
            values["request_id"],
            values["skill_key"],
            seq,
            attrs_json,
        ),
    )
    conn.commit()


def _add_request(
    conn: sqlite3.Connection,
    key: str,
    *,
    ts: str = T0,
    seq: int | None = None,
    session: str = "S1",
    **columns: Any,
) -> None:
    """One `tel_api_request` row; `columns` may set the ids, model, cost, tokens and tags."""
    values: dict[str, Any] = {
        "prompt_id": None,
        "agent_id": None,
        "parent_agent_id": None,
        "model": None,
        "cost_usd_micros": None,
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_creation_tokens": 0,
        "tag_skill": None,
        "tag_plugin": None,
    }
    values.update(columns)
    conn.execute(
        "INSERT INTO tel_api_request (id, request_key, ts, batch_id, session_id, prompt_id,"
        " agent_id, parent_agent_id, model, cost_usd_micros, input_tokens, output_tokens,"
        " cache_read_tokens, cache_creation_tokens, tag_skill, tag_plugin, seq)"
        " VALUES (?, ?, ?, 'b1', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            f"api-{key}",
            key,
            ts,
            session,
            values["prompt_id"],
            values["agent_id"],
            values["parent_agent_id"],
            values["model"],
            values["cost_usd_micros"],
            values["input_tokens"],
            values["output_tokens"],
            values["cache_read_tokens"],
            values["cache_creation_tokens"],
            values["tag_skill"],
            values["tag_plugin"],
            seq,
        ),
    )
    conn.commit()


def _insertion_order(name: str, size: int) -> list[int]:
    """The index order a test inserts its rows in: forward, reversed or a seeded shuffle."""
    order = list(range(size))
    if name == "reversed":
        order.reverse()
    elif name.startswith("seed"):
        random.Random(int(name.removeprefix("seed"))).shuffle(order)
    return order


def _event(key: str, **columns: Any) -> EventRow:
    base: dict[str, Any] = {
        "dedupe_key": key,
        "ts": T0,
        "source": "otel",
        "agent": "claude-code",
        "event_name": "skill_activated",
        "session_id": "S1",
        "prompt_id": None,
        "agent_id": None,
        "parent_agent_id": None,
        "tool_use_id": None,
        "request_id": None,
        "skill_key": None,
        "seq": None,
        "attrs": {},
    }
    base.update(columns)
    return EventRow(**base)


def _request(key: str, **columns: Any) -> RequestRow:
    base: dict[str, Any] = {
        "request_key": key,
        "ts": T0,
        "prompt_id": None,
        "agent_id": None,
        "parent_agent_id": None,
        "model": None,
        "cost_usd_micros": None,
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_creation_tokens": 0,
        "tag_skill": None,
        "tag_plugin": None,
        "seq": None,
    }
    base.update(columns)
    return RequestRow(**base)


def _assign(target: Any) -> None:
    target["added"] = 1


def _overwrite(target: Any, name: str) -> None:
    setattr(target, name, 3)


def _table_columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})")]


def _loaded(conn: sqlite3.Connection, session_id: str = "S1") -> SessionRows:
    session = load_session(conn, session_id)
    assert session is not None
    return session


# -- constants -----------------------------------------------------------------------------------


def test_constants_have_the_spec_values() -> None:
    assert SEAL_DAYS == 14
    assert JOIN_TOL_MS == 5000
    assert SKILLS_PER_USER_DAY == 512
    assert KINDS == ("agent", "user", "nested", "inferred")
    assert QUALITIES == ("full", "degraded", "hook_only", "otel_only")


# -- norm_ts -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-11-26T10:00:03Z", "2026-11-26T10:00:03.000Z"),
        ("2026-11-26T10:00:03.600Z", "2026-11-26T10:00:03.600Z"),
        ("2026-11-26T10:00:03.5Z", "2026-11-26T10:00:03.500Z"),
        ("2026-11-26T10:00:03.123456Z", "2026-11-26T10:00:03.123Z"),
        ("2026-11-26T10:00:00.000Z", "2026-11-26T10:00:00.000Z"),
    ],
)
def test_norm_ts_gives_the_millisecond_form(text: str, expected: str) -> None:
    assert norm_ts(text) == expected


def test_norm_ts_fixes_the_string_order_that_z_breaks() -> None:
    # As raw text `...:03Z` sorts after `...:03.600Z` ('Z' is greater than '.'): the bug
    # that norm_ts avoids.
    assert "2026-11-26T10:00:03Z" > "2026-11-26T10:00:03.600Z"
    assert norm_ts("2026-11-26T10:00:03Z") < norm_ts("2026-11-26T10:00:03.600Z")


@pytest.mark.parametrize(
    "text",
    ["", "yesterday", "2026-11-26", "2026-11-26T10:00:00+00:00", "2026-02-31T00:00:00Z"],
)
def test_norm_ts_refuses_a_text_that_is_not_a_utc_timestamp(text: str) -> None:
    with pytest.raises(ValueError):
        norm_ts(text)


# -- DeriveConfig --------------------------------------------------------------------------------


def test_derive_config_defaults() -> None:
    cfg = DeriveConfig(now=NOW)
    assert cfg.seal_days == 14
    assert cfg.window_scope == "prompt"


@pytest.mark.parametrize(
    ("seal_days", "expected"),
    [
        (14, "2026-11-12T10:10:00.000Z"),
        (1, "2026-11-25T10:10:00.000Z"),
        (30, "2026-10-27T10:10:00.000Z"),
    ],
)
def test_horizon_is_seal_days_before_now(seal_days: int, expected: str) -> None:
    assert DeriveConfig(now=NOW, seal_days=seal_days).horizon == expected


def test_horizon_of_a_now_without_milliseconds_is_in_the_millisecond_form() -> None:
    assert DeriveConfig(now="2026-11-26T10:10:00Z").horizon == "2026-11-12T10:10:00.000Z"


def test_a_session_23_days_old_is_sealed_at_14_days_and_open_at_30() -> None:
    started = norm_ts("2026-11-03T10:10:00Z")  # 23 days before NOW
    assert started < DeriveConfig(now=NOW).horizon
    assert started >= DeriveConfig(now=NOW, seal_days=30).horizon


def test_a_session_exactly_at_the_horizon_is_not_before_it() -> None:
    cfg = DeriveConfig(now=NOW)
    assert not (norm_ts("2026-11-12T10:10:00Z") < cfg.horizon)
    assert norm_ts("2026-11-12T10:09:59.999Z") < cfg.horizon


@pytest.mark.parametrize("now", ["", "now", "2026-11-26", "2026-11-26T10:10:00+01:00"])
def test_derive_config_refuses_an_unparseable_now(now: str) -> None:
    with pytest.raises(ValueError, match="UTC"):
        DeriveConfig(now=now)


@pytest.mark.parametrize("seal_days", [0, -3, True])
def test_derive_config_refuses_a_seal_age_below_one(seal_days: int) -> None:
    with pytest.raises(ValueError, match="seal_days"):
        DeriveConfig(now=NOW, seal_days=seal_days)


def test_derive_config_refuses_a_seal_age_that_reaches_before_1970() -> None:
    with pytest.raises(ValueError, match="1970"):
        DeriveConfig(now="1970-01-05T00:00:00.000Z", seal_days=14)


@pytest.mark.parametrize("scope", ["weekly", "", "Prompt"])
def test_derive_config_refuses_an_unknown_window_scope(scope: Any) -> None:
    with pytest.raises(ValueError, match="window_scope"):
        DeriveConfig(now=NOW, window_scope=scope)


def test_derive_config_accepts_both_window_scopes() -> None:
    assert DeriveConfig(now=NOW, window_scope="sticky").window_scope == "sticky"
    assert DeriveConfig(now=NOW, window_scope="prompt").window_scope == "prompt"


def test_derive_config_is_frozen_and_has_no_instance_dict() -> None:
    cfg = DeriveConfig(now=NOW)
    with pytest.raises(dataclasses.FrozenInstanceError):
        _overwrite(cfg, "seal_days")
    assert not hasattr(cfg, "__dict__")


# -- load_session: absent and empty --------------------------------------------------------------


def test_load_session_of_an_unknown_session_is_none(db: sqlite3.Connection) -> None:
    _add_session(db, "S1")
    _add_event(db, "k1", session="S9")  # events without a tel_session row do not make a session
    assert load_session(db, "S9") is None
    assert load_session(db, "nope") is None


@pytest.mark.parametrize("session_id", ["", None])
def test_load_session_refuses_an_empty_session_id(db: sqlite3.Connection, session_id: Any) -> None:
    with pytest.raises(ValueError, match="session_id"):
        load_session(db, session_id)


def test_a_session_without_rows_loads_with_empty_tuples(db: sqlite3.Connection) -> None:
    _add_session(db, "S1", user_key=None, team_key="t_1", agent="codex", is_eval=1, has_otel=0)
    assert load_session(db, "S1") == SessionRows(
        session_id="S1",
        user_key=None,
        team_key="t_1",
        agent="codex",
        is_eval=True,
        has_hook=False,
        has_otel=False,
        events=(),
        requests=(),
    )


def test_session_flags_become_booleans(db: sqlite3.Connection) -> None:
    _add_session(db, "S1", is_eval=0, has_hook=1, has_otel=1)
    session = _loaded(db)
    assert (session.is_eval, session.has_hook, session.has_otel) == (False, True, True)


# -- load_session: field mapping -----------------------------------------------------------------


def test_every_event_column_is_carried_over(db: sqlite3.Connection) -> None:
    _add_session(db)
    _add_event(
        db,
        "t:skill.loaded:tu-1",
        ts=T500,
        seq=4,
        source="hook",
        agent="claude-code",
        event_name="skill.loaded",
        prompt_id="P1",
        agent_id="A1",
        parent_agent_id="A0",
        tool_use_id="tu-1",
        request_id="rq-1",
        skill_key="plug:review",
        attrs_json='{"skill_version": "1.2.0", "n": 3, "ratio": 0.5, "ok": true}',
    )
    assert _loaded(db).events == (
        EventRow(
            dedupe_key="t:skill.loaded:tu-1",
            ts=T500,
            source="hook",
            agent="claude-code",
            event_name="skill.loaded",
            session_id="S1",
            prompt_id="P1",
            agent_id="A1",
            parent_agent_id="A0",
            tool_use_id="tu-1",
            request_id="rq-1",
            skill_key="plug:review",
            seq=4,
            attrs={"skill_version": "1.2.0", "n": 3, "ratio": 0.5, "ok": True},
        ),
    )


def test_every_request_column_is_carried_over(db: sqlite3.Connection) -> None:
    _add_session(db)
    _add_request(
        db,
        "rq-1",
        ts=T500,
        seq=2,
        prompt_id="P1",
        agent_id="A1",
        parent_agent_id="A0",
        model="claude-sonnet-5-5",
        cost_usd_micros=1234,
        input_tokens=11,
        output_tokens=22,
        cache_read_tokens=33,
        cache_creation_tokens=44,
        tag_skill="plug:review",
        tag_plugin="plug",
    )
    _add_request(db, "rq-2", ts=T1000)
    assert _loaded(db).requests == (
        RequestRow(
            request_key="rq-1",
            ts=T500,
            prompt_id="P1",
            agent_id="A1",
            parent_agent_id="A0",
            model="claude-sonnet-5-5",
            cost_usd_micros=1234,
            input_tokens=11,
            output_tokens=22,
            cache_read_tokens=33,
            cache_creation_tokens=44,
            tag_skill="plug:review",
            tag_plugin="plug",
            seq=2,
        ),
        RequestRow(
            request_key="rq-2",
            ts=T1000,
            prompt_id=None,
            agent_id=None,
            parent_agent_id=None,
            model=None,
            cost_usd_micros=None,
            input_tokens=0,
            output_tokens=0,
            cache_read_tokens=0,
            cache_creation_tokens=0,
            tag_skill=None,
            tag_plugin=None,
            seq=None,
        ),
    )


def test_rows_of_other_sessions_are_not_loaded(db: sqlite3.Connection) -> None:
    _add_session(db, "S1")
    _add_session(db, "S2")
    _add_event(db, "mine", session="S1")
    _add_event(db, "theirs", session="S2", ts="2026-11-26T09:00:00.000Z")
    _add_request(db, "rq-mine", session="S1")
    _add_request(db, "rq-theirs", session="S2", ts="2026-11-26T09:00:00.000Z")
    session = _loaded(db, "S1")
    assert [row.dedupe_key for row in session.events] == ["mine"]
    assert [row.request_key for row in session.requests] == ["rq-mine"]


def test_plain_tuple_rows_load_the_same_as_sqlite_rows(db: sqlite3.Connection) -> None:
    _add_session(db)
    _add_event(db, "k1", seq=1, skill_key="plug:review", attrs_json='{"a": "b"}')
    _add_request(db, "rq-1", cost_usd_micros=7)
    with_rows = _loaded(db)
    db.row_factory = None
    assert load_session(db, "S1") == with_rows


# -- load_session: order -------------------------------------------------------------------------

# (key, ts, seq) in the order the spec sorts them: ts, then coalesce(seq, -1), then dedupe_key.
EVENT_SPECS: tuple[tuple[str, str, int | None], ...] = (
    ("k-b", T0, None),
    ("k-a", T0, None),
    ("k-c", T0, 0),
    ("k-d", T0, -1),
    ("k-z", T0, -5),
    ("k-0", T1000, 1),
    ("k-1", T500, 9),
    ("k-2", T500, 2),
)
EVENT_ORDER = ["k-z", "k-a", "k-b", "k-d", "k-c", "k-2", "k-1", "k-0"]
REQUEST_SPECS: tuple[tuple[str, str, int | None], ...] = (
    ("r-d", T500, 0),
    ("r-b", T0, None),
    ("r-c", T0, 3),
    ("r-a", T0, None),
)
REQUEST_ORDER = ["r-a", "r-b", "r-c", "r-d"]


@pytest.mark.parametrize("order", ORDER_NAMES)
def test_events_come_in_ts_seq_key_order_whatever_the_insert_order(
    db: sqlite3.Connection, order: str
) -> None:
    _add_session(db)
    for index in _insertion_order(order, len(EVENT_SPECS)):
        key, ts, seq = EVENT_SPECS[index]
        _add_event(db, key, ts=ts, seq=seq)
    assert [row.dedupe_key for row in _loaded(db).events] == EVENT_ORDER


@pytest.mark.parametrize("order", ORDER_NAMES)
def test_requests_come_in_ts_seq_key_order_whatever_the_insert_order(
    db: sqlite3.Connection, order: str
) -> None:
    _add_session(db)
    for index in _insertion_order(order, len(REQUEST_SPECS)):
        key, ts, seq = REQUEST_SPECS[index]
        _add_request(db, key, ts=ts, seq=seq)
    assert [row.request_key for row in _loaded(db).requests] == REQUEST_ORDER


def test_a_seq_of_zero_follows_a_missing_seq_at_the_same_instant(db: sqlite3.Connection) -> None:
    _add_session(db)
    _add_event(db, "a-zero", seq=0)
    _add_event(db, "z-none", seq=None)
    assert [row.dedupe_key for row in _loaded(db).events] == ["z-none", "a-zero"]


# -- load_session: attributes --------------------------------------------------------------------


@pytest.mark.parametrize(
    "attrs_json",
    ["{not json", "", "[1, 2]", '"text"', "7", "null", "true", "[" * 50_000, '{"a": [1}'],
)
def test_unusable_attrs_json_gives_an_empty_mapping(
    db: sqlite3.Connection, attrs_json: str
) -> None:
    _add_session(db)
    _add_event(db, "k1", attrs_json=attrs_json)
    assert _loaded(db).events[0].attrs == {}


def test_a_null_attrs_cell_gives_an_empty_mapping() -> None:
    # The column is NOT NULL in the shipped schema, but a loader must not trust that: a database
    # written by another version could hold anything. A table of the same shape, with the column
    # nullable, stands in for it.
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE tel_session (session_id TEXT, user_key TEXT, team_key TEXT, agent TEXT,"
        " is_eval INTEGER, has_hook INTEGER, has_otel INTEGER)"
    )
    conn.execute(
        "CREATE TABLE tel_event (dedupe_key TEXT, ts TEXT, source TEXT, agent TEXT,"
        " event_name TEXT, session_id TEXT, prompt_id TEXT, agent_id TEXT, parent_agent_id TEXT,"
        " tool_use_id TEXT,"
        " request_id TEXT, skill_key TEXT, seq INTEGER, attrs_json TEXT)"
    )
    conn.execute(
        "CREATE TABLE tel_api_request (request_key TEXT, ts TEXT, session_id TEXT, prompt_id TEXT,"
        " agent_id TEXT, parent_agent_id TEXT, model TEXT, cost_usd_micros INTEGER,"
        " input_tokens INTEGER, output_tokens INTEGER, cache_read_tokens INTEGER,"
        " cache_creation_tokens INTEGER, tag_skill TEXT, tag_plugin TEXT, seq INTEGER)"
    )
    conn.execute("INSERT INTO tel_session VALUES ('S1', NULL, NULL, 'claude-code', 0, 1, 0)")
    conn.execute(
        "INSERT INTO tel_event VALUES ('k1', ?, 'hook', 'claude-code', 'skill.loaded', 'S1',"
        " NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
        (T0,),
    )
    conn.execute(
        "INSERT INTO tel_api_request VALUES ('rq-1', ?, 'S1', NULL, NULL, NULL, NULL, NULL,"
        " NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
        (T0,),
    )
    conn.commit()
    try:
        session = _loaded(conn)
    finally:
        conn.close()
    assert session.events[0].attrs == {}
    assert session.requests[0].input_tokens == 0


def test_only_scalar_members_of_attrs_json_are_kept(db: sqlite3.Connection) -> None:
    _add_session(db)
    _add_event(
        db,
        "k1",
        attrs_json=(
            '{"s": "text", "i": 3, "f": 1.5, "b": false, "none": null, "list": [1],'
            ' "obj": {"x": 1}, "nan": NaN, "inf": Infinity}'
        ),
    )
    assert _loaded(db).events[0].attrs == {"s": "text", "i": 3, "f": 1.5, "b": False}


def test_event_attrs_are_read_only(db: sqlite3.Connection) -> None:
    _add_session(db)
    _add_event(db, "k1", attrs_json='{"a": 1}')
    _add_event(db, "k2", attrs_json="{broken")
    for row in _loaded(db).events:
        assert isinstance(row.attrs, Mapping)
        with pytest.raises(TypeError):
            _assign(row.attrs)


def test_a_row_type_is_frozen(db: sqlite3.Connection) -> None:
    _add_session(db)
    _add_event(db, "k1")
    row = _loaded(db).events[0]
    with pytest.raises(dataclasses.FrozenInstanceError):
        _overwrite(row, "dedupe_key")


# -- load_session: reads only --------------------------------------------------------------------


def test_load_session_writes_nothing_and_opens_no_transaction(db: sqlite3.Connection) -> None:
    _add_session(db)
    _add_event(db, "k1")
    _add_request(db, "rq-1")
    changes_before = db.total_changes
    _loaded(db)
    assert db.total_changes == changes_before
    assert not db.in_transaction


def test_load_session_leaves_the_callers_transaction_open(db: sqlite3.Connection) -> None:
    _add_session(db)
    db.execute("BEGIN")
    try:
        _loaded(db)
        assert db.in_transaction
    finally:
        db.rollback()


# -- lane_of -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("agent_id", "expected"), [("A1", "A1"), (None, "main"), ("", "main"), ("main", "main")]
)
def test_lane_of_is_the_agent_id_or_main(agent_id: str | None, expected: str) -> None:
    assert lane_of(_event("k", agent_id=agent_id)) == expected
    assert lane_of(_request("r", agent_id=agent_id)) == expected


# -- lane_chains ---------------------------------------------------------------------------------


def test_no_rows_give_no_chains() -> None:
    assert lane_chains((), ()) == {}


def test_a_lane_without_a_parent_is_a_chain_of_one() -> None:
    chains = lane_chains([_event("k1"), _event("k2", agent_id="A1")], ())
    assert chains == {"A1": ("A1",), "main": ("main",)}


def test_a_chain_runs_up_to_the_grandparent_and_beyond() -> None:
    events = [
        _event("k1", agent_id="A3", parent_agent_id="A2"),
        _event("k2", agent_id="A2", parent_agent_id="A1"),
        _event("k3", agent_id="A1", parent_agent_id="A0"),
        _event("k4", agent_id="A0"),
    ]
    assert lane_chains(events, ()) == {
        "A0": ("A0",),
        "A1": ("A1", "A0"),
        "A2": ("A2", "A1", "A0"),
        "A3": ("A3", "A2", "A1", "A0"),
    }


def test_a_parent_that_owns_no_row_ends_the_chain() -> None:
    chains = lane_chains([_event("k1", agent_id="A1", parent_agent_id="ghost")], ())
    assert chains == {"A1": ("A1", "ghost")}


def test_a_cycle_stops_at_the_first_repeated_lane() -> None:
    events = [
        _event("k1", agent_id="A", parent_agent_id="B"),
        _event("k2", agent_id="B", parent_agent_id="C"),
        _event("k3", agent_id="C", parent_agent_id="A"),
        _event("k4", agent_id="S", parent_agent_id="S"),
    ]
    assert lane_chains(events, ()) == {
        "A": ("A", "B", "C"),
        "B": ("B", "C", "A"),
        "C": ("C", "A", "B"),
        "S": ("S",),
    }


def test_disagreeing_parents_resolve_to_the_smallest_string_in_any_row_order() -> None:
    rows = [
        _event("k1", agent_id="A1", parent_agent_id="Z"),
        _event("k2", agent_id="A1", parent_agent_id="B"),
        _event("k3", agent_id="A1", parent_agent_id="M"),
        _event("k4", agent_id="A1"),
    ]
    expected = {"A1": ("A1", "B")}
    assert lane_chains(rows, ()) == expected
    assert lane_chains(list(reversed(rows)), ()) == expected


def test_parents_seen_only_on_requests_count_and_lanes_merge_across_both_lists() -> None:
    events = [_event("k1", agent_id="A2")]
    requests = [
        _request("r1", agent_id="A2", parent_agent_id="A1"),
        _request("r2", agent_id="A1", parent_agent_id="main"),
        _request("r3"),
    ]
    assert lane_chains(events, requests) == {
        "A1": ("A1", "main"),
        "A2": ("A2", "A1", "main"),
        "main": ("main",),
    }


def test_an_empty_parent_id_is_no_parent() -> None:
    assert lane_chains([_event("k1", agent_id="A1", parent_agent_id="")], ()) == {"A1": ("A1",)}


def test_chains_are_ordered_by_lane_and_read_only() -> None:
    events = [_event("k1", agent_id="B"), _event("k2", agent_id="A"), _event("k3")]
    chains = lane_chains(events, ())
    assert list(chains) == ["A", "B", "main"]
    assert isinstance(chains, MappingProxyType)
    with pytest.raises(TypeError):
        _assign(chains)


# -- row types mirror the tables -----------------------------------------------------------------


def test_invocation_fields_are_the_table_columns_but_id_and_built_at(
    db: sqlite3.Connection,
) -> None:
    columns = [c for c in _table_columns(db, "tel_invocation") if c not in ("id", "built_at")]
    assert [field.name for field in dataclasses.fields(Invocation)] == columns


def test_event_and_request_fields_are_columns_of_their_tables(db: sqlite3.Connection) -> None:
    event_columns = set(_table_columns(db, "tel_event"))
    request_columns = set(_table_columns(db, "tel_api_request"))
    event_fields = {field.name for field in dataclasses.fields(EventRow)} - {"attrs"}
    request_fields = {field.name for field in dataclasses.fields(RequestRow)}
    assert event_fields <= event_columns
    assert request_fields <= request_columns
    assert event_columns - event_fields == {"id", "received_at", "batch_id", "attrs_json"}


def _invocation(**overrides: Any) -> Invocation:
    base: dict[str, Any] = {
        "inv_key": "i1",
        "session_id": "S1",
        "prompt_id": "P1",
        "lane": "main",
        "user_key": "u_1",
        "team_key": None,
        "agent": "claude-code",
        "skill_key": "plug:review",
        "plugin_name": "plug",
        "skill_source": None,
        "name_redacted": False,
        "kind": "agent",
        "tool_use_id": "tu-1",
        "skill_version": None,
        "skill_sha256": None,
        "t0": T0,
        "t1": T500,
        "day": "2026-11-26",
        "batch_size": 1,
        "batch_rank": 0,
        "decision_request_key": None,
        "cost_decision_micros": None,
        "cost_window_micros": None,
        "cost_inv_micros": None,
        "cost_tag_micros": None,
        "ctx_abs_tokens": None,
        "ctx_added_tokens": None,
        "window_requests": None,
        "owner_model": None,
        "latency_ms": None,
        "load_ms": None,
        "load_failed": False,
        "tool_calls": None,
        "error_count": None,
        "tools_json": None,
        "is_eval": False,
        "quality": "full",
    }
    base.update(overrides)
    return Invocation(**base)


@pytest.mark.parametrize("kind", KINDS)
def test_invocation_accepts_every_kind(kind: str) -> None:
    assert _invocation(kind=kind).kind == kind


@pytest.mark.parametrize("quality", QUALITIES)
def test_invocation_accepts_every_quality(quality: str) -> None:
    assert _invocation(quality=quality).quality == quality


def test_invocation_refuses_an_unknown_kind_or_quality() -> None:
    with pytest.raises(ValueError, match="kind"):
        _invocation(kind="guess")
    with pytest.raises(ValueError, match="quality"):
        _invocation(quality="great")


def test_invocation_is_frozen_and_compares_by_value() -> None:
    first = _invocation()
    assert first == _invocation()
    assert first != _invocation(inv_key="i2")
    with pytest.raises(dataclasses.FrozenInstanceError):
        _overwrite(first, "inv_key")


def test_module_exports_what_the_unit_promises() -> None:
    names: Sequence[str] = (
        "SEAL_DAYS",
        "JOIN_TOL_MS",
        "SKILLS_PER_USER_DAY",
        "KINDS",
        "QUALITIES",
        "norm_ts",
        "DeriveConfig",
        "EventRow",
        "RequestRow",
        "SessionRows",
        "Invocation",
        "load_session",
        "lane_of",
        "lane_chains",
    )
    assert all(hasattr(invocations, name) for name in names)

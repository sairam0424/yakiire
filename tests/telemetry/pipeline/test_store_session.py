"""S05 pipeline M1, unit U10: the `tel_session` merge and the `tel_user_alias` writers.

Every expected value below is typed by hand from the rules of the frozen contract (rule 4 for the
session merge, rule 5 for the alias reconcile), never computed by the code under test. The orders
are real: a fresh in-memory database per order, all permutations of three or four writes, and a
Hypothesis property over random writes. The model tests insert event and API rows with plain SQL
(`store_support`), so no other writer is needed. No guard module is imported and nothing is mocked.
"""

from __future__ import annotations

import itertools
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import closing
from dataclasses import dataclass
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.store_support import (
    SESSION,
    add_batch,
    insert_api_request_sql,
    insert_event_sql,
    memory_db,
)
from yakiire.telemetry import store_session
from yakiire.telemetry.pseudonym import pseudonymize

SETTINGS = settings(max_examples=50, deadline=None, derandomize=True)
PSEUDONYM_KEY = bytes(range(32))
K_UR1 = pseudonymize("ur-1", PSEUDONYM_KEY)  # rank 1 id of the T2 scenario
K_U9 = pseudonymize("u-9", PSEUDONYM_KEY)  # rank 3 id of the T2 scenario
T0 = "2026-11-26T09:50:00.000Z"
T1 = "2026-11-26T10:00:00.000Z"
T2 = "2026-11-26T10:10:00.000Z"
T3 = "2026-11-26T10:20:00.000Z"
T4 = "2026-11-26T10:30:00.000Z"
AGENTS = ("unknown", "claude-code", "other-tool")
ORDERS_OF_THREE = list(itertools.permutations(range(3)))


def _key(number: int) -> str:
    """A pseudonym-shaped key whose text order is the order of `number`."""
    return f"u_{number:024x}"


K1, K2, K3, K4 = _key(1), _key(2), _key(3), _key(4)

_DEFAULTS: dict[str, Any] = {
    "new_id": "ses-1",
    "session_id": SESSION,
    "agent": "claude-code",
    "agent_version": None,
    "started_at": T1,
    "last_event_at": T1,
    "user_key": None,
    "user_key_rank": None,
    "team_key": None,
    "is_eval": False,
    "has_hook": True,
    "has_otel": False,
}


class _Ids:
    """A counter that stands in for the store's id factory."""

    def __init__(self) -> None:
        self.count = 0

    def __call__(self) -> str:
        self.count += 1
        return f"id-{self.count}"


@pytest.fixture
def conn() -> Iterator[sqlite3.Connection]:
    connection = memory_db()
    add_batch(connection)
    try:
        yield connection
    finally:
        connection.close()


def _upsert(conn: sqlite3.Connection, **overrides: Any) -> None:
    store_session.upsert_session(conn, **{**_DEFAULTS, **overrides})


def _row(conn: sqlite3.Connection, session_id: str = SESSION) -> dict[str, Any]:
    """The stored session without its id (the id is the one of whichever writer came first)."""
    cursor = conn.execute("SELECT * FROM tel_session WHERE session_id = ?", (session_id,))
    found = cursor.fetchone()
    assert found is not None
    names = [column[0] for column in cursor.description]
    return {name: value for name, value in zip(names, tuple(found), strict=True) if name != "id"}


def _aliases(conn: sqlite3.Connection) -> dict[str, str]:
    rows = conn.execute("SELECT alias_key, user_key FROM tel_user_alias").fetchall()
    return {row["alias_key"]: row["user_key"] for row in rows}


COUNT_SQL = {
    "tel_session": "SELECT COUNT(*) FROM tel_session",
    "tel_user_alias": "SELECT COUNT(*) FROM tel_user_alias",
}


def _count(conn: sqlite3.Connection, table: str) -> int:
    total: int = conn.execute(COUNT_SQL[table]).fetchone()[0]
    return total


def _see_user(
    conn: sqlite3.Connection,
    ids: _Ids,
    candidates: Sequence[tuple[int, str]],
    **overrides: Any,
) -> int:
    """What the store does for one record: best candidate, upsert, then the alias reconcile."""
    best = min(candidates) if candidates else None
    previous = store_session.read_session_user(conn, SESSION)
    _upsert(
        conn,
        new_id=ids(),
        user_key=None if best is None else best[1],
        user_key_rank=None if best is None else best[0],
        **overrides,
    )
    return store_session.link_user_aliases(
        conn,
        new_ids=ids,
        session_id=SESSION,
        previous=previous,
        candidate_keys=[key for _, key in candidates],
    )


# --- the session merge --------------------------------------------------------------------


@pytest.mark.parametrize("order", ORDERS_OF_THREE)
def test_started_at_is_min_and_last_event_at_is_max_in_any_order(
    conn: sqlite3.Connection, order: tuple[int, ...]
) -> None:
    spans = [(T1, T2), (T0, T0), (T3, T4)]
    for index in order:
        _upsert(conn, started_at=spans[index][0], last_event_at=spans[index][1])
    row = _row(conn)
    assert row["started_at"] == T0
    assert row["last_event_at"] == T4
    assert _count(conn, "tel_session") == 1


@pytest.mark.parametrize("pair", [("unknown", "claude-code"), ("claude-code", "unknown")])
def test_agent_merge_known_beats_unknown_in_both_orders(
    conn: sqlite3.Connection, pair: tuple[str, str]
) -> None:
    for agent in pair:
        _upsert(conn, agent=agent)
    assert _row(conn)["agent"] == "claude-code"


@pytest.mark.parametrize("pair", list(itertools.product(AGENTS, AGENTS)))
def test_sql_merge_equals_the_pure_merge_agent_for_every_pair(
    conn: sqlite3.Connection, pair: tuple[str, str]
) -> None:
    current, incoming = pair
    _upsert(conn, agent=current)
    _upsert(conn, agent=incoming)
    assert _row(conn)["agent"] == store_session.merge_agent(current, incoming)


@pytest.mark.parametrize(
    ("current", "incoming", "expected"),
    [
        ("unknown", "unknown", "unknown"),
        ("unknown", "other-tool", "other-tool"),
        ("other-tool", "unknown", "other-tool"),
        ("claude-code", "other-tool", "claude-code"),
        ("other-tool", "claude-code", "claude-code"),
        ("zeta", "alpha", "alpha"),
    ],
)
def test_merge_agent_table(current: str, incoming: str, expected: str) -> None:
    assert store_session.merge_agent(current, incoming) == expected


@SETTINGS
@given(
    st.sampled_from(("unknown", "claude-code", "other-tool", "alpha")),
    st.sampled_from(("unknown", "claude-code", "other-tool", "alpha")),
    st.sampled_from(("unknown", "claude-code", "other-tool", "alpha")),
)
def test_merge_agent_is_commutative_associative_and_idempotent(a: str, b: str, c: str) -> None:
    merge = store_session.merge_agent
    assert merge(a, b) == merge(b, a)
    assert merge(merge(a, b), c) == merge(a, merge(b, c))
    assert merge(a, a) == a


@pytest.mark.parametrize("pair", [("other-tool", "claude-code"), ("claude-code", "other-tool")])
def test_two_known_agents_keep_the_smaller(conn: sqlite3.Connection, pair: tuple[str, str]) -> None:
    for agent in pair:
        _upsert(conn, agent=agent)
    assert _row(conn)["agent"] == "claude-code"


def test_hook_then_otel_and_otel_then_hook_give_the_same_row() -> None:
    """T2 S3: a hook-only claude-code session, then OTel other-tool, leaves claude-code."""
    hook: dict[str, Any] = {
        "agent": "claude-code",
        "has_hook": True,
        "has_otel": False,
        "started_at": T1,
    }
    otel: dict[str, Any] = {
        "agent": "other-tool",
        "agent_version": "2.0.0",
        "has_hook": False,
        "has_otel": True,
        "started_at": T0,
        "last_event_at": T2,
    }
    rows = []
    for first, second in ((hook, otel), (otel, hook)):
        with closing(memory_db()) as connection:
            _upsert(connection, **first)
            _upsert(connection, **second)
            rows.append(_row(connection))
    assert rows[0] == rows[1]
    assert rows[0]["agent"] == "claude-code"
    assert rows[0]["agent_version"] == "2.0.0"
    assert (rows[0]["has_hook"], rows[0]["has_otel"]) == (1, 1)
    assert (rows[0]["started_at"], rows[0]["last_event_at"]) == (T0, T2)


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_is_eval_and_has_flags_are_ored(conn: sqlite3.Connection, order: tuple[int, ...]) -> None:
    writes = [
        {"is_eval": False, "has_hook": True, "has_otel": False},
        {"is_eval": True, "has_hook": False, "has_otel": True},
    ]
    for index in order:
        _upsert(conn, **writes[index])
    row = _row(conn)
    assert (row["is_eval"], row["has_hook"], row["has_otel"]) == (1, 1, 1)


def test_a_later_record_never_clears_what_an_earlier_one_set(conn: sqlite3.Connection) -> None:
    _upsert(
        conn,
        agent_version="1.2.0",
        team_key="team-a",
        user_key=K1,
        user_key_rank=1,
        is_eval=True,
        ended_at=T2,
        end_reason="clear",
    )
    _upsert(conn, agent="unknown", has_hook=False)
    row = _row(conn)
    assert row["agent"] == "claude-code"
    assert row["agent_version"] == "1.2.0"
    assert row["team_key"] == "team-a"
    assert (row["user_key"], row["user_key_rank"]) == (K1, 1)
    assert (row["is_eval"], row["has_hook"]) == (1, 1)
    assert (row["ended_at"], row["end_reason"]) == (T2, "clear")


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_version_and_team_keep_the_smaller_non_null_value(
    conn: sqlite3.Connection, order: tuple[int, ...]
) -> None:
    writes: list[dict[str, Any]] = [
        {"agent_version": "1.2.0", "team_key": None},
        {"agent_version": "1.10.0", "team_key": "team-b"},
    ]
    for index in order:
        _upsert(conn, **writes[index])
    row = _row(conn)
    assert row["agent_version"] == "1.10.0"  # text order: "1.10.0" < "1.2.0"
    assert row["team_key"] == "team-b"


# --- the user key and its rank ------------------------------------------------------------


@pytest.mark.parametrize("order", [((3, K_U9), (1, K_UR1)), ((1, K_UR1), (3, K_U9))])
def test_best_rank_wins_in_both_orders(
    conn: sqlite3.Connection, order: tuple[tuple[int, str], ...]
) -> None:
    for rank, key in order:
        _upsert(conn, user_key=key, user_key_rank=rank)
    assert store_session.read_session_user(conn, SESSION) == (K_UR1, 1)


@pytest.mark.parametrize("order", [((2, K3), (2, K2)), ((2, K2), (2, K3))])
def test_equal_rank_keeps_the_smaller_key(
    conn: sqlite3.Connection, order: tuple[tuple[int, str], ...]
) -> None:
    for rank, key in order:
        _upsert(conn, user_key=key, user_key_rank=rank)
    assert store_session.read_session_user(conn, SESSION) == (K2, 2)


def test_a_record_without_a_user_fills_nothing_and_clears_nothing(
    conn: sqlite3.Connection,
) -> None:
    _upsert(conn)
    assert store_session.read_session_user(conn, SESSION) == (None, None)
    _upsert(conn, user_key=K3, user_key_rank=3)
    _upsert(conn)
    assert store_session.read_session_user(conn, SESSION) == (K3, 3)


def test_read_session_user_is_none_for_an_unknown_session(conn: sqlite3.Connection) -> None:
    assert store_session.read_session_user(conn, "nope") is None


@pytest.mark.parametrize(
    ("user_key", "user_key_rank"), [(K1, None), (None, 1), (K1, 0), (K1, 4), (K1, -1)]
)
def test_upsert_rejects_an_inconsistent_user_pair(
    conn: sqlite3.Connection, user_key: str | None, user_key_rank: int | None
) -> None:
    with pytest.raises(ValueError, match="user_key"):
        _upsert(conn, user_key=user_key, user_key_rank=user_key_rank)
    assert _count(conn, "tel_session") == 0


# --- the alias reconcile ------------------------------------------------------------------


def test_t2_alias_second_body_with_only_user_id_adds_alias_u9_to_ur1_and_keeps_rank_1(
    conn: sqlite3.Connection,
) -> None:
    ids = _Ids()
    first = _see_user(conn, ids, [(1, K_UR1)])
    second = _see_user(conn, ids, [(3, K_U9)])
    assert (first, second) == (0, 1)
    assert _aliases(conn) == {K_U9: K_UR1}
    assert store_session.read_session_user(conn, SESSION) == (K_UR1, 1)
    dump = "\n".join(conn.iterdump())
    assert "ur-1" not in dump
    assert "u-9" not in dump


def test_rank_3_first_then_rank_1_aliases_the_old_key_to_the_new_one(
    conn: sqlite3.Connection,
) -> None:
    ids = _Ids()
    assert _see_user(conn, ids, [(3, K_U9)]) == 0
    assert store_session.read_session_user(conn, SESSION) == (K_U9, 3)
    assert _see_user(conn, ids, [(1, K_UR1)]) == 1
    assert store_session.read_session_user(conn, SESSION) == (K_UR1, 1)
    assert _aliases(conn) == {K_U9: K_UR1}


def test_one_record_with_two_candidates_aliases_the_loser_once(conn: sqlite3.Connection) -> None:
    ids = _Ids()
    assert _see_user(conn, ids, [(1, K1), (3, K3), (3, K3)]) == 1
    assert _aliases(conn) == {K3: K1}
    assert _see_user(conn, ids, [(1, K1), (3, K3)]) == 0
    assert _count(conn, "tel_user_alias") == 1


def test_link_user_aliases_changes_nothing_without_a_session_or_a_user(
    conn: sqlite3.Connection,
) -> None:
    ids = _Ids()
    store_session.link_user_aliases(
        conn, new_ids=ids, session_id="nope", previous=None, candidate_keys=[K1, K2]
    )
    assert _see_user(conn, ids, []) == 0
    result = store_session.link_user_aliases(
        conn, new_ids=ids, session_id=SESSION, previous=(K3, 3), candidate_keys=[K2]
    )
    assert result == 0
    assert _count(conn, "tel_user_alias") == 0


def test_alias_to_itself_and_cycles_are_not_stored(conn: sqlite3.Connection) -> None:
    ids = _Ids()
    assert store_session.add_alias(conn, new_id=ids(), alias_key=K1, user_key=K1) is False
    assert _aliases(conn) == {}
    assert store_session.add_alias(conn, new_id=ids(), alias_key=K1, user_key=K2) is True
    assert store_session.add_alias(conn, new_id=ids(), alias_key=K2, user_key=K1) is False
    assert _aliases(conn) == {K1: K2}
    assert store_session.add_alias(conn, new_id=ids(), alias_key=K2, user_key=K3) is True
    assert _aliases(conn) == {K1: K3, K2: K3}
    assert store_session.add_alias(conn, new_id=ids(), alias_key=K3, user_key=K1) is False
    assert _aliases(conn) == {K1: K3, K2: K3}


@pytest.mark.parametrize("targets", [(K2, K1), (K1, K2)])
def test_alias_conflict_keeps_the_smaller_target_in_both_orders(
    conn: sqlite3.Connection, targets: tuple[str, str]
) -> None:
    ids = _Ids()
    written = [
        store_session.add_alias(conn, new_id=ids(), alias_key=K4, user_key=target)
        for target in targets
    ]
    assert _aliases(conn) == {K4: K1}
    assert written == ([True, True] if targets == (K2, K1) else [True, False])
    assert _count(conn, "tel_user_alias") == 1


def test_adding_the_same_alias_twice_writes_once(conn: sqlite3.Connection) -> None:
    ids = _Ids()
    assert store_session.add_alias(conn, new_id=ids(), alias_key=K2, user_key=K1) is True
    assert store_session.add_alias(conn, new_id=ids(), alias_key=K2, user_key=K1) is False
    assert _aliases(conn) == {K2: K1}


def test_a_new_alias_resolves_its_target_through_an_existing_alias(
    conn: sqlite3.Connection,
) -> None:
    ids = _Ids()
    store_session.add_alias(conn, new_id=ids(), alias_key=K3, user_key=K2)
    store_session.add_alias(conn, new_id=ids(), alias_key=K2, user_key=K1)
    assert _aliases(conn) == {K3: K1, K2: K1}
    assert store_session.add_alias(conn, new_id=ids(), alias_key=K4, user_key=K3) is True
    assert _aliases(conn) == {K4: K1, K3: K1, K2: K1}


@pytest.mark.parametrize("order", ORDERS_OF_THREE)
def test_alias_chains_are_flattened_in_every_order_of_three_ranks(
    conn: sqlite3.Connection, order: tuple[int, ...]
) -> None:
    ids = _Ids()
    sightings = [(1, K1), (2, K2), (3, K3)]
    for index in order:
        _see_user(conn, ids, [sightings[index]])
    aliases = _aliases(conn)
    assert aliases == {K2: K1, K3: K1}
    assert not set(aliases.values()) & set(aliases)  # no alias points at another alias
    assert store_session.read_session_user(conn, SESSION) == (K1, 1)


# --- ended sessions -----------------------------------------------------------------------


def test_session_ended_sets_ended_at_and_reason(conn: sqlite3.Connection) -> None:
    _upsert(conn)
    assert (_row(conn)["ended_at"], _row(conn)["end_reason"]) == (None, None)
    _upsert(conn, ended_at=T2, end_reason="clear")
    _upsert(conn)
    row = _row(conn)
    assert (row["ended_at"], row["end_reason"]) == (T2, "clear")


@pytest.mark.parametrize("order", ORDERS_OF_THREE)
def test_the_latest_end_wins_with_its_reason_in_any_order(
    conn: sqlite3.Connection, order: tuple[int, ...]
) -> None:
    ends = [(T2, "clear"), (T3, "logout"), (None, None)]
    for index in order:
        _upsert(conn, ended_at=ends[index][0], end_reason=ends[index][1])
    row = _row(conn)
    assert (row["ended_at"], row["end_reason"]) == (T3, "logout")


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_an_equal_end_time_keeps_the_smaller_reason(
    conn: sqlite3.Connection, order: tuple[int, ...]
) -> None:
    ends = [(T3, "logout"), (T3, "clear")]
    for index in order:
        _upsert(conn, ended_at=ends[index][0], end_reason=ends[index][1])
    row = _row(conn)
    assert (row["ended_at"], row["end_reason"]) == (T3, "clear")


# --- model_first --------------------------------------------------------------------------

STARTED_EVENTS = [
    ("k-late", T2, None, "m-late"),
    ("k-early", T0, None, "m-early"),
    ("k-mid", T1, None, "m-mid"),
]


def _model_first(conn: sqlite3.Connection) -> str | None:
    found = conn.execute("SELECT model_first FROM tel_session").fetchone()
    assert found is not None
    value: str | None = found[0]
    return value


@pytest.mark.parametrize("order", ORDERS_OF_THREE)
def test_model_first_is_the_earliest_by_ts_and_order_independent(
    conn: sqlite3.Connection, order: tuple[int, ...]
) -> None:
    _upsert(conn)
    for index in order:
        key, ts, seq, model = STARTED_EVENTS[index]
        insert_event_sql(conn, dedupe_key=key, ts=ts, seq=seq, attrs={"model": model})
    store_session.refresh_model_first(conn, SESSION)
    assert _model_first(conn) == "m-early"
    store_session.refresh_model_first(conn, SESSION)
    assert _model_first(conn) == "m-early"


@pytest.mark.parametrize("order", [(0, 1, 2), (2, 1, 0), (1, 2, 0)])
def test_model_first_ties_use_the_seq_then_the_key(
    conn: sqlite3.Connection, order: tuple[int, ...]
) -> None:
    rows = [("k-b", 4, "m-seq4-b"), ("k-a", 4, "m-seq4-a"), ("k-n", None, "m-no-seq")]
    _upsert(conn)
    for index in order:
        key, seq, model = rows[index]
        insert_event_sql(conn, dedupe_key=key, ts=T1, seq=seq, attrs={"model": model})
    store_session.refresh_model_first(conn, SESSION)
    assert _model_first(conn) == "m-no-seq"  # a missing seq sorts before seq 0
    conn.execute("DELETE FROM tel_event WHERE dedupe_key = 'k-n'")
    store_session.refresh_model_first(conn, SESSION)
    assert _model_first(conn) == "m-seq4-a"


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_model_first_falls_back_to_the_earliest_api_request(
    conn: sqlite3.Connection, order: tuple[int, ...]
) -> None:
    requests = [("r-late", T2, "api-late"), ("r-early", T1, "api-early")]
    _upsert(conn)
    for index in order:
        key, ts, model = requests[index]
        insert_api_request_sql(conn, request_key=key, ts=ts, model=model)
    insert_api_request_sql(conn, request_key="r-none", ts=T0, model=None)
    store_session.refresh_model_first(conn, SESSION)
    assert _model_first(conn) == "api-early"


def test_model_first_prefers_the_started_event_over_an_earlier_api_request(
    conn: sqlite3.Connection,
) -> None:
    _upsert(conn)
    insert_api_request_sql(conn, request_key="r-1", ts=T0, model="api-model")
    insert_event_sql(conn, dedupe_key="k-1", ts=T2, attrs={"model": "event-model"})
    store_session.refresh_model_first(conn, SESSION)
    assert _model_first(conn) == "event-model"


def test_model_first_skips_events_that_carry_no_text_model(conn: sqlite3.Connection) -> None:
    _upsert(conn)
    insert_event_sql(conn, dedupe_key="k-none", ts=T0, attrs={})
    insert_event_sql(conn, dedupe_key="k-number", ts=T0, seq=1, attrs={"model": 5})
    insert_event_sql(conn, dedupe_key="k-empty", ts=T0, seq=2, attrs={"model": ""})
    insert_event_sql(
        conn,
        dedupe_key="k-tool",
        ts=T0,
        seq=3,
        event_name="tool.called",
        attrs={"model": "tool-model"},
    )
    insert_event_sql(
        conn, dedupe_key="k-other", ts=T0, seq=4, session_id="S2", attrs={"model": "other-session"}
    )
    store_session.refresh_model_first(conn, SESSION)
    assert _model_first(conn) is None
    insert_event_sql(conn, dedupe_key="k-ok", ts=T1, attrs={"model": "real"})
    store_session.refresh_model_first(conn, SESSION)
    assert _model_first(conn) == "real"


def test_refresh_model_first_creates_no_row_and_upsert_never_touches_it(
    conn: sqlite3.Connection,
) -> None:
    store_session.refresh_model_first(conn, "nope")
    assert _count(conn, "tel_session") == 0
    _upsert(conn)
    insert_event_sql(conn, dedupe_key="k-1", ts=T1, attrs={"model": "m-1"})
    store_session.refresh_model_first(conn, SESSION)
    _upsert(conn, agent="other-tool", last_event_at=T3)
    assert _model_first(conn) == "m-1"


# --- all orders ---------------------------------------------------------------------------

FOUR_WRITES: list[dict[str, Any]] = [
    {
        "agent": "unknown",
        "agent_version": "1.2.0",
        "started_at": T1,
        "last_event_at": T1,
        "user_key": K3,
        "user_key_rank": 3,
        "has_hook": True,
        "has_otel": False,
    },
    {
        "agent": "claude-code",
        "started_at": T0,
        "last_event_at": T0,
        "user_key": K2,
        "user_key_rank": 2,
        "team_key": "team-z",
        "has_hook": False,
        "has_otel": True,
    },
    {
        "agent": "other-tool",
        "started_at": T2,
        "last_event_at": T3,
        "user_key": K1,
        "user_key_rank": 3,
        "team_key": "team-a",
        "is_eval": True,
        "ended_at": T3,
        "end_reason": "logout",
    },
    {
        "agent": "claude-code",
        "agent_version": "1.10.0",
        "started_at": T1,
        "last_event_at": T4,
        "ended_at": T2,
        "end_reason": "clear",
        "has_hook": False,
        "has_otel": False,
    },
]
FOUR_WRITES_ROW: dict[str, Any] = {
    "session_id": SESSION,
    "user_key": K2,
    "user_key_rank": 2,
    "team_key": "team-a",
    "agent": "claude-code",
    "agent_version": "1.10.0",
    "model_first": None,
    "started_at": T0,
    "last_event_at": T4,
    "ended_at": T3,
    "end_reason": "logout",
    "is_eval": 1,
    "has_hook": 1,
    "has_otel": 1,
}


@pytest.mark.parametrize("order", list(itertools.permutations(range(4))))
def test_all_permutations_of_four_upserts_give_one_identical_row(
    conn: sqlite3.Connection, order: tuple[int, ...]
) -> None:
    for index in order:
        _upsert(conn, **FOUR_WRITES[index])
    assert _row(conn) == FOUR_WRITES_ROW


@dataclass(frozen=True)
class Spec:
    agent: str
    agent_version: str | None
    span: tuple[str, str]
    user: tuple[int, str] | None
    team_key: str | None
    is_eval: bool
    has_hook: bool
    has_otel: bool
    ended: tuple[str, str] | None


_TIMES = (T0, T1, T2, T3, T4)
_VERSIONS: list[str | None] = [None, "1.2.0", "1.10.0"]
_TEAMS: list[str | None] = [None, "team-a", "team-b"]
_USERS: list[tuple[int, str] | None] = [None, (1, K1), (2, K2), (2, K3), (3, K1), (3, K3)]
_ENDS: list[tuple[str, str] | None] = [None, (T2, "clear"), (T3, "logout"), (T3, "clear")]
SPECS = st.builds(
    Spec,
    agent=st.sampled_from(AGENTS),
    agent_version=st.sampled_from(_VERSIONS),
    span=st.tuples(st.sampled_from(_TIMES), st.sampled_from(_TIMES)).map(
        lambda pair: (min(pair), max(pair))
    ),
    user=st.sampled_from(_USERS),
    team_key=st.sampled_from(_TEAMS),
    is_eval=st.booleans(),
    has_hook=st.booleans(),
    has_otel=st.booleans(),
    ended=st.sampled_from(_ENDS),
)


def _row_after(specs: Sequence[Spec]) -> dict[str, Any]:
    with closing(memory_db()) as connection:
        for spec in specs:
            _upsert(
                connection,
                agent=spec.agent,
                agent_version=spec.agent_version,
                started_at=spec.span[0],
                last_event_at=spec.span[1],
                user_key=None if spec.user is None else spec.user[1],
                user_key_rank=None if spec.user is None else spec.user[0],
                team_key=spec.team_key,
                is_eval=spec.is_eval,
                has_hook=spec.has_hook,
                has_otel=spec.has_otel,
                ended_at=None if spec.ended is None else spec.ended[0],
                end_reason=None if spec.ended is None else spec.ended[1],
            )
        return _row(connection)


@SETTINGS
@given(st.lists(SPECS, min_size=1, max_size=5))
def test_random_upserts_give_the_same_row_in_every_order(specs: list[Spec]) -> None:
    forward = _row_after(specs)
    assert _row_after(list(reversed(specs))) == forward
    assert _row_after(specs[1:] + specs[:1]) == forward

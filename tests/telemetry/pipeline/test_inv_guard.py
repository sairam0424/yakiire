"""S05 pipeline M2, unit U08: `inv_key`, `assign_keys` and `apply_cardinality_guard`.

Every expected value is typed from the rule of spec 5.4 steps 10 and 11 or computed with `hashlib`
in the test, never read back from the code under test. Stored rows are written with plain SQL and
committed, so the guard always runs outside a transaction. No guard module is imported and nothing
is mocked.
"""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Iterator, Sequence
from dataclasses import replace

import pytest

from tests.telemetry.pipeline.store_support import memory_db
from yakiire.core.clock import format_utc_ms, parse_utc
from yakiire.telemetry.inv_write import OTHER_KEY, apply_cardinality_guard, assign_keys, inv_key
from yakiire.telemetry.invocations import SKILLS_PER_USER_DAY, DeriveConfig, Invocation

NOW = "2026-11-26T10:10:00.000Z"
HORIZON = "2026-11-12T10:10:00.000Z"  # NOW minus the 14 days of the seal
T0 = "2026-11-26T10:00:00.000Z"  # unsealed
SEALED_BASE = "2026-11-12T09:00:00.000Z"  # well before the horizon: sealed
SEALED_T0 = "2026-11-12T10:09:59.999Z"  # one millisecond before the horizon: sealed
AT_HORIZON_T0 = HORIZON  # exactly at the horizon: unsealed
LATER_SAME_DAY = "2026-11-12T10:20:00.000Z"  # unsealed, on the day of the horizon
OTHER_DAY_T0 = "2026-11-25T10:00:00.000Z"
CFG = DeriveConfig(now=NOW)
CAP = 512


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    try:
        yield conn
    finally:
        conn.close()


def _inv(
    skill: str,
    *,
    session: str = "S1",
    prompt: str | None = "P1",
    kind: str = "agent",
    user: str | None = "u_1",
    t0: str = T0,
    lane: str = "main",
) -> Invocation:
    return Invocation(
        inv_key="",
        session_id=session,
        prompt_id=prompt,
        lane=lane,
        user_key=user,
        team_key=None,
        agent="claude-code",
        skill_key=skill,
        plugin_name=None,
        skill_source=None,
        name_redacted=False,
        kind=kind,
        tool_use_id=None,
        skill_version=None,
        skill_sha256=None,
        t0=t0,
        t1=t0,
        day=t0[:10],
        batch_size=1,
        batch_rank=0,
        decision_request_key=None,
        cost_decision_micros=None,
        cost_window_micros=None,
        cost_inv_micros=None,
        cost_tag_micros=None,
        ctx_abs_tokens=None,
        ctx_added_tokens=None,
        window_requests=None,
        owner_model=None,
        latency_ms=None,
        load_ms=None,
        load_failed=False,
        tool_calls=None,
        error_count=None,
        tools_json=None,
        is_eval=False,
        quality="hook_only",
    )


def _names(count: int, *, start: int = 0) -> list[str]:
    return [f"skill-{n:03d}" for n in range(start, start + count)]


def _rows(
    names: Sequence[str],
    *,
    session: str = "S1",
    user: str | None = "u_1",
    t0: str = T0,
    step_ms: int = 1,
) -> list[Invocation]:
    """One row per name; the start of each is `t0` plus `step_ms` times its index."""
    base = parse_utc(t0)
    return [
        _inv(name, session=session, user=user, t0=format_utc_ms(base + n * step_ms))
        for n, name in enumerate(names)
    ]


def _store(conn: sqlite3.Connection, rows: Sequence[Invocation]) -> None:
    """Write `rows` (given keys by `assign_keys`) with plain SQL and commit."""
    conn.executemany(
        "INSERT INTO tel_invocation (id, inv_key, session_id, user_key, team_key, agent,"
        " skill_key, kind, t0, t1, day, quality, built_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                f"id-{row.inv_key}",
                row.inv_key,
                row.session_id,
                row.user_key,
                row.team_key,
                row.agent,
                row.skill_key,
                row.kind,
                row.t0,
                row.t1,
                row.day,
                row.quality,
                NOW,
            )
            for row in rows
        ],
    )
    conn.commit()


def _kept(rows: Sequence[Invocation]) -> set[str]:
    return {row.skill_key for row in rows if row.skill_key != OTHER_KEY}


# --- inv_key --------------------------------------------------------------------------------------


def test_inv_key_is_32_lowercase_hex_digits_and_stable() -> None:
    key = inv_key("S1", "P1", "alpha", "user", 0)
    assert len(key) == 32
    assert set(key) <= set("0123456789abcdef")
    assert key == inv_key("S1", "P1", "alpha", "user", 0)


def test_inv_key_is_the_sha256_prefix_of_the_pipe_joined_fields() -> None:
    expected = hashlib.sha256(b"S1|P1|alpha|user|3").hexdigest()[:32]
    assert inv_key("S1", "P1", "alpha", "user", 3) == expected


def test_inv_key_reads_a_missing_prompt_id_as_the_empty_text() -> None:
    expected = hashlib.sha256(b"S1||alpha|agent|0").hexdigest()[:32]
    assert inv_key("S1", None, "alpha", "agent", 0) == expected
    assert inv_key("S1", "", "alpha", "agent", 0) == expected


def test_inv_key_hashes_utf8_not_a_narrower_encoding() -> None:
    expected = hashlib.sha256("S\u00e9|P1|alpha|user|0".encode()).hexdigest()[:32]
    assert inv_key("S\u00e9", "P1", "alpha", "user", 0) == expected


@pytest.mark.parametrize(
    "changed",
    [
        ("S2", "P1", "alpha", "user", 0),
        ("S1", "P2", "alpha", "user", 0),
        ("S1", "P1", "beta", "user", 0),
        ("S1", "P1", "alpha", "agent", 0),
        ("S1", "P1", "alpha", "user", 1),
    ],
)
def test_inv_key_changes_with_every_field(changed: tuple[str, str, str, str, int]) -> None:
    assert inv_key(*changed) != inv_key("S1", "P1", "alpha", "user", 0)


def test_inv_key_with_a_negative_ordinal_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="ordinal"):
        inv_key("S1", "P1", "alpha", "user", -1)


# --- assign_keys ----------------------------------------------------------------------------------


def test_ordinal_counts_per_prompt_skill_and_kind_group() -> None:
    rows = [
        _inv("alpha", prompt="P1", kind="user"),
        _inv("alpha", prompt="P1", kind="user"),
        _inv("beta", prompt="P1", kind="user"),
        _inv("alpha", prompt="P2", kind="user"),
        _inv("alpha", prompt="P1", kind="agent"),
        _inv("alpha", prompt="P1", kind="user"),
    ]
    keyed = assign_keys(rows)
    expected = [
        inv_key("S1", "P1", "alpha", "user", 0),
        inv_key("S1", "P1", "alpha", "user", 1),
        inv_key("S1", "P1", "beta", "user", 0),
        inv_key("S1", "P2", "alpha", "user", 0),
        inv_key("S1", "P1", "alpha", "agent", 0),
        inv_key("S1", "P1", "alpha", "user", 2),
    ]
    assert [row.inv_key for row in keyed] == expected


def test_ordinal_is_not_counted_over_the_whole_session() -> None:
    keyed = assign_keys([_inv("alpha"), _inv("beta"), _inv("gamma")])
    assert [row.inv_key for row in keyed] == [
        inv_key("S1", "P1", skill, "agent", 0) for skill in ("alpha", "beta", "gamma")
    ]


def test_ordinals_follow_the_order_given() -> None:
    first = _inv("alpha", t0="2026-11-26T10:00:00.000Z")
    second = _inv("alpha", t0="2026-11-26T10:00:01.000Z")
    forward = assign_keys([first, second])
    backward = assign_keys([second, first])
    assert [row.t0 for row in forward] == [first.t0, second.t0]
    assert forward[0].inv_key == inv_key("S1", "P1", "alpha", "agent", 0)
    assert backward[0].t0 == second.t0
    assert backward[0].inv_key == inv_key("S1", "P1", "alpha", "agent", 0)
    assert backward[1].inv_key == inv_key("S1", "P1", "alpha", "agent", 1)


def test_null_prompt_rows_form_one_group_and_share_it_with_the_empty_prompt() -> None:
    keyed = assign_keys([_inv("alpha", prompt=None), _inv("alpha", prompt=""), _inv("alpha")])
    assert keyed[0].inv_key == inv_key("S1", None, "alpha", "agent", 0)
    assert keyed[1].inv_key == inv_key("S1", "", "alpha", "agent", 1)
    assert keyed[2].inv_key == inv_key("S1", "P1", "alpha", "agent", 0)
    assert len({row.inv_key for row in keyed}) == 3


def test_the_lane_is_not_part_of_the_key() -> None:
    keyed = assign_keys([_inv("alpha", lane="main"), _inv("alpha", lane="sub-1")])
    assert [row.inv_key for row in keyed] == [
        inv_key("S1", "P1", "alpha", "agent", 0),
        inv_key("S1", "P1", "alpha", "agent", 1),
    ]


def test_rows_of_two_sessions_are_a_value_error() -> None:
    with pytest.raises(ValueError, match="one session"):
        assign_keys([_inv("alpha", session="S1"), _inv("beta", session="S2")])


def test_no_rows_give_no_rows() -> None:
    assert assign_keys([]) == []


def test_assign_keys_returns_new_rows_and_leaves_the_input_alone() -> None:
    rows = [_inv("alpha"), _inv("alpha")]
    snapshot = list(rows)
    keyed = assign_keys(rows)
    assert rows == snapshot
    assert all(row.inv_key == "" for row in rows)
    assert all(new is not old for new, old in zip(keyed, rows, strict=True))
    assert [replace(row, inv_key="") for row in keyed] == rows


def test_assign_keys_gives_distinct_keys_and_equal_lists_on_two_calls() -> None:
    rows = _rows(_names(40)) + _rows(["alpha"] * 5)
    keyed = assign_keys(rows)
    assert len({row.inv_key for row in keyed}) == len(rows)
    assert assign_keys(rows) == keyed


# --- apply_cardinality_guard ----------------------------------------------------------------------


def test_cap_constant_is_512() -> None:
    assert SKILLS_PER_USER_DAY == CAP


def test_600_distinct_names_end_with_512_kept_and_88_other(db: sqlite3.Connection) -> None:
    names = _names(600)
    rows = _rows(names)
    guarded = apply_cardinality_guard(db, rows, CFG)
    assert len(guarded) == 600
    assert _kept(guarded) == set(names[:CAP])
    assert [row.skill_key for row in guarded[:CAP]] == names[:CAP]
    assert [row.skill_key for row in guarded[CAP:]] == [OTHER_KEY] * 88
    assert apply_cardinality_guard(db, guarded, CFG) == guarded


def test_other_rows_are_numbered_among_themselves_when_keys_come_second(
    db: sqlite3.Connection,
) -> None:
    keyed = assign_keys(apply_cardinality_guard(db, _rows(_names(600)), CFG))
    assert len({row.inv_key for row in keyed}) == 600
    others = [row for row in keyed if row.skill_key == OTHER_KEY]
    assert [row.inv_key for row in others] == [
        inv_key("S1", "P1", OTHER_KEY, "agent", n) for n in range(88)
    ]


def test_a_rebuild_after_the_rows_were_stored_is_a_no_op(db: sqlite3.Connection) -> None:
    rows = _rows(_names(600))
    first = assign_keys(apply_cardinality_guard(db, rows, CFG))
    _store(db, first)
    second = assign_keys(apply_cardinality_guard(db, rows, CFG))
    assert second == first


def test_exactly_512_distinct_names_all_keep_their_key(db: sqlite3.Connection) -> None:
    rows = _rows(_names(CAP))
    assert apply_cardinality_guard(db, rows, CFG) == rows


def test_the_513th_distinct_name_becomes_other_and_only_it(db: sqlite3.Connection) -> None:
    rows = _rows(_names(CAP + 1))
    guarded = apply_cardinality_guard(db, rows, CFG)
    assert guarded[:CAP] == rows[:CAP]
    assert guarded[CAP] == replace(rows[CAP], skill_key=OTHER_KEY)


def test_a_counted_name_keeps_its_key_after_the_cap_is_reached(db: sqlite3.Connection) -> None:
    rows = _rows([*_names(CAP), "skill-000", "skill-new"])
    guarded = apply_cardinality_guard(db, rows, CFG)
    assert guarded[CAP].skill_key == "skill-000"
    assert guarded[CAP + 1].skill_key == OTHER_KEY


def test_the_cap_is_per_user_day_not_per_session(db: sqlite3.Connection) -> None:
    _store(db, assign_keys(_rows(_names(300), session="S0")))
    rows = _rows(_names(300, start=1000), session="S1")
    guarded = apply_cardinality_guard(db, rows, CFG)
    assert [row.skill_key for row in guarded[: CAP - 300]] == _names(CAP - 300, start=1000)
    assert {row.skill_key for row in guarded[CAP - 300 :]} == {OTHER_KEY}
    assert len(_kept(guarded)) == CAP - 300


def test_a_name_stored_by_another_session_is_already_counted(db: sqlite3.Connection) -> None:
    _store(db, assign_keys(_rows(_names(CAP), session="S0")))
    rows = [_inv("skill-007", session="S1"), _inv("skill-brand-new", session="S1")]
    guarded = apply_cardinality_guard(db, rows, CFG)
    assert [row.skill_key for row in guarded] == ["skill-007", OTHER_KEY]


def test_two_users_do_not_share_the_cap(db: sqlite3.Connection) -> None:
    _store(db, assign_keys(_rows(_names(CAP), session="S0", user="u_2")))
    rows = _rows(["brand-new"], session="S1", user="u_1")
    assert apply_cardinality_guard(db, rows, CFG) == rows


def test_two_days_do_not_share_the_cap(db: sqlite3.Connection) -> None:
    _store(db, assign_keys(_rows(_names(CAP), session="S0", t0=OTHER_DAY_T0)))
    rows = _rows(["brand-new"], session="S1", t0=T0)
    assert apply_cardinality_guard(db, rows, CFG) == rows


def test_the_walk_counts_each_day_of_the_given_rows_on_its_own(db: sqlite3.Connection) -> None:
    rows = _rows(_names(CAP), t0=OTHER_DAY_T0) + _rows(["brand-new"], t0=T0)
    assert apply_cardinality_guard(db, rows, CFG) == rows


def test_sealed_rows_of_this_session_are_counted_first(db: sqlite3.Connection) -> None:
    _store(db, assign_keys(_rows(_names(CAP), session="S1", t0=SEALED_BASE)))
    rows = [
        _inv("skill-010", session="S1", t0=LATER_SAME_DAY),
        _inv("brand-new", session="S1", t0=format_utc_ms(parse_utc(LATER_SAME_DAY) + 1)),
    ]
    guarded = apply_cardinality_guard(db, rows, CFG)
    assert [row.skill_key for row in guarded] == ["skill-010", OTHER_KEY]


def test_unsealed_rows_of_this_session_are_not_counted(db: sqlite3.Connection) -> None:
    _store(db, assign_keys(_rows(_names(CAP), session="S1", t0=T0)))
    rows = _rows(_names(3, start=2000), session="S1", t0=T0)
    assert apply_cardinality_guard(db, rows, CFG) == rows


def test_a_row_exactly_at_the_horizon_is_unsealed_and_not_counted(db: sqlite3.Connection) -> None:
    stored = _rows(_names(CAP - 1), session="S1", t0=AT_HORIZON_T0, step_ms=0)
    _store(db, assign_keys(stored))
    rows = [_inv("fresh-a", session="S1", t0=LATER_SAME_DAY)]
    rows.append(_inv("fresh-b", session="S1", t0=LATER_SAME_DAY))
    assert apply_cardinality_guard(db, rows, CFG) == rows


def test_a_row_one_millisecond_before_the_horizon_is_sealed_and_counted(
    db: sqlite3.Connection,
) -> None:
    _store(db, assign_keys(_rows(_names(CAP), session="S1", t0=SEALED_T0, step_ms=0)))
    rows = [_inv("fresh-a", session="S1", t0=LATER_SAME_DAY)]
    assert apply_cardinality_guard(db, rows, CFG) == [replace(rows[0], skill_key=OTHER_KEY)]


def test_rows_stored_as_other_are_never_counted(db: sqlite3.Connection) -> None:
    stored = _rows(_names(CAP - 1), session="S0") + _rows([OTHER_KEY] * 100, session="S0")
    _store(db, assign_keys(stored))
    rows = [_inv("fresh-a", session="S1"), _inv("fresh-b", session="S1")]
    guarded = apply_cardinality_guard(db, rows, CFG)
    assert [row.skill_key for row in guarded] == ["fresh-a", OTHER_KEY]


def test_an_other_row_in_the_input_stays_other_and_uses_no_slot(db: sqlite3.Connection) -> None:
    rows = _rows([OTHER_KEY, *_names(CAP)])
    assert apply_cardinality_guard(db, rows, CFG) == rows


@pytest.mark.parametrize("given_user", [None, ""])
def test_a_missing_user_key_is_one_bucket_with_the_empty_text(
    db: sqlite3.Connection, given_user: str | None
) -> None:
    _store(db, assign_keys(_rows(_names(CAP), session="S0", user=None)))
    rows = [_inv("brand-new", session="S1", user=given_user)]
    assert apply_cardinality_guard(db, rows, CFG) == [replace(rows[0], skill_key=OTHER_KEY)]


def test_rows_of_two_sessions_each_leave_their_own_unsealed_rows_out_of_the_count(
    db: sqlite3.Connection,
) -> None:
    _store(db, assign_keys(_rows(_names(300), session="S1")))
    _store(db, assign_keys(_rows(_names(300, start=300), session="S2")))
    rows = _rows(["brand-new-1"], session="S1") + _rows(["brand-new-2"], session="S2")
    assert apply_cardinality_guard(db, rows, CFG) == rows


def test_the_guard_replaces_only_the_skill_key_and_leaves_the_input_alone(
    db: sqlite3.Connection,
) -> None:
    rows = _rows(_names(CAP + 3))
    snapshot = list(rows)
    guarded = apply_cardinality_guard(db, rows, CFG)
    assert rows == snapshot
    assert [row.skill_key for row in rows] == _names(CAP + 3)
    assert guarded[CAP:] == [replace(row, skill_key=OTHER_KEY) for row in rows[CAP:]]


def test_the_guard_only_reads_and_begins_no_transaction(db: sqlite3.Connection) -> None:
    _store(db, assign_keys(_rows(_names(10), session="S0")))
    statements: list[str] = []
    db.set_trace_callback(statements.append)
    changes = db.total_changes
    apply_cardinality_guard(db, _rows(_names(600), session="S1"), CFG)
    db.set_trace_callback(None)
    assert statements
    assert all(text.lstrip().upper().startswith("SELECT") for text in statements)
    assert db.total_changes == changes
    assert not db.in_transaction


def test_no_rows_give_no_rows_and_no_query(db: sqlite3.Connection) -> None:
    statements: list[str] = []
    db.set_trace_callback(statements.append)
    assert apply_cardinality_guard(db, [], CFG) == []
    db.set_trace_callback(None)
    assert statements == []

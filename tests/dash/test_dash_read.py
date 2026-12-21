"""S05 pipeline M3, unit U3: `yakiire.dash.read`, the reader of the stored measure windows."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.dash import support
from tests.telemetry.pipeline.measure_support import (
    ALPHA_EXPECTED,
    BETA_EXPECTED,
    BUILT_AT,
    T5_AGENT,
    T5_WINDOW_END,
)
from yakiire.dash.read import WINDOW_DAYS, newest_window_end, read_window, read_windows
from yakiire.telemetry.measures import get_measures
from yakiire.telemetry.store import open_store

OLDER_END = "2026-11-19"
NEWER_END = "2026-11-27"
T5_SKILLS = ["alpha", "beta"]


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    _, connection = support.make_db(tmp_path)
    try:
        yield connection
    finally:
        connection.close()


def _put(
    connection: sqlite3.Connection,
    skill: str,
    payload: str,
    *,
    window_end: str = T5_WINDOW_END,
    window_days: int = 28,
    agent: str = "*",
    team: str = "*",
) -> None:
    """One stored window row written by plain SQL."""
    connection.execute(
        "INSERT INTO tel_measure_window (id, window_end, window_days, skill_key, agent, team,"
        " measures_json, quality, built_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'full', ?)",
        (
            f"t|{window_end}|{window_days}|{skill}|{agent}|{team}",
            window_end,
            window_days,
            skill,
            agent,
            team,
            payload,
            BUILT_AT,
        ),
    )
    connection.commit()


def test_window_days_are_the_stored_lengths() -> None:
    assert WINDOW_DAYS == (28, 7)


@pytest.mark.parametrize("window_days", WINDOW_DAYS)
def test_read_windows_equals_get_measures_for_every_skill(
    conn: sqlite3.Connection, window_days: int
) -> None:
    windows = read_windows(conn, window_days=window_days)
    assert [m.skill_key for m in windows] == T5_SKILLS
    for measures in windows:
        stored = get_measures(conn, measures.skill_key, window_days)
        assert stored is not None
        assert measures.as_dict() == stored.as_dict()
        assert (measures.window_end, measures.window_days) == (T5_WINDOW_END, window_days)
        assert (measures.agent, measures.team) == ("*", "*")


def test_read_windows_holds_the_t5_oracle_values(conn: sqlite3.Connection) -> None:
    alpha, beta = read_windows(conn, window_days=28)
    for key, expected in ALPHA_EXPECTED.items():
        assert alpha.data[key] == expected, key
    for key, expected in BETA_EXPECTED.items():
        assert beta.data[key] == expected, key


def test_only_the_newest_window_end_of_a_window_length_is_read(conn: sqlite3.Connection) -> None:
    _put(conn, "gamma", '{"invocations": 1}', window_end=OLDER_END)
    _put(conn, "alpha", '{"invocations": 99}', window_end=OLDER_END)
    assert newest_window_end(conn, 28) == T5_WINDOW_END
    windows = read_windows(conn, window_days=28)
    assert [m.skill_key for m in windows] == T5_SKILLS
    assert windows[0].data["invocations"] == ALPHA_EXPECTED["invocations"]
    _put(conn, "gamma", '{"invocations": 1}', window_end=NEWER_END, window_days=7)
    assert newest_window_end(conn, 7) == NEWER_END
    assert [m.skill_key for m in read_windows(conn, window_days=7)] == ["gamma"]
    assert [m.skill_key for m in read_windows(conn, window_days=28)] == T5_SKILLS


def test_other_teams_are_not_read(conn: sqlite3.Connection) -> None:
    _put(conn, "alpha", '{"invocations": 99}', team="red")
    windows = read_windows(conn, window_days=28)
    assert [m.skill_key for m in windows] == T5_SKILLS
    assert windows[0].data["invocations"] == ALPHA_EXPECTED["invocations"]
    one = read_window(conn, "alpha", window_days=28)
    assert one is not None
    assert one.team == "*"


def test_the_agent_filter_of_read_windows(conn: sqlite3.Connection) -> None:
    windows = read_windows(conn, window_days=28, agent=T5_AGENT)
    assert [m.skill_key for m in windows] == T5_SKILLS
    assert {m.agent for m in windows} == {T5_AGENT}
    assert read_windows(conn, window_days=28, agent="nobody") == []


@pytest.mark.parametrize("window_days", WINDOW_DAYS)
@pytest.mark.parametrize("skill", T5_SKILLS)
def test_read_window_equals_get_measures(
    conn: sqlite3.Connection, skill: str, window_days: int
) -> None:
    one = read_window(conn, skill, window_days=window_days)
    stored = get_measures(conn, skill, window_days)
    assert one is not None
    assert stored is not None
    assert one.as_dict() == stored.as_dict()


def test_read_window_honours_the_agent_and_finds_nothing_for_an_unknown_name(
    conn: sqlite3.Connection,
) -> None:
    one = read_window(conn, "alpha", window_days=28, agent=T5_AGENT)
    assert one is not None
    assert one.agent == T5_AGENT
    assert read_window(conn, "alpha", window_days=28, agent="nobody") is None
    assert read_window(conn, "no-such-skill", window_days=28) is None


def test_read_window_returns_the_newest_row_of_that_skill(conn: sqlite3.Connection) -> None:
    _put(conn, "delta", '{"invocations": 1}', window_end=OLDER_END)
    _put(conn, "delta", '{"invocations": 2}', window_end="2026-11-22")
    one = read_window(conn, "delta", window_days=28)
    assert one is not None
    assert (one.window_end, one.data["invocations"]) == ("2026-11-22", 2)
    # the skill is not in the newest run, so the list of that run does not hold it
    assert "delta" not in [m.skill_key for m in read_windows(conn, window_days=28)]


@pytest.mark.parametrize("payload", ["[1]", "x", '"text"', "7", "null", "[" * 100_000, ""])
def test_a_row_that_is_not_a_json_object_is_skipped(conn: sqlite3.Connection, payload: str) -> None:
    _put(conn, "bad", payload)
    assert [m.skill_key for m in read_windows(conn, window_days=28)] == T5_SKILLS
    assert read_window(conn, "bad", window_days=28) is None
    assert get_measures(conn, "bad", 28) is None


def test_the_identity_comes_from_the_columns_like_get_measures(conn: sqlite3.Connection) -> None:
    payload = json.dumps(
        {
            "skill_key": "evil",
            "window_end": "1999-01-01",
            "window_days": 99,
            "agent": "other",
            "team": "other",
            "quality": "none",
            "users": 1,
        }
    )
    _put(conn, "ident", payload)
    stored = get_measures(conn, "ident", 28)
    assert stored is not None
    for one in (
        read_window(conn, "ident", window_days=28),
        next(m for m in read_windows(conn, window_days=28) if m.skill_key == "ident"),
    ):
        assert one is not None
        assert one.as_dict() == stored.as_dict()
        assert one.skill_key == "ident"
        assert (one.window_end, one.window_days) == (T5_WINDOW_END, 28)
        assert (one.agent, one.team, one.quality) == ("*", "*", "full")
        assert dict(one.data) == {"users": 1}


@pytest.mark.parametrize(
    "call",
    [
        lambda c: newest_window_end(c, 14),
        lambda c: read_windows(c, window_days=14),
        lambda c: read_window(c, "alpha", window_days=14),
    ],
    ids=["newest_window_end", "read_windows", "read_window"],
)
def test_a_window_length_that_is_not_stored_is_a_value_error(
    conn: sqlite3.Connection, call: Callable[[sqlite3.Connection], object]
) -> None:
    with pytest.raises(ValueError, match="window_days"):
        call(conn)


def test_an_empty_database_gives_nothing(tmp_path: Path) -> None:
    empty = open_store(tmp_path / "empty.db")
    try:
        assert newest_window_end(empty, 28) is None
        assert read_windows(empty, window_days=28) == []
        assert read_window(empty, "alpha", window_days=28) is None
    finally:
        empty.close()


def _fingerprint(path: Path) -> tuple[str, ...]:
    """The hash of the database file and of its write-ahead log, when there is one."""
    wal = Path(str(path) + "-wal")
    return tuple(
        hashlib.sha256(file.read_bytes()).hexdigest() if file.exists() else "-"
        for file in (path, wal)
    )


def test_reading_writes_nothing_and_opens_no_transaction(
    conn: sqlite3.Connection, tmp_path: Path
) -> None:
    path = tmp_path / support.DB_FILE_NAME
    before = (_fingerprint(path), conn.total_changes)
    actions: list[int] = []

    def authorize(action: int, *_rest: Any) -> int:
        actions.append(action)
        return sqlite3.SQLITE_OK

    conn.set_authorizer(authorize)
    try:
        newest_window_end(conn, 28)
        read_windows(conn, window_days=28)
        read_windows(conn, window_days=7, agent=T5_AGENT)
        read_window(conn, "alpha", window_days=28)
        read_window(conn, "alpha", window_days=7, agent=T5_AGENT)
    finally:
        conn.set_authorizer(None)
    assert actions
    assert set(actions) <= {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION}
    assert conn.in_transaction is False
    assert (_fingerprint(path), conn.total_changes) == before

"""S05 measures, part 3 (M2 unit U13a): versions (measure 10) and installs (measure 12).

Every expected value is typed by hand from the spec (the T5 oracle in `measure_support`) or written
out next to its case, never computed by the code under test. Rows are written by plain SQL, so each
test states exactly the data the measure reads. Install events are written by `_event` (the shared
helper cannot set a team, a timestamp format or a row id). No guard module is imported and nothing
is mocked.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from typing import Final

import pytest

from tests.telemetry.pipeline.measure_support import (
    ALPHA_EXPECTED,
    T5_WINDOW_END,
    build_t5,
    insert_invocation,
    insert_skill_version,
)
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.telemetry.measures import Window, make_window, measure_installs, measure_versions

DAY: Final[str] = "2026-11-20"
# 2026-10-30 to 2026-11-26 inclusive
WINDOW: Final[Window] = make_window(T5_WINDOW_END)

VERSION_KEYS: Final[tuple[str, ...]] = ("versions", "latest_version", "share_on_latest")
INSTALL_KEYS: Final[tuple[str, ...]] = (
    "installs_active",
    "installs_new",
    "installs_removed",
    "adoption",
    "adopters",
)
NO_INSTALLS: Final[Mapping[str, object]] = {
    "installs_active": 0,
    "installs_new": 0,
    "installs_removed": 0,
    "adoption": None,
    "adopters": None,
}


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    conn = memory_db()
    yield conn
    conn.close()


@pytest.fixture
def t5(db: sqlite3.Connection) -> sqlite3.Connection:
    build_t5(db)
    return db


def _pick(source: Mapping[str, object], keys: Sequence[str]) -> dict[str, object]:
    return {key: source[key] for key in keys}


def _use(
    conn: sqlite3.Connection,
    key: str,
    *,
    version: str | None,
    user: str | None = "U1",
    skill: str = "s",
    day: str = DAY,
    agent: str = "claude-code",
    team: str | None = None,
    is_eval: int = 0,
    redacted: int = 0,
) -> None:
    """One invocation of `skill` in its own session `S-<key>`."""
    insert_invocation(
        conn,
        key,
        skill_key=skill,
        user_key=user,
        session_id=f"S-{key}",
        day=day,
        agent=agent,
        team_key=team,
        is_eval=is_eval,
        name_redacted=redacted,
        skill_version=version,
    )


def _event(
    conn: sqlite3.Connection,
    event_key: str,
    user: str,
    action: str,
    ts: str,
    *,
    skill: str = "s",
    agent: str = "claude-code",
    team: str | None = None,
    row_id: str | None = None,
) -> None:
    """One `tel_install_event` row at the exact timestamp text `ts`."""
    conn.execute(
        "INSERT INTO tel_install_event (id, event_key, ts, user_key, team_key, agent, skill_key,"
        " action) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (row_id or f"id-{event_key}", event_key, ts, user, team, agent, skill, action),
    )
    conn.commit()


def _install(conn: sqlite3.Connection, user: str, day: str = "2026-11-10", **extra: str) -> None:
    """An `install` of skill `s` by `user` at 09:00 on `day`; the event key names every setting."""
    settings = "|".join(f"{name}={value}" for name, value in sorted(extra.items()))
    _event(
        conn, f"{user}|install|{day}|{settings}", user, "install", f"{day}T09:00:00.000Z", **extra
    )


def _versions(measured: Mapping[str, object]) -> list[tuple[str, int, int]]:
    rows = measured["versions"]
    assert isinstance(rows, list)
    return [(str(row["version"]), int(row["invocations"]), int(row["users"])) for row in rows]


# --- the T5 oracle ---------------------------------------------------------------------------


def test_versions_of_alpha_match_the_t5_oracle(t5: sqlite3.Connection) -> None:
    measured = measure_versions(t5, "alpha", WINDOW)
    assert measured == _pick(ALPHA_EXPECTED, VERSION_KEYS)
    # bbbb: i3, i4, i5 (users U1, U2); aaaa: i1, i2 (user U1); bbbb is the latest release
    assert _versions(measured) == [("bbbb", 3, 2), ("aaaa", 2, 1)]
    assert measured["latest_version"] == "bbbb"
    assert measured["share_on_latest"] == 0.6


def test_installs_of_alpha_match_the_t5_oracle(t5: sqlite3.Connection) -> None:
    measured = measure_installs(t5, "alpha", WINDOW)
    # U1 installed, U2 installed, U3 installed then removed: two active, three installs, one remove
    assert measured == {
        "installs_active": 2,
        "installs_new": 3,
        "installs_removed": 1,
        "adoption": 1.0,
        "adopters": 2,
    }
    expected = _pick(ALPHA_EXPECTED, ("installs_active", "installs_new", "installs_removed"))
    assert _pick(measured, tuple(expected)) == expected
    assert measured["adoption"] == ALPHA_EXPECTED["adoption"]


def test_beta_has_one_version_no_release_row_and_no_installs(t5: sqlite3.Connection) -> None:
    assert measure_versions(t5, "beta", WINDOW) == {
        "versions": [{"version": "cccc", "invocations": 4, "users": 2}],
        "latest_version": None,
        "share_on_latest": None,
    }
    assert measure_installs(t5, "beta", WINDOW) == NO_INSTALLS


def test_an_empty_database_gives_every_key_with_no_data(db: sqlite3.Connection) -> None:
    assert measure_versions(db, "s", WINDOW) == {
        "versions": [],
        "latest_version": None,
        "share_on_latest": None,
    }
    assert set(measure_versions(db, "s", WINDOW)) == set(VERSION_KEYS)
    assert measure_installs(db, "s", WINDOW) == NO_INSTALLS
    assert set(measure_installs(db, "s", WINDOW)) == set(INSTALL_KEYS)


def test_the_measures_only_read(t5: sqlite3.Connection) -> None:
    before = t5.total_changes
    measure_versions(t5, "alpha", WINDOW)
    measure_installs(t5, "alpha", WINDOW)
    assert t5.total_changes == before
    assert not t5.in_transaction


# --- measure 10: versions ---------------------------------------------------------------------


def test_versions_are_ordered_by_invocations_then_by_name(db: sqlite3.Connection) -> None:
    for index, version in enumerate(["c", "b", "a", "a", "c", "z", "z", "z"]):
        _use(db, f"r{index}", version=version)
    # z 3, then a and c with 2 each (tie: a before c), then b with 1
    assert _versions(measure_versions(db, "s", WINDOW)) == [
        ("z", 3, 1),
        ("a", 2, 1),
        ("c", 2, 1),
        ("b", 1, 1),
    ]


def test_a_version_with_more_invocations_comes_first_whatever_its_name(
    db: sqlite3.Connection,
) -> None:
    _use(db, "r0", version="aaaa")
    for index in range(1, 4):
        _use(db, f"r{index}", version="zzzz")
    assert [row[0] for row in _versions(measure_versions(db, "s", WINDOW))] == ["zzzz", "aaaa"]


def test_the_latest_version_is_the_greatest_release_not_the_greatest_name(
    db: sqlite3.Connection,
) -> None:
    insert_skill_version(db, "s", "zzzz", "2026-01-01T00:00:00Z")
    insert_skill_version(db, "s", "aaaa", "2026-06-01T00:00:00Z")
    _use(db, "r0", version="zzzz")
    _use(db, "r1", version="aaaa")
    _use(db, "r2", version="aaaa")
    measured = measure_versions(db, "s", WINDOW)
    assert measured["latest_version"] == "aaaa"
    assert measured["share_on_latest"] == 2 / 3


@pytest.mark.parametrize("names", [("a1", "b1"), ("b1", "a1")])
def test_a_release_tie_goes_to_the_greater_version_name(
    db: sqlite3.Connection, names: tuple[str, str]
) -> None:
    for name in names:
        insert_skill_version(db, "s", name, "2026-06-01T00:00:00Z")
    assert measure_versions(db, "s", WINDOW)["latest_version"] == "b1"


def test_the_latest_version_is_read_for_the_skill_only(db: sqlite3.Connection) -> None:
    insert_skill_version(db, "other", "9.9", "2026-12-01T00:00:00Z")
    insert_skill_version(db, "s", "1.0", "2026-01-01T00:00:00Z")
    _use(db, "r0", version="1.0")
    _use(db, "r1", version="9.9", skill="other")
    measured = measure_versions(db, "s", WINDOW)
    assert measured["latest_version"] == "1.0"
    assert measured["share_on_latest"] == 1.0
    assert _versions(measured) == [("1.0", 1, 1)]


def test_no_release_row_gives_no_latest_and_no_share(db: sqlite3.Connection) -> None:
    _use(db, "r0", version="1.0")
    measured = measure_versions(db, "s", WINDOW)
    assert _versions(measured) == [("1.0", 1, 1)]
    assert measured["latest_version"] is None
    assert measured["share_on_latest"] is None


def test_no_invocation_with_a_version_gives_no_share(db: sqlite3.Connection) -> None:
    insert_skill_version(db, "s", "1.0", "2026-01-01T00:00:00Z")
    _use(db, "r0", version=None)
    measured = measure_versions(db, "s", WINDOW)
    assert measured["versions"] == []
    assert measured["latest_version"] == "1.0"
    assert measured["share_on_latest"] is None


def test_the_share_divides_by_the_invocations_that_have_a_version(db: sqlite3.Connection) -> None:
    insert_skill_version(db, "s", "1.0", "2026-01-01T00:00:00Z")
    insert_skill_version(db, "s", "2.0", "2026-06-01T00:00:00Z")
    _use(db, "r0", version="2.0")
    _use(db, "r1", version="2.0")
    _use(db, "r2", version="1.0")
    _use(db, "r3", version=None)
    _use(db, "r4", version=None)
    # 2 of the 3 invocations that carry a version, not 2 of all 5
    assert measure_versions(db, "s", WINDOW)["share_on_latest"] == 2 / 3


def test_a_latest_version_nobody_used_has_share_zero_not_none(db: sqlite3.Connection) -> None:
    insert_skill_version(db, "s", "1.0", "2026-01-01T00:00:00Z")
    insert_skill_version(db, "s", "2.0", "2026-06-01T00:00:00Z")
    _use(db, "r0", version="1.0")
    _use(db, "r1", version="1.0")
    share = measure_versions(db, "s", WINDOW)["share_on_latest"]
    assert share == 0.0
    assert share is not None


def test_version_users_are_distinct_and_skip_null_users(db: sqlite3.Connection) -> None:
    _use(db, "r0", version="1.0", user="U1")
    _use(db, "r1", version="1.0", user="U1")
    _use(db, "r2", version="1.0", user="U2")
    _use(db, "r3", version="1.0", user=None)
    assert _versions(measure_versions(db, "s", WINDOW)) == [("1.0", 4, 2)]


def test_versions_skip_eval_and_redacted_rows(db: sqlite3.Connection) -> None:
    _use(db, "r0", version="1.0")
    _use(db, "r1", version="1.0", is_eval=1)
    _use(db, "r2", version="1.0", redacted=1)
    assert _versions(measure_versions(db, "s", WINDOW)) == [("1.0", 1, 1)]


def test_versions_stay_inside_the_window(db: sqlite3.Connection) -> None:
    _use(db, "r0", version="1.0", day="2026-10-29")
    _use(db, "r1", version="1.0", day="2026-10-30")
    _use(db, "r2", version="1.0", day="2026-11-26")
    _use(db, "r3", version="1.0", day="2026-11-27")
    assert _versions(measure_versions(db, "s", WINDOW)) == [("1.0", 2, 1)]


def test_versions_follow_the_agent_and_team_filters(db: sqlite3.Connection) -> None:
    _use(db, "r0", version="1.0", agent="claude-code", team="T1")
    _use(db, "r1", version="1.0", agent="claude-code", team="T2")
    _use(db, "r2", version="1.0", agent="gemini", team="T1")
    _use(db, "r3", version="1.0", agent="claude-code", team=None)

    def count(agent: str, team: str) -> int:
        window = make_window(T5_WINDOW_END, agent=agent, team=team)
        return _versions(measure_versions(db, "s", window))[0][1]

    assert count("*", "*") == 4
    assert count("claude-code", "*") == 3
    assert count("*", "T1") == 2
    assert count("claude-code", "T1") == 1


# --- measure 12: installs ---------------------------------------------------------------------


def test_a_removed_install_is_not_active(db: sqlite3.Connection) -> None:
    _event(db, "e1", "U1", "install", "2026-11-01T10:00:00.000Z")
    _event(db, "e2", "U1", "remove", "2026-11-02T10:00:00.000Z")
    assert measure_installs(db, "s", WINDOW) == {
        "installs_active": 0,
        "installs_new": 1,
        "installs_removed": 1,
        "adoption": None,
        "adopters": None,
    }


def test_remove_then_reinstall_is_active_again(db: sqlite3.Connection) -> None:
    _event(db, "e1", "U1", "install", "2026-11-01T10:00:00.000Z")
    _event(db, "e2", "U1", "remove", "2026-11-02T10:00:00.000Z")
    _event(db, "e3", "U1", "install", "2026-11-03T10:00:00.000Z")
    measured = measure_installs(db, "s", WINDOW)
    assert (measured["installs_active"], measured["installs_new"]) == (1, 2)
    assert measured["installs_removed"] == 1


def test_an_update_is_active_but_not_new(db: sqlite3.Connection) -> None:
    _event(db, "e1", "U1", "install", "2026-11-01T10:00:00.000Z")
    _event(db, "e2", "U1", "update", "2026-11-05T10:00:00.000Z")
    _event(db, "e3", "U2", "update", "2026-11-06T10:00:00.000Z")
    measured = measure_installs(db, "s", WINDOW)
    # two active pairs (U1 and U2), only one install row, no remove
    assert (measured["installs_active"], measured["installs_new"]) == (2, 1)
    assert measured["installs_removed"] == 0


def test_an_update_after_a_remove_makes_the_pair_active(db: sqlite3.Connection) -> None:
    _event(db, "e1", "U1", "install", "2026-11-01T10:00:00.000Z")
    _event(db, "e2", "U1", "remove", "2026-11-02T10:00:00.000Z")
    _event(db, "e3", "U1", "update", "2026-11-03T10:00:00.000Z")
    assert measure_installs(db, "s", WINDOW)["installs_active"] == 1


def test_installs_outside_the_window_are_not_new_and_later_events_are_ignored(
    db: sqlite3.Connection,
) -> None:
    _event(db, "u1", "U1", "install", "2026-09-01T10:00:00.000Z")  # before: active, not new
    _event(db, "u2", "U2", "install", "2026-10-30T00:00:00.000Z")  # first day: new
    _event(db, "u3", "U3", "install", "2026-11-26T23:59:59.999Z")  # last day: new
    _event(db, "u4", "U4", "install", "2026-11-27T00:00:00.000Z")  # after window_end: ignored
    _event(db, "u5a", "U5", "install", "2026-09-01T10:00:00.000Z")
    _event(db, "u5b", "U5", "remove", "2026-09-02T10:00:00.000Z")  # removed before: inactive
    _event(db, "u6a", "U6", "install", "2026-11-01T10:00:00.000Z")  # new
    _event(db, "u6b", "U6", "remove", "2026-11-27T10:00:00.000Z")  # after window_end: ignored
    assert measure_installs(db, "s", WINDOW) == {
        "installs_active": 4,
        "installs_new": 3,
        "installs_removed": 0,
        "adoption": 0.0,
        "adopters": 0,
    }


def test_installs_of_another_skill_do_not_count(db: sqlite3.Connection) -> None:
    _install(db, "U1")
    _install(db, "U2", skill="other")
    assert measure_installs(db, "s", WINDOW)["installs_active"] == 1


def test_the_same_user_on_two_agents_is_two_active_pairs(db: sqlite3.Connection) -> None:
    _install(db, "U1", agent="claude-code")
    _install(db, "U1", agent="gemini")
    _use(db, "r0", version=None, user="U1")
    both = measure_installs(db, "s", WINDOW)
    # two pairs, but one installed user who uses the skill
    assert (both["installs_active"], both["installs_new"]) == (2, 2)
    assert (both["adoption"], both["adopters"]) == (1.0, 1)
    one = measure_installs(db, "s", make_window(T5_WINDOW_END, agent="gemini"))
    assert (one["installs_active"], one["installs_new"]) == (1, 1)
    # no invocation of the skill on gemini: the installed user never used it there
    assert (one["adoption"], one["adopters"]) == (0.0, 0)


def test_installs_follow_the_team_filter(db: sqlite3.Connection) -> None:
    _install(db, "U1", team="T1")
    _install(db, "U2", team="T2")
    _install(db, "U3")

    def active(team: str) -> object:
        return measure_installs(db, "s", make_window(T5_WINDOW_END, team=team))["installs_active"]

    assert active("*") == 3
    assert active("T1") == 1
    assert active("T9") == 0


def test_timestamps_without_milliseconds_work(db: sqlite3.Connection) -> None:
    _event(db, "e1", "U1", "install", "2026-10-30T00:00:00Z")  # first day
    _event(db, "e2", "U1", "remove", "2026-11-10T08:00:00Z")
    _event(db, "e3", "U2", "install", "2026-11-26T23:59:59Z")  # last day
    _event(db, "e4", "U3", "install", "2026-11-27T00:00:00Z")  # after window_end
    assert measure_installs(db, "s", WINDOW) == {
        "installs_active": 1,
        "installs_new": 2,
        "installs_removed": 1,
        "adoption": 0.0,
        "adopters": 0,
    }


@pytest.mark.parametrize("flip", [False, True])
@pytest.mark.parametrize(
    ("low_key_action", "high_key_action", "expected_active"),
    [("install", "remove", 0), ("remove", "install", 1)],
)
def test_a_timestamp_tie_is_broken_by_the_event_key_not_by_id_or_insertion(
    flip: bool, low_key_action: str, high_key_action: str, expected_active: int
) -> None:
    conn = memory_db()
    ts = "2026-11-10T09:00:00.000Z"
    # the row ids run the other way round: ordering by id would pick the other row
    rows = [
        ("k-1", low_key_action, "id-9"),
        ("k-2", high_key_action, "id-0"),
    ]
    for key, action, row_id in reversed(rows) if flip else rows:
        _event(conn, key, "U1", action, ts, row_id=row_id)
    assert measure_installs(conn, "s", WINDOW)["installs_active"] == expected_active
    conn.close()


# --- adoption and adopters ---------------------------------------------------------------------


def test_adoption_divides_by_the_installed_users_not_by_the_skill_users(
    db: sqlite3.Connection,
) -> None:
    _install(db, "U1")
    _install(db, "U2")
    for index, user in enumerate(["U1", "U3", "U4"]):
        _use(db, f"r{index}", version=None, user=user)
    measured = measure_installs(db, "s", WINDOW)
    # one of the two installed users uses the skill (the three skill users would give 1/3)
    assert (measured["adoption"], measured["adopters"]) == (0.5, 1)


def test_adopters_skip_installed_users_that_never_used_the_skill(db: sqlite3.Connection) -> None:
    for user in ("U1", "U2", "U3"):
        _install(db, user)
    _use(db, "r0", version=None, user="U1")
    _use(db, "r1", version=None, user="U1")
    measured = measure_installs(db, "s", WINDOW)
    assert (measured["adoption"], measured["adopters"]) == (1 / 3, 1)


def test_adoption_is_none_without_an_active_install_whoever_uses_the_skill(
    db: sqlite3.Connection,
) -> None:
    _use(db, "r0", version=None, user="U1")
    _event(db, "e1", "U2", "install", "2026-11-01T10:00:00.000Z")
    _event(db, "e2", "U2", "remove", "2026-11-02T10:00:00.000Z")
    measured = measure_installs(db, "s", WINDOW)
    assert measured["installs_active"] == 0
    assert (measured["adoption"], measured["adopters"]) == (None, None)


def test_adoption_counts_only_users_of_the_window_rows(db: sqlite3.Connection) -> None:
    for user in ("U1", "U2", "U3", "U4"):
        _install(db, user)
    _use(db, "r0", version=None, user="U1", is_eval=1)
    _use(db, "r1", version=None, user="U2", day="2026-10-29")
    _use(db, "r2", version=None, user="U3", redacted=1)
    _use(db, "r3", version=None, user="U4")
    _use(db, "r4", version=None, user=None)
    measured = measure_installs(db, "s", WINDOW)
    assert (measured["adoption"], measured["adopters"]) == (0.25, 1)


def test_adoption_users_follow_the_agent_filter(db: sqlite3.Connection) -> None:
    _install(db, "U1", agent="claude-code")
    _use(db, "r0", version=None, user="U1", agent="gemini")
    on_claude = measure_installs(db, "s", make_window(T5_WINDOW_END, agent="claude-code"))
    assert (on_claude["adoption"], on_claude["adopters"]) == (0.0, 0)
    anywhere = measure_installs(db, "s", WINDOW)
    assert (anywhere["adoption"], anywhere["adopters"]) == (1.0, 1)

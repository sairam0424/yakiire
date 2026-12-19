"""InstallRegistry.hash_at (S03 step 9, AT-S03-33): both sides parsed as time, newest wins."""

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest

from tests.install.skillstore.persist_helpers import (
    A64,
    B64,
    BASIC_ROWS,
    C64,
    N64,
    NATIVE_SKILLS,
    make_db,
    row,
)
from tests.install.support import fixtures
from yakiire.install.registry import InstallRegistry

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def put(
    db: Any,
    ident: Any,
    ts: Any,
    kind: Any,
    sha: Any = None,
    *,
    agent: Any = "codex",
    plugin: Any = None,
    skill: Any = "slugify",
) -> None:
    db.conn.execute(
        "INSERT INTO ins_event (id, ts, kind, agent, plugin, skill, source_sha256, actor)"
        " VALUES (?,?,?,?,?,?,?, 'user')",
        (ident, ts, kind, agent, plugin, skill, sha),
    )
    db.conn.commit()


def at(text: Any) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def test_at_s03_33_hash_at_follows_install_replace_and_removal() -> None:
    db = make_db()
    put(db, "E1", "2026-11-01T00:00:00Z", "item_installed", A64)
    put(db, "E2", "2026-11-10T00:00:00Z", "item_installed", B64)
    put(db, "E3", "2026-11-20T00:00:00Z", "item_removed")
    registry = InstallRegistry(db.conn)
    expected = {
        "2026-10-31T00:00:00Z": None,
        "2026-11-05T00:00:00Z": A64,
        "2026-11-15T00:00:00Z": B64,
        "2026-11-25T00:00:00Z": None,
    }
    assert {ts: registry.hash_at("slugify", at(ts)) for ts in expected} == expected
    for ts in expected:
        assert registry.hash_at("acme-tools:slugify", at(ts)) is None


def test_registry_seconds_format_row_is_found_by_a_millisecond_query() -> None:
    db = make_db()
    put(db, "E1", "2026-11-10T00:00:00Z", "item_installed", A64)
    assert InstallRegistry(db.conn).hash_at("slugify", at("2026-11-10T00:00:00.500Z")) == A64


def test_registry_millisecond_row_after_a_seconds_query_is_not_in_force() -> None:
    db = make_db()
    put(db, "E1", "2026-11-10T00:00:00.250Z", "item_installed", A64)
    assert InstallRegistry(db.conn).hash_at("slugify", at("2026-11-10T00:00:00Z")) is None


def test_registry_a_row_at_exactly_the_query_time_counts() -> None:
    db = make_db()
    put(db, "E1", "2026-11-10T00:00:00.000Z", "item_installed", A64)
    assert InstallRegistry(db.conn).hash_at("slugify", at("2026-11-10T00:00:00Z")) == A64


def test_registry_microseconds_below_a_millisecond_are_cut_off_not_rounded() -> None:
    db = make_db()
    put(db, "E1", "2026-11-10T00:00:00.100Z", "item_installed", A64)
    stamp = datetime(2026, 11, 10, 0, 0, 0, 100_999, tzinfo=UTC)
    assert InstallRegistry(db.conn).hash_at("slugify", stamp) == A64
    early = datetime(2026, 11, 10, 0, 0, 0, 99_999, tzinfo=UTC)
    assert InstallRegistry(db.conn).hash_at("slugify", early) is None


def test_registry_newest_event_of_any_agent_wins() -> None:
    db = make_db()
    put(db, "E1", "2026-11-01T00:00:00.000Z", "item_installed", A64, agent="codex")
    put(db, "E2", "2026-11-02T00:00:00.000Z", "item_installed", B64, agent="claude-code")
    put(db, "E3", "2026-11-03T00:00:00.000Z", "item_installed", C64, agent="opencode")
    registry = InstallRegistry(db.conn)
    assert registry.hash_at("slugify", at("2026-11-02T12:00:00Z")) == B64
    assert registry.hash_at("slugify", at("2026-11-04T00:00:00Z")) == C64


def test_registry_a_removal_by_one_agent_after_another_agents_install_gives_none() -> None:
    db = make_db()
    put(db, "E1", "2026-11-01T00:00:00.000Z", "item_installed", A64, agent="codex")
    put(db, "E2", "2026-11-02T00:00:00.000Z", "item_removed", agent="claude-code")
    assert InstallRegistry(db.conn).hash_at("slugify", at("2026-11-03T00:00:00Z")) is None


@pytest.mark.parametrize(
    ("installed_id", "removed_id", "expected"), [("B", "A", A64), ("A", "B", None)]
)
def test_registry_same_timestamp_is_ordered_by_id(
    installed_id: Any, removed_id: Any, expected: Any
) -> None:
    db = make_db()
    put(db, installed_id, "2026-11-10T00:00:00.000Z", "item_installed", A64)
    put(db, removed_id, "2026-11-10T00:00:00Z", "item_removed")
    assert InstallRegistry(db.conn).hash_at("slugify", at("2026-11-11T00:00:00Z")) == expected


def test_registry_reinstall_after_removal_gives_the_new_hash() -> None:
    db = make_db()
    put(db, "E1", "2026-11-01T00:00:00Z", "item_installed", A64)
    put(db, "E2", "2026-11-02T00:00:00Z", "item_removed")
    put(db, "E3", "2026-11-03T00:00:00Z", "item_installed", B64)
    assert InstallRegistry(db.conn).hash_at("slugify", at("2026-11-04T00:00:00Z")) == B64


def test_registry_plugin_member_key_sees_plugin_rows_and_bare_key_does_not() -> None:
    db = make_db()
    put(db, "E1", "2026-11-01T00:00:00Z", "item_installed", A64, plugin="acme-tools")
    registry = InstallRegistry(db.conn)
    late = at("2026-11-05T00:00:00Z")
    assert registry.hash_at("acme-tools:slugify", late) == A64
    assert registry.hash_at("slugify", late) is None
    assert registry.hash_at("other-plugin:slugify", late) is None


def test_registry_bare_key_does_not_see_a_plugin_member_of_the_same_name_either_way() -> None:
    db = make_db()
    put(db, "E1", "2026-11-01T00:00:00Z", "item_installed", A64, plugin=None)
    registry = InstallRegistry(db.conn)
    assert registry.hash_at("slugify", at("2026-11-05T00:00:00Z")) == A64
    assert registry.hash_at("acme-tools:slugify", at("2026-11-05T00:00:00Z")) is None


@pytest.mark.parametrize("kind", ["item_drifted", "sync_completed", "mcp_call"])
def test_registry_other_event_kinds_are_ignored(kind: Any) -> None:
    db = make_db()
    put(db, "E1", "2026-11-01T00:00:00Z", kind, A64)
    assert InstallRegistry(db.conn).hash_at("slugify", at("2026-11-05T00:00:00Z")) is None


def test_registry_a_row_with_an_unparseable_ts_is_ignored_not_fatal() -> None:
    db = make_db()
    put(db, "E1", "garbage", "item_installed", C64)
    put(db, "E2", "2026-11-01T00:00:00Z", "item_installed", A64)
    assert InstallRegistry(db.conn).hash_at("slugify", at("2026-11-05T00:00:00Z")) == A64


def test_registry_empty_database_gives_none() -> None:
    assert InstallRegistry(make_db().conn).hash_at("slugify", at("2026-11-05T00:00:00Z")) is None


def test_registry_a_naive_datetime_is_refused() -> None:
    with pytest.raises(ValueError, match="timezone"):
        InstallRegistry(make_db().conn).hash_at("slugify", datetime(2026, 11, 5))


def test_registry_a_datetime_in_another_zone_is_converted_to_utc() -> None:
    db = make_db()
    put(db, "E1", "2026-11-10T00:00:00Z", "item_installed", A64)
    zone = timezone(timedelta(hours=5, minutes=30))
    assert (
        InstallRegistry(db.conn).hash_at("slugify", datetime(2026, 11, 10, 5, 30, tzinfo=zone))
        == A64
    )
    assert (
        InstallRegistry(db.conn).hash_at("slugify", datetime(2026, 11, 10, 5, 29, tzinfo=zone))
        is None
    )


@pytest.mark.parametrize("key", ["", ":", "acme:", ":slugify", "a:b:c"])
def test_registry_a_malformed_skill_key_is_refused(key: Any) -> None:
    with pytest.raises(ValueError, match="skill_key"):
        InstallRegistry(make_db().conn).hash_at(key, at("2026-11-05T00:00:00Z"))


# --- removal rows as the real writer produces them: they carry the source hash ------------------


def test_registry_a_removal_written_by_the_event_writer_gives_none() -> None:
    db = make_db()
    item = row()
    db.events.item_installed(item, actor="user", attrs={"op": "install"})
    db.clock.ms += 1000
    db.events.item_removed(item, actor="user", attrs={"op": "remove"})
    (removal_sha,) = db.conn.execute(
        "SELECT source_sha256 FROM ins_event WHERE kind = 'item_removed'"
    ).fetchone()
    assert removal_sha == A64  # the real removal row names the hash it removed
    registry = InstallRegistry(db.conn)
    assert registry.hash_at("slugify", at("2026-11-10T00:00:00.500Z")) == A64
    assert registry.hash_at("slugify", at("2026-11-10T00:00:01Z")) is None
    assert registry.hash_at("slugify", at("2026-11-11T00:00:00Z")) is None


def test_registry_a_reinstall_after_a_writer_removal_gives_the_new_hash() -> None:
    db = make_db()
    db.events.item_installed(row(), actor="user")
    db.clock.ms += 1000
    db.events.item_removed(row(), actor="user")
    db.clock.ms += 1000
    db.events.item_installed(row(source_sha256=B64), actor="user")
    registry = InstallRegistry(db.conn)
    assert registry.hash_at("slugify", at("2026-11-10T00:00:01.500Z")) is None
    assert registry.hash_at("slugify", at("2026-11-10T00:00:02Z")) == B64


def test_registry_a_native_plugin_removal_written_by_the_writer_gives_none_per_skill() -> None:
    db = make_db()
    plugin = BASIC_ROWS[4]
    db.events.native_skills_installed(plugin, NATIVE_SKILLS, actor="user")
    db.clock.ms += 1000
    db.events.native_skills_removed(plugin, NATIVE_SKILLS, actor="user")
    registry = InstallRegistry(db.conn)
    assert registry.hash_at("core-pr:pr-review", at("2026-11-10T00:00:00.500Z")) == N64
    assert registry.hash_at("core-pr:pr-review", at("2026-11-10T00:00:02Z")) is None

"""The install drain keys a plugin's skill as `<plugin>:<skill>`, like the installed-skills file.

`ins_event` holds the plugin and the bare skill name in two columns. The hook and
`installed-skills.json` name such a skill `<plugin>:<skill>`, so `tel_install_event.skill_key` must
read the same. A skill that belongs to no plugin keeps its bare name.
"""

from __future__ import annotations

import sqlite3

from tests.install.skillstore.persist_helpers import BASIC_ROWS, make_db, native_skills
from tests.telemetry.pipeline.store_support import memory_db
from yakiire.install.state_file import installed_skills_document
from yakiire.telemetry.rollup import DrainInstalls, InstallIdentity, drain_installs

IDENTITY = InstallIdentity(user_ref="ur-1", team="platform")
KEY = bytes(range(32))
NOW = "2026-12-21T09:00:00Z"


def add_event(
    conn: sqlite3.Connection,
    event_id: str,
    day: int,
    *,
    plugin: str | None,
    skill: str,
    kind: str = "item_installed",
) -> None:
    """One `ins_event` row by plain SQL, committed."""
    conn.execute(
        "INSERT INTO ins_event (id, ts, kind, agent, plugin, skill, actor)"
        " VALUES (?, ?, ?, 'claude-code', ?, ?, 'user')",
        (event_id, f"2026-12-{day:02d}T10:00:00.000Z", kind, plugin, skill),
    )
    conn.commit()


def drain(conn: sqlite3.Connection) -> DrainInstalls:
    return drain_installs(conn, identity=IDENTITY, pseudonym_key=KEY, now=NOW)


def stored(conn: sqlite3.Connection) -> list[tuple[str, str]]:
    """(skill key, action) of every stored install event, in the time order of the events."""
    rows = conn.execute(
        "SELECT skill_key, action FROM tel_install_event ORDER BY ts, event_key"
    ).fetchall()
    return [(str(row[0]), str(row[1])) for row in rows]


def test_a_plugin_skill_is_keyed_by_plugin_and_name_through_install_update_and_remove() -> None:
    conn = memory_db()
    add_event(conn, "e1", 1, plugin="acme-tools", skill="review")
    add_event(conn, "e2", 2, plugin="acme-tools", skill="review")
    add_event(conn, "e3", 3, plugin="acme-tools", skill="review", kind="item_removed")
    assert drain(conn) == DrainInstalls(handled=3, created=3, skipped_invalid=0)
    assert stored(conn) == [
        ("acme-tools:review", "install"),
        ("acme-tools:review", "update"),
        ("acme-tools:review", "remove"),
    ]


def test_a_bare_skill_keeps_its_name() -> None:
    conn = memory_db()
    add_event(conn, "e1", 1, plugin=None, skill="review")
    drain(conn)
    assert stored(conn) == [("review", "install")]


def test_the_same_name_bare_and_in_two_plugins_is_three_separate_installs() -> None:
    conn = memory_db()
    add_event(conn, "e1", 1, plugin=None, skill="review")
    add_event(conn, "e2", 2, plugin="acme-tools", skill="review")
    add_event(conn, "e3", 3, plugin="core-pr", skill="review")
    drain(conn)
    assert stored(conn) == [
        ("review", "install"),
        ("acme-tools:review", "install"),
        ("core-pr:review", "install"),
    ]


def test_a_later_run_sees_the_stored_plugin_key_and_says_update() -> None:
    conn = memory_db()
    add_event(conn, "e1", 1, plugin="acme-tools", skill="review")
    drain(conn)
    add_event(conn, "e2", 2, plugin="acme-tools", skill="review")
    drain(conn)
    assert stored(conn) == [("acme-tools:review", "install"), ("acme-tools:review", "update")]


def test_a_name_that_already_carries_its_plugin_is_not_prefixed_twice() -> None:
    conn = memory_db()
    add_event(conn, "e1", 1, plugin="acme-tools", skill="acme-tools:review")
    drain(conn)
    assert stored(conn) == [("acme-tools:review", "install")]


def test_drained_keys_equal_the_keys_of_the_installed_skills_file() -> None:
    db = make_db()
    for item in BASIC_ROWS:
        if item.status == "removed":
            continue
        db.events.item_installed(item, actor="user")
        if item.mode == "native":
            db.events.native_skills_installed(item, native_skills(item), actor="user")
    db.conn.commit()
    drain(db.conn)
    document, _notes = installed_skills_document(BASIC_ROWS, native_skills)
    expected = {"slugify", "lint-md", "acme-tools:review", "core-pr:pr-review"}
    skills = document["skills"]
    assert isinstance(skills, dict)
    assert set(skills) == expected
    assert {key for key, _action in stored(db.conn)} == expected

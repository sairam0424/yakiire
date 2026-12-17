"""ins_install repositories (S03 step 9): the row model of spec 4.3, upsert, swap, transactions."""

import sqlite3
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tests.install.skillstore.persist_helpers import (
    A64,
    B64,
    BASIC_ROWS,
    C64,
    D64,
    NOW_MS,
    SCOPE,
    STAMP,
    make_db,
    row,
)
from tests.install.support import fixtures
from yakiire.core.clock import format_utc_ms
from yakiire.install.store import read_install_rows

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def current(db: Any, row_id: str) -> Any:
    return db.store.get_install(row_id)


SHARED = SCOPE / ".agents" / "skills" / "slugify"
KINDS: dict[str, dict[str, Any]] = {
    "bare-skill": {},
    "native-plugin": {"kind": "plugin", "plugin": "p", "skill": None, "mode": "native"},
    "flattened-plugin": {"kind": "plugin", "plugin": "p", "skill": "s"},
    "claude-link": {"agent": "claude-code", "mode": "symlink"},
}


def stored(db: Any, **changes: Any) -> Any:
    return db.store.upsert_install(row(**changes))


@pytest.mark.parametrize("name", sorted(KINDS))
def test_store_row_model_round_trips_each_kind(name: Any) -> None:
    db = make_db()
    made = stored(db, **KINDS[name])
    back = db.store.get_install(made.id)
    assert back is not None
    assert back == made
    assert (back.kind, back.plugin, back.skill, back.mode) == (
        row(**KINDS[name]).kind,
        row(**KINDS[name]).plugin,
        row(**KINDS[name]).skill,
        row(**KINDS[name]).mode,
    )
    assert back.scope_root == SCOPE and isinstance(back.target_path, Path)


def test_store_unique_index_separates_native_flattened_and_bare_rows() -> None:
    db = make_db()
    for name in ("bare-skill", "native-plugin", "flattened-plugin"):
        stored(db, target_path=SCOPE / name, **KINDS[name])
    assert len(db.store.installs()) == 3


def test_store_unique_index_refuses_a_duplicate_raw_insert() -> None:
    db = make_db()
    made = stored(db)
    columns = (
        "id,scope,scope_root,agent,kind,marketplace,plugin,skill,version,source_sha256,"
        "installed_sha256,mode,target_path,declared_by,status,installed_at,updated_at"
    )
    values = (
        "X",
        "user",
        str(SCOPE),
        "codex",
        "skill",
        "acme",
        None,
        "slugify",
        "1",
        A64,
        D64,
        "skills-dir",
        "/t",
        "[]",
        "installed",
        STAMP,
        STAMP,
    )
    with pytest.raises(sqlite3.IntegrityError):
        db.conn.execute(
            f"INSERT INTO ins_install ({columns}) VALUES ({','.join('?' * 17)})", values
        )
    assert db.store.get_install(made.id) == made


def test_store_upsert_on_the_same_key_updates_in_place_and_keeps_id_and_installed_at() -> None:
    db = make_db()
    first = stored(db)
    db.clock.ms = NOW_MS + 5000
    second = stored(db, version="1.3.0", source_sha256=B64)
    assert second.id == first.id and second.installed_at == first.installed_at
    assert (second.version, second.source_sha256) == ("1.3.0", B64)
    assert second.updated_at == format_utc_ms(NOW_MS + 5000) != first.updated_at
    assert len(db.store.installs()) == 1


def test_store_reinstall_after_removal_starts_a_new_installed_at() -> None:
    db = make_db()
    first = stored(db)
    stored(db, status="removed")
    db.clock.ms = NOW_MS + 9000
    again = stored(db)
    assert again.id == first.id and again.status == "installed"
    assert again.installed_at == format_utc_ms(NOW_MS + 9000)


@pytest.mark.parametrize("declared", [("manual",), ("persona:data-scientist", "repo:cfg.yml")])
def test_store_declared_by_is_a_json_array(declared: Any) -> None:
    db = make_db()
    made = stored(db, declared_by=declared)
    text = db.conn.execute("SELECT declared_by FROM ins_install").fetchone()[0]
    assert text.startswith("[") and made.declared_by == declared


def shared_rows(db: Any) -> Any:
    return {
        agent: stored(db, agent=agent, target_path=SHARED if agent != "opencode" else SHARED)
        for agent in ("claude-code", "codex", "opencode")
    }


def sha_of(db: Any, row_id: Any) -> Any:
    return current(db, row_id).installed_sha256


def test_store_swap_rewrites_every_row_with_the_same_target_path() -> None:
    db = make_db()
    rows = shared_rows(db)
    other = stored(db, skill="other", target_path=SCOPE / "other")
    db.clock.ms += 1000
    assert db.store.swap_installed_sha(SHARED, C64) == 3
    assert {sha_of(db, r.id) for r in rows.values()} == {C64}
    assert sha_of(db, other.id) == D64
    assert current(db, other.id).updated_at == other.updated_at
    assert current(db, rows["codex"].id).updated_at == rows["codex"].updated_at


def test_store_swap_is_one_transaction_even_when_the_last_row_fails() -> None:
    db = make_db()
    rows = shared_rows(db)
    db.conn.commit()
    db.conn.execute(
        "CREATE TRIGGER boom BEFORE UPDATE ON ins_install WHEN NEW.agent = 'opencode' "
        "BEGIN SELECT RAISE(ABORT, 'boom'); END"
    )
    with pytest.raises(sqlite3.DatabaseError):
        db.store.swap_installed_sha(SHARED, C64)
    assert {sha_of(db, r.id) for r in rows.values()} == {D64}


def test_store_swap_inside_an_outer_transaction_rolls_back_with_it() -> None:
    db = make_db()
    rows = shared_rows(db)
    db.conn.commit()
    with pytest.raises(RuntimeError), db.store.transaction():
        db.store.swap_installed_sha(SHARED, C64)
        raise RuntimeError("later step failed")
    assert {sha_of(db, r.id) for r in rows.values()} == {D64}


def test_store_swap_leaves_removed_rows_alone_and_counts_zero_for_no_match() -> None:
    db = make_db()
    gone = stored(db, status="removed")
    assert db.store.swap_installed_sha(SHARED, C64) == 0
    assert sha_of(db, gone.id) == D64
    assert db.store.swap_installed_sha(SCOPE / "nowhere", C64) == 0


@pytest.mark.parametrize("bad", ["sha256:" + A64, A64.upper(), "a" * 63, "g" * 64, ""])
def test_store_swap_refuses_a_malformed_hash(bad: Any) -> None:
    db = make_db()
    made = stored(db)
    with pytest.raises(ValueError, match="sha256"):
        db.store.swap_installed_sha(SHARED, bad)
    assert sha_of(db, made.id) == D64


def test_store_transaction_commit_is_visible_to_a_second_connection(tmp_path: Path) -> None:
    path = tmp_path / "yakiire.db"
    db = make_db(path)
    with db.store.transaction():
        stored(db)
    other = sqlite3.connect(path)
    assert other.execute("SELECT COUNT(*) FROM ins_install").fetchone()[0] == 1


def test_store_transaction_rollback_discards_and_reraises(tmp_path: Path) -> None:
    path = tmp_path / "yakiire.db"
    db = make_db(path)
    with pytest.raises(KeyError), db.store.transaction():
        stored(db)
        raise KeyError("x")
    assert sqlite3.connect(path).execute("SELECT COUNT(*) FROM ins_install").fetchone()[0] == 0
    assert not db.conn.in_transaction


def test_store_transactions_do_not_nest() -> None:
    db = make_db()
    with db.store.transaction(), pytest.raises(RuntimeError, match="nest"), db.store.transaction():
        pass


def test_store_set_status_reports_a_change_only_once() -> None:
    db = make_db()
    made = stored(db)
    assert db.store.set_status(made.id, "drifted") is True
    assert db.store.set_status(made.id, "drifted") is False
    assert db.store.set_status("missing-id", "drifted") is False
    assert current(db, made.id).status == "drifted"


def test_store_set_status_refuses_an_unknown_status() -> None:
    db = make_db()
    made = stored(db)
    with pytest.raises(ValueError, match="status"):
        db.store.set_status(made.id, "weird")


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("status", "weird"),
        ("agent", "vscode"),
        ("kind", "tool"),
        ("mode", "hardlink"),
        ("scope", "team"),
    ],
)
def test_store_check_constraints_back_the_python_validation(column: Any, value: Any) -> None:
    db = make_db()
    made = stored(db)
    with pytest.raises(sqlite3.IntegrityError):
        db.conn.execute(f"UPDATE ins_install SET {column} = ? WHERE id = ?", (value, made.id))


def test_store_read_rows_gives_typed_rows_in_a_stable_order() -> None:
    db = make_db()
    for item in BASIC_ROWS:
        db.store.upsert_install(item)
    rows = read_install_rows(db.conn)
    assert len(rows) == 6 and rows == read_install_rows(db.conn)
    assert all(isinstance(r.target_path, Path) and isinstance(r.declared_by, tuple) for r in rows)
    keys = [(str(r.scope_root), r.agent, str(r.target_path)) for r in rows]
    assert keys == sorted(keys)
    assert [r.status for r in db.store.installs(include_removed=False)].count("removed") == 0
    assert len(db.store.installs(include_removed=False)) == 5


def test_store_rows_for_target_finds_the_shared_directory_rows_only() -> None:
    db = make_db()
    shared_rows(db)
    stored(db, skill="other", target_path=SCOPE / "other")
    assert len(db.store.rows_for_target(SHARED)) == 3
    assert db.store.rows_for_target(SCOPE / "none") == ()


def test_store_rows_survive_reopening_the_database(tmp_path: Path) -> None:
    path = tmp_path / "yakiire.db"
    first = make_db(path)
    made = stored(first)
    first.conn.commit()
    first.conn.close()
    assert make_db(path).store.get_install(made.id) == made


def test_store_marketplace_name_is_unique_and_updates_in_place() -> None:
    db = make_db()
    first = db.store.upsert_marketplace("acme", "https://x/acme.git")
    again = db.store.upsert_marketplace("acme", "https://y/acme.git", current_sha="b" * 40)
    assert again.id == first.id and again.url == "https://y/acme.git"
    assert again.current_sha == "b" * 40 and again.ref == "release"
    assert len(db.store.marketplaces()) == 1


def test_store_sync_runs_need_a_known_marketplace_and_report_the_newest_status() -> None:
    db = make_db()
    with pytest.raises(ValueError, match="marketplace"):
        db.store.add_sync_run("ghost", trigger="manual", status="ok")
    db.store.upsert_marketplace("acme", "https://x/acme.git")
    db.store.add_sync_run("acme", trigger="manual", status="failed", error_code="E_X")
    db.clock.ms += 1000
    db.store.add_sync_run(
        "acme", trigger="schedule", status="ok", from_sha="b" * 40, to_sha="c" * 40
    )
    assert dict(db.store.latest_sync_status()) == {"acme": "ok"}


def test_store_timestamps_use_the_millisecond_utc_format() -> None:
    db = make_db()
    made = stored(db)
    assert made.installed_at == made.updated_at == STAMP
    assert replace(made, id="").updated_at.endswith(".000Z")


# --- fix round: pins found missing by the independent mutation sweep --------------------------


def test_store_standalone_swap_commits_on_its_own(tmp_path: Path) -> None:
    path = tmp_path / "yakiire.db"
    db = make_db(path)
    shared_rows(db)
    db.conn.commit()
    assert db.store.swap_installed_sha(SHARED, C64) == 3
    assert not db.conn.in_transaction
    other = sqlite3.connect(path)
    try:
        found = {r[0] for r in other.execute("SELECT installed_sha256 FROM ins_install")}
    finally:
        other.close()
    assert found == {C64}


def test_store_a_failed_sync_run_moves_last_attempt_but_not_last_ok() -> None:
    db = make_db()
    db.store.upsert_marketplace("acme", "https://x/acme.git")
    failed = db.store.add_sync_run("acme", trigger="schedule", status="failed", error_code="E_X")
    (found,) = db.store.marketplaces()
    assert found.last_ok_at is None and found.last_attempt_at == failed.started_at
    db.clock.ms += 1000
    good = db.store.add_sync_run("acme", trigger="schedule", status="ok")
    db.clock.ms += 1000
    later = db.store.add_sync_run("acme", trigger="schedule", status="failed", error_code="E_X")
    (found,) = db.store.marketplaces()
    assert found.last_ok_at == good.started_at
    assert found.last_attempt_at == later.started_at != good.started_at


def test_store_upsert_without_a_sha_keeps_the_current_sha() -> None:
    db = make_db()
    db.store.upsert_marketplace("acme", "https://x/acme.git", current_sha="b" * 40)
    again = db.store.upsert_marketplace("acme", "https://y/acme.git")
    assert again.current_sha == "b" * 40 and again.url == "https://y/acme.git"
    assert (
        db.store.upsert_marketplace("acme", "https://y/acme.git", current_sha="c" * 40).current_sha
        == "c" * 40
    )


def test_store_a_running_sync_run_has_no_finished_at_and_a_finished_one_does() -> None:
    db = make_db()
    db.store.upsert_marketplace("acme", "https://x/acme.git")
    sql = "SELECT status, finished_at FROM ins_sync_run WHERE id = ?"
    running = db.store.add_sync_run("acme", trigger="schedule", status="running")
    assert running.finished_at is None
    assert tuple(db.conn.execute(sql, (running.id,)).fetchone()) == ("running", None)
    db.clock.ms += 1000
    for status in ("ok", "failed"):
        finished = db.store.add_sync_run("acme", trigger="schedule", status=status)
        assert finished.finished_at == finished.started_at
        stored = tuple(db.conn.execute(sql, (finished.id,)).fetchone())
        assert stored == (status, finished.started_at)

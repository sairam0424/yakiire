"""The ins_event writer and the outbox rules (S03 step 9): ULID, ts, allowlists, changes."""

import hashlib
import inspect
import json
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tests.install.skillstore.persist_helpers import (
    A64,
    BASIC_ROWS,
    D64,
    NATIVE_SKILLS,
    NOW_MS,
    SCOPE,
    SECRETS,
    TickClock,
    event_rows,
    make_db,
    native_skills,
    row,
)
from tests.install.support import fixtures
from yakiire.core.clock import format_utc_ms
from yakiire.core.ids import is_ulid
from yakiire.install import state_file
from yakiire.install.events import ACTORS, EVENT_KINDS, EventWriter
from yakiire.install.registry import InstallRegistry
from yakiire.install.seam import OpResult, PlannedOp
from yakiire.install.state_file import StateFiles
from yakiire.install.store import InstallRecorder

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

GOLDEN = Path(__file__).resolve().parents[1] / "golden"
CASES: dict[str, Callable[[EventWriter], str]] = {
    "item_installed": lambda w: w.item_installed(row(), actor="user", attrs={"op": "install"}),
    "item_removed": lambda w: w.item_removed(row(), actor="user", attrs={"op": "remove"}),
    "item_drifted": lambda w: w.item_drifted(
        BASIC_ROWS[3], actor="user", attrs={"observed": "drifted"}
    ),
    "sync_completed": lambda w: w.sync_completed(
        marketplace="acme",
        from_sha="b" * 40,
        to_sha="c" * 40,
        items_updated=2,
        status="ok",
        actor="sync",
    ),
    "mcp_call": lambda w: w.mcp_call(
        server="jira", tool="search", ok=True, size_bytes=120, duration_ms=15, actor="agent_run"
    ),
}


def without_id(rows: Any) -> list[dict[str, Any]]:
    return [{k: v for k, v in r.items() if k != "id"} for r in rows]


@pytest.mark.parametrize("kind", sorted(CASES))
def test_events_golden_row_for_each_kind(kind: Any) -> None:
    db = make_db()
    event_id = CASES[kind](db.events)
    db.conn.commit()
    (found,) = event_rows(db.conn)
    assert found.pop("id") == event_id and is_ulid(event_id)
    assert found == json.loads((GOLDEN / f"ins_event_{kind}.json").read_text())


def test_events_kinds_and_actors_are_the_ddl_values() -> None:
    assert set(EVENT_KINDS) == set(CASES) and set(ACTORS) == {"user", "sync", "layer", "agent_run"}


def test_events_ids_sort_in_write_order_even_inside_one_millisecond() -> None:
    db = make_db()
    ids = [db.events.item_installed(row(), actor="user") for _ in range(25)]
    assert ids == sorted(ids) and len(set(ids)) == 25


def test_events_ts_has_the_millisecond_utc_form() -> None:
    db = make_db()
    db.clock.ms = NOW_MS + 123
    db.events.item_installed(row(), actor="user")
    (found,) = event_rows(db.conn)
    assert found["ts"] == "2026-11-10T00:00:00.123Z"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", found["ts"])


@pytest.mark.parametrize("step_ms", [-5000, -1, 0, 7])
def test_events_ts_never_goes_backwards_per_database(step_ms: Any) -> None:
    db = make_db()
    db.events.item_installed(row(), actor="user")
    db.clock.ms = NOW_MS + step_ms
    db.events.item_removed(row(), actor="user")
    first, second = [r["ts"] for r in event_rows(db.conn)]
    assert second >= first
    assert second == format_utc_ms(max(NOW_MS, NOW_MS + step_ms))


def test_events_ts_floor_is_the_stored_maximum_not_a_process_memory() -> None:
    db = make_db()
    db.conn.execute(
        "INSERT INTO ins_event (id, ts, kind, actor)"
        " VALUES ('Z', '2030-01-01T00:00:00.000Z', 'mcp_call', 'user')"
    )
    other = EventWriter(db.conn, TickClock(NOW_MS))
    other.item_installed(row(), actor="user")
    assert max(r["ts"] for r in event_rows(db.conn)) == "2030-01-01T00:00:00.000Z"
    assert sorted(r["ts"] for r in event_rows(db.conn))[-1] == "2030-01-01T00:00:00.000Z"
    assert event_rows(db.conn)[-1]["ts"] >= "2030-01-01T00:00:00.000Z"


@pytest.mark.parametrize("actor", ["admin", "", "USER", None])
def test_events_refuse_an_actor_outside_the_check_values(actor: Any) -> None:
    db = make_db()
    with pytest.raises(ValueError, match="actor"):
        db.events.item_installed(row(), actor=actor)
    assert event_rows(db.conn) == []


@pytest.mark.parametrize("agent", ["vscode", "", "Codex"])
def test_events_refuse_an_agent_outside_the_five_ids(agent: Any) -> None:
    db = make_db()
    with pytest.raises(ValueError, match="agent"):
        db.events.item_installed(row(agent=agent), actor="user")
    assert event_rows(db.conn) == []


@pytest.mark.parametrize("bad", ["sha256:" + A64, A64.upper(), "a" * 63, "a" * 65, "z" * 64, ""])
def test_events_hash_is_64_lowercase_hex_without_a_prefix(bad: Any) -> None:
    db = make_db()
    with pytest.raises(ValueError, match="sha256"):
        db.events.item_installed(row(source_sha256=bad), actor="user")
    assert event_rows(db.conn) == []


@pytest.mark.parametrize("bad", ["abc", "b" * 39, "B" * 40, "g" * 40, "b" * 64])
def test_events_sync_shas_are_forty_lowercase_hex(bad: Any) -> None:
    db = make_db()
    with pytest.raises(ValueError, match="sha"):
        db.events.sync_completed(
            marketplace="acme",
            from_sha=bad,
            to_sha=None,
            items_updated=0,
            status="ok",
            actor="sync",
        )


@pytest.mark.parametrize("count", [-1, True, 1.5, "2"])
def test_events_sync_item_count_is_a_non_negative_integer(count: Any) -> None:
    db = make_db()
    with pytest.raises(ValueError, match="items_updated"):
        db.events.sync_completed(
            marketplace="acme",
            from_sha=None,
            to_sha=None,
            items_updated=count,
            status="ok",
            actor="sync",
        )


def test_events_sync_status_is_one_of_the_run_statuses() -> None:
    db = make_db()
    with pytest.raises(ValueError, match="status"):
        db.events.sync_completed(
            marketplace="acme",
            from_sha=None,
            to_sha=None,
            items_updated=0,
            status="great",
            actor="sync",
        )


def test_events_scope_key_is_sha256_of_the_realpath_first_twelve(tmp_path: Path) -> None:
    real = tmp_path / "scope"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    expected = hashlib.sha256(os.fsencode(os.path.realpath(real))).hexdigest()[:12]
    db = make_db()
    db.events.item_installed(row(scope_root=real), actor="user")
    db.events.item_installed(row(scope_root=link), actor="user")
    assert [r["scope_key"] for r in event_rows(db.conn)] == [expected, expected]


def test_events_attrs_json_is_canonical_and_defaults_to_an_empty_object() -> None:
    db = make_db()
    db.events.item_installed(row(), actor="user", attrs={"via": "plugin-native", "op": "ü"})
    db.events.item_removed(row(), actor="user")
    first, second = [r["attrs_json"] for r in event_rows(db.conn)]
    assert first == '{"op":"ü","via":"plugin-native"}' and second == "{}"


def test_events_writer_never_commits_so_a_rollback_removes_the_event() -> None:
    db = make_db()
    db.events.item_installed(row(), actor="user")
    assert db.conn.in_transaction
    db.conn.rollback()
    assert event_rows(db.conn) == []


def test_events_delivered_at_is_never_set_by_the_installer() -> None:
    db = make_db()
    for build in CASES.values():
        build(db.events)
    db.conn.commit()
    assert (
        db.conn.execute("SELECT COUNT(*) FROM ins_event WHERE delivered_at IS NOT NULL").fetchone()[
            0
        ]
        == 0
    )
    assert not [n for n in dir(EventWriter) if not n.startswith("_") and "deliver" in n]


FORBIDDEN = [
    {"user_ref": SECRETS[1]},
    {"arguments": {"q": SECRETS[0]}},
    {"token": SECRETS[0]},
    {"result": SECRETS[2]},
    {"unknown": 1},
    {"via": {"token": SECRETS[0]}},
    {"via": "x" * 500},
    {"via": object()},
]


@pytest.mark.parametrize("attrs", FORBIDDEN)
@pytest.mark.parametrize("method", ["item_installed", "item_removed", "item_drifted"])
def test_events_item_attrs_refuse_anything_off_the_allowlist(method: Any, attrs: Any) -> None:
    db = make_db()
    with pytest.raises(ValueError, match="attr"):
        getattr(db.events, method)(row(), actor="user", attrs=attrs)
    assert event_rows(db.conn) == []


@pytest.mark.parametrize(
    "arms", [[{"experiment": "e", "user_ref": SECRETS[1]}], [{"a": {"token": "t"}}]]
)
def test_events_sync_arms_refuse_a_nested_secret_key(arms: Any) -> None:
    db = make_db()
    with pytest.raises(ValueError, match="attr"):
        db.events.sync_completed(
            marketplace="acme",
            from_sha=None,
            to_sha=None,
            items_updated=0,
            status="ok",
            actor="sync",
            arms=arms,
        )


def test_events_sync_and_mcp_signatures_have_no_free_form_channel() -> None:
    sync = set(inspect.signature(EventWriter.sync_completed).parameters)
    mcp = set(inspect.signature(EventWriter.mcp_call).parameters)
    assert sync == {
        "self",
        "marketplace",
        "from_sha",
        "to_sha",
        "items_updated",
        "status",
        "actor",
        "arms",
        "notes",
    }
    assert mcp == {"self", "server", "tool", "ok", "size_bytes", "duration_ms", "actor"}


def test_events_privacy_canary_no_fixture_secret_reaches_any_row() -> None:
    db = make_db()
    for build in CASES.values():
        build(db.events)
    for attrs in FORBIDDEN:
        for method in ("item_installed", "item_removed", "item_drifted"):
            with pytest.raises(ValueError, match="attr"):
                getattr(db.events, method)(row(), actor="user", attrs=attrs)
    db.conn.commit()
    dump = json.dumps(event_rows(db.conn))
    assert not [s for s in SECRETS if s in dump]


def test_events_native_plugin_yields_one_event_per_skill_and_keeps_the_plugin_event_bare() -> None:
    db = make_db()
    native = BASIC_ROWS[4]
    plugin_event = db.events.item_installed(native, actor="user")
    skill_events = db.events.native_skills_installed(native, NATIVE_SKILLS, actor="user")
    rows = {r["id"]: r for r in event_rows(db.conn)}
    assert rows[plugin_event]["skill"] is None and rows[plugin_event]["plugin"] == "core-pr"
    (only,) = skill_events
    assert (rows[only]["plugin"], rows[only]["skill"]) == ("core-pr", "pr-review")
    assert json.loads(rows[only]["attrs_json"]) == {"via": "plugin-native"}
    assert rows[only]["source_sha256"] == NATIVE_SKILLS["pr-review"]
    assert rows[only]["version"] == native.version and rows[only]["agent"] == "claude-code"


def test_events_native_skills_refuse_a_row_that_is_not_a_native_plugin() -> None:
    db = make_db()
    with pytest.raises(ValueError, match="native"):
        db.events.native_skills_installed(row(), NATIVE_SKILLS, actor="user")


def test_events_native_removal_writes_item_removed_per_skill() -> None:
    db = make_db()
    (event_id,) = db.events.native_skills_removed(BASIC_ROWS[4], NATIVE_SKILLS, actor="user")
    (found,) = event_rows(db.conn)
    assert (
        found["id"] == event_id
        and found["kind"] == "item_removed"
        and found["skill"] == "pr-review"
    )


# --- the recorder: events only for real state changes, after the transaction --------------------


def planned(op: Any, **changes: Any) -> Any:
    base = {
        "op": op,
        "agent": "codex",
        "kind": "skill",
        "name": "slugify",
        "marketplace": "acme",
        "version": "1.2.0",
        "mode": "skills-dir",
        "scope": "user",
        "scope_root": SCOPE,
    }
    return PlannedOp(**{**base, **changes})


def done(op: Any, ok: Any = True) -> Any:
    return OpResult(op=op, ok=ok, error_code=None if ok else "E_AGENT_CMD_FAILED")


def recorder(tmp_path: Path) -> Any:
    db = make_db()
    files = StateFiles(tmp_path / "yh")
    return db, InstallRecorder(db.store, db.events, files, native_skills=native_skills), files


def skills_file(files: Any) -> Any:
    return json.loads(files.installed_skills_path.read_text())["skills"]


def test_recorder_install_writes_row_event_and_state(tmp_path: Path) -> None:
    db, rec, files = recorder(tmp_path)
    outcome = rec.record(planned("install"), done("install"), [row()], actor="user")
    assert outcome.changed and outcome.state_refreshed is True and len(outcome.event_ids) == 1
    (found,) = event_rows(db.conn)
    assert (found["kind"], found["actor"], found["skill"]) == ("item_installed", "user", "slugify")
    assert json.loads(found["attrs_json"]) == {"op": "install"}
    assert len(db.store.installs()) == 1 and skills_file(files)["slugify"]["sha256"] == A64


@pytest.mark.parametrize("op", ["noop", "skip"])
def test_recorder_writes_no_event_and_no_row_for_a_noop(tmp_path: Path, op: Any) -> None:
    db, rec, _ = recorder(tmp_path)
    outcome = rec.record(planned(op), done(op), [row()], actor="user")
    assert not outcome.changed and outcome.event_ids == ()
    assert event_rows(db.conn) == [] and db.store.installs() == ()


def test_recorder_dry_run_touches_nothing_not_even_the_state_folder(tmp_path: Path) -> None:
    db, rec, files = recorder(tmp_path)
    outcome = rec.record(planned("install"), done("install"), [row()], actor="user", dry_run=True)
    assert not outcome.changed and outcome.state_refreshed is None
    assert event_rows(db.conn) == [] and db.store.installs() == ()
    assert not (tmp_path / "yh").exists() and not db.conn.in_transaction


def test_recorder_failed_op_leaves_no_row_event_or_file(tmp_path: Path) -> None:
    db, rec, files = recorder(tmp_path)
    outcome = rec.record(planned("install"), done("install", ok=False), [row()], actor="user")
    assert not outcome.changed and outcome.state_refreshed is None
    assert event_rows(db.conn) == [] and db.store.installs() == ()
    assert not files.state_dir.exists()


def test_recorder_rolled_back_transaction_keeps_no_event(tmp_path: Path) -> None:
    db, rec, files = recorder(tmp_path)
    original = db.store.upsert_install
    calls = []

    def flaky(item: Any) -> Any:
        calls.append(item)
        if len(calls) == 2:
            raise RuntimeError("second row failed")
        return original(item)

    db.store.upsert_install = flaky
    with pytest.raises(RuntimeError, match="second row"):
        rec.record(
            planned("install"), done("install"), [row(), row(agent="claude-code")], actor="user"
        )
    assert event_rows(db.conn) == [] and db.store.installs() == ()
    assert not files.state_dir.exists() and not db.conn.in_transaction


def test_recorder_update_records_from_version_and_rewrites_the_shared_directory(
    tmp_path: Path,
) -> None:
    db, rec, files = recorder(tmp_path)
    shared = SCOPE / ".agents" / "skills" / "slugify"
    rec.record(planned("install"), done("install"), [row(), row(agent="claude-code")], actor="user")
    newer = row(version="1.3.0", source_sha256="b" * 64, installed_sha256="c" * 64)
    db.clock.ms += 1000
    rec.record(planned("update", version="1.3.0"), done("update"), [newer], actor="sync")
    assert {r.installed_sha256 for r in db.store.rows_for_target(shared)} == {"c" * 64}
    last = event_rows(db.conn)[-1]
    assert json.loads(last["attrs_json"]) == {"from_version": "1.2.0", "op": "update"}
    assert last["actor"] == "sync"
    assert skills_file(files)["slugify"] == {
        "agents": ["codex"],
        "sha256": "b" * 64,
        "version": "1.3.0",
    }


def test_recorder_repair_returns_a_drifted_row_to_installed(tmp_path: Path) -> None:
    db, rec, _ = recorder(tmp_path)
    made = rec.record(planned("install"), done("install"), [row()], actor="user").rows[0]
    rec.record_drift(made.id, actor="user")
    assert db.store.get_install(made.id).status == "drifted"
    rec.record(planned("repair"), done("repair"), [row()], actor="user")
    assert db.store.get_install(made.id).status == "installed"
    assert event_rows(db.conn)[-1]["kind"] == "item_installed"
    assert json.loads(event_rows(db.conn)[-1]["attrs_json"]) == {"op": "repair"}


def test_recorder_remove_marks_the_row_and_drops_it_from_the_state_file(tmp_path: Path) -> None:
    db, rec, files = recorder(tmp_path)
    rec.record(planned("install"), done("install"), [row()], actor="user")
    rec.record(planned("remove"), done("remove"), [row()], actor="user")
    assert db.store.installs()[0].status == "removed"
    assert [r["kind"] for r in event_rows(db.conn)] == ["item_installed", "item_removed"]
    assert skills_file(files) == {}


def test_recorder_remove_of_an_unknown_item_is_not_a_state_change(tmp_path: Path) -> None:
    db, rec, _ = recorder(tmp_path)
    outcome = rec.record(planned("remove"), done("remove"), [row()], actor="user")
    assert not outcome.changed and event_rows(db.conn) == []


def test_recorder_claude_link_row_is_the_claude_code_install_with_an_event_of_its_own(
    tmp_path: Path,
) -> None:
    db, rec, _ = recorder(tmp_path)
    link = row(
        agent="claude-code", mode="symlink", target_path=SCOPE / ".claude" / "skills" / "slugify"
    )
    rec.record(planned("install"), done("install"), [row(), link], actor="user")
    assert len(db.store.installs()) == 2
    assert sorted(r["agent"] for r in event_rows(db.conn)) == ["claude-code", "codex"]
    assert {r.installed_sha256 for r in db.store.installs()} == {D64}


def test_recorder_native_plugin_install_yields_plugin_and_per_skill_events(tmp_path: Path) -> None:
    db, rec, files = recorder(tmp_path)
    native = BASIC_ROWS[4]
    rec.record(
        planned("install", agent="claude-code", kind="plugin", mode="native"),
        done("install"),
        [native],
        actor="user",
    )
    found = event_rows(db.conn)
    assert {(r["plugin"], r["skill"]) for r in found} == {
        ("core-pr", None),
        ("core-pr", "pr-review"),
    }
    assert skills_file(files)["core-pr:pr-review"]["sha256"] == NATIVE_SKILLS["pr-review"]


def test_recorder_native_removal_takes_the_skills_from_the_caller(tmp_path: Path) -> None:
    db, rec, files = recorder(tmp_path)
    native = BASIC_ROWS[4]
    plan = planned("install", agent="claude-code", kind="plugin", mode="native")
    rec.record(plan, done("install"), [native], actor="user")
    rec.record(
        planned("remove", agent="claude-code", kind="plugin", mode="native"),
        done("remove"),
        [native],
        actor="user",
        native_skills=NATIVE_SKILLS,
    )
    last_two = event_rows(db.conn)[-2:]
    assert {(r["kind"], r["skill"]) for r in last_two} == {
        ("item_removed", None),
        ("item_removed", "pr-review"),
    }
    assert skills_file(files) == {}


def test_recorder_drift_event_is_written_once_per_transition(tmp_path: Path) -> None:
    db, rec, _ = recorder(tmp_path)
    made = rec.record(planned("install"), done("install"), [row()], actor="user").rows[0]
    first = rec.record_drift(made.id, actor="user")
    second = rec.record_drift(made.id, actor="user")
    assert first.changed and not second.changed and second.event_ids == ()
    rec.record(planned("repair"), done("repair"), [row()], actor="user")
    assert rec.record_drift(made.id, actor="user").changed
    assert [r["kind"] for r in event_rows(db.conn)].count("item_drifted") == 2


def test_recorder_missing_is_its_own_transition_after_drifted(tmp_path: Path) -> None:
    db, rec, _ = recorder(tmp_path)
    made = rec.record(planned("install"), done("install"), [row()], actor="user").rows[0]
    rec.record_drift(made.id, actor="user")
    assert rec.record_drift(made.id, actor="user", observed="missing").changed
    assert db.store.get_install(made.id).status == "missing"
    assert rec.record_drift("no-such-id", actor="user").changed is False


def test_recorder_crash_between_commit_and_state_write_is_healed_by_the_next_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, rec, files = recorder(tmp_path)

    def crash(path: Any, data: Any) -> Any:
        raise OSError("disk went away")

    with monkeypatch.context() as patch:
        patch.setattr(state_file, "write_private_file", crash)
        outcome = rec.record(planned("install"), done("install"), [row()], actor="user")
    assert outcome.changed and outcome.state_refreshed is False
    assert len(db.store.installs()) == 1 and len(event_rows(db.conn)) == 1
    assert not files.installed_skills_path.exists()
    healed = rec.record(planned("noop"), done("noop"), [row()], actor="user")
    assert healed.state_refreshed is True and skills_file(files)["slugify"]["sha256"] == A64


def test_recorder_delivered_at_stays_null_through_every_operation(tmp_path: Path) -> None:
    db, rec, _ = recorder(tmp_path)
    made = rec.record(planned("install"), done("install"), [row()], actor="user").rows[0]
    rec.record_drift(made.id, actor="user")
    rec.record(planned("remove"), done("remove"), [row()], actor="user")
    assert {r["delivered_at"] for r in event_rows(db.conn)} == {None}


def test_recorder_state_files_follow_the_committed_rows_only(tmp_path: Path) -> None:
    db, rec, files = recorder(tmp_path)
    rec.record(planned("install"), done("install"), [row(installed_sha256=D64)], actor="user")
    assert set(skills_file(files)) == {"slugify"}


# --- fix round: pins found missing by the independent mutation sweep --------------------------

KEY_SPELLINGS = [
    "Token",
    "TOKEN",
    "ToKeN",
    "USER_REF",
    "User_Ref",
    "Authorization",
    "AUTHORIZATION",
    "Password",
    "PASSWORD",
    "Arguments",
    "ARGS",
    "Result",
    "RESULTS",
    "Secret",
]


def nested_arm(key: str, depth: int, value: object) -> dict[str, object]:
    """An arm with `key` at mapping depth `depth` (0 is the arm itself)."""
    arm: dict[str, object] = {key: value}
    for _ in range(depth):
        arm = {"inner": arm}
    return arm


def sync_with_arms(db: Any, arms: Any) -> str:
    return str(
        db.events.sync_completed(
            marketplace="acme",
            from_sha=None,
            to_sha=None,
            items_updated=0,
            status="ok",
            actor="sync",
            arms=arms,
        )
    )


@pytest.mark.parametrize("depth", [0, 1, 2, 3])
@pytest.mark.parametrize("key", KEY_SPELLINGS)
def test_events_sync_arms_refuse_a_forbidden_key_in_any_letter_case_at_any_depth(
    key: Any, depth: Any
) -> None:
    db = make_db()
    with pytest.raises(ValueError, match="is not allowed"):
        sync_with_arms(db, [nested_arm(key, depth, SECRETS[0])])
    assert event_rows(db.conn) == []


@pytest.mark.parametrize("key", ["Token", "USER_REF", "Authorization", "Password"])
def test_events_sync_arms_refuse_a_forbidden_key_inside_a_list_in_any_letter_case(
    key: Any,
) -> None:
    db = make_db()
    with pytest.raises(ValueError, match="is not allowed"):
        sync_with_arms(db, [{"inner": [{key: SECRETS[1]}]}])
    assert event_rows(db.conn) == []


def test_events_sync_arms_keep_harmless_keys_in_any_letter_case() -> None:
    db = make_db()
    sync_with_arms(db, [{"Experiment": "e", "VARIANT": "B", "inner": {"Weight": 3}}])
    (found,) = event_rows(db.conn)
    assert json.loads(found["attrs_json"])["arms"] == [
        {"Experiment": "e", "VARIANT": "B", "inner": {"Weight": 3}}
    ]


def test_events_privacy_canary_holds_for_secret_keys_in_mixed_case() -> None:
    db = make_db()
    for build in CASES.values():
        build(db.events)
    for key in KEY_SPELLINGS:
        for depth in (0, 3):
            with pytest.raises(ValueError, match="is not allowed"):
                sync_with_arms(db, [nested_arm(key, depth, SECRETS[1])])
    db.conn.commit()
    dump = json.dumps(event_rows(db.conn))
    assert not [s for s in SECRETS if s in dump]


def written_ts(db: Any) -> list[str]:
    """The `ts` column in WRITE order (rowid), so a ts that goes backwards cannot hide."""
    return [r[0] for r in db.conn.execute("SELECT ts FROM ins_event ORDER BY rowid")]


def test_events_ts_never_decreases_in_write_order_when_the_clock_steps_back() -> None:
    db = make_db()
    previous = 0
    expected = []
    for step_ms in (0, 10_000, -5_000, -20_000, 3, -1, 40_000, -39_999, 0):
        db.clock.ms = NOW_MS + step_ms
        db.events.item_installed(row(), actor="user")
        previous = max(previous, NOW_MS + step_ms)
        expected.append(format_utc_ms(previous))
    found = written_ts(db)
    assert found == expected
    assert found == sorted(found) and len(set(found)) >= 3  # the clock really did move


def test_events_ts_after_a_five_second_step_back_stays_at_the_newest_earlier_event() -> None:
    db = make_db()
    db.events.item_installed(row(), actor="user")
    db.clock.ms = NOW_MS + 10_000
    db.events.item_removed(row(), actor="user")
    db.clock.ms = NOW_MS - 5_000
    db.events.item_installed(row(), actor="user")
    assert written_ts(db) == [format_utc_ms(NOW_MS)] + [format_utc_ms(NOW_MS + 10_000)] * 2


def test_events_ts_floor_is_the_newest_stored_ts_whatever_order_the_rows_were_written_in() -> None:
    db = make_db()
    for ident, stamp in (("Z", "2030-01-01T00:00:00.000Z"), ("Y", "2020-01-01T00:00:00.000Z")):
        db.conn.execute(
            "INSERT INTO ins_event (id, ts, kind, actor) VALUES (?, ?, 'mcp_call', 'user')",
            (ident, stamp),
        )
    made = EventWriter(db.conn, TickClock(NOW_MS)).item_installed(row(), actor="user")
    (stamped,) = db.conn.execute("SELECT ts FROM ins_event WHERE id = ?", (made,)).fetchone()
    assert stamped == "2030-01-01T00:00:00.000Z"


def test_recorder_removal_makes_hash_at_none_after_the_removal_and_not_before(
    tmp_path: Path,
) -> None:
    db, rec, _ = recorder(tmp_path)
    rec.record(planned("install"), done("install"), [row()], actor="user")
    db.clock.ms += 1000
    rec.record(planned("remove"), done("remove"), [row()], actor="user")
    registry = InstallRegistry(db.conn)
    assert registry.hash_at("slugify", datetime(2026, 11, 10, 0, 0, 0, 500_000, tzinfo=UTC)) == A64
    assert registry.hash_at("slugify", datetime(2026, 11, 10, 0, 0, 2, tzinfo=UTC)) is None


def test_recorder_a_symlinked_state_directory_is_a_failed_refresh_not_an_error(
    tmp_path: Path,
) -> None:
    db, rec, _ = recorder(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    home = tmp_path / "yh"
    home.mkdir(mode=0o700)
    (home / "state").symlink_to(outside)
    outcome = rec.record(planned("install"), done("install"), [row()], actor="user")
    assert outcome.changed and outcome.state_refreshed is False
    assert len(db.store.installs()) == 1 and len(event_rows(db.conn)) == 1
    assert not db.conn.in_transaction and list(outside.iterdir()) == []
    healing = rec.record(planned("noop"), done("noop"), [row()], actor="user")
    assert healing.state_refreshed is False and list(outside.iterdir()) == []


def test_recorder_removing_an_already_removed_item_writes_no_second_event(tmp_path: Path) -> None:
    db, rec, _ = recorder(tmp_path)
    rec.record(planned("install"), done("install"), [row()], actor="user")
    first = rec.record(planned("remove"), done("remove"), [row()], actor="user")
    again = rec.record(planned("remove"), done("remove"), [row()], actor="user")
    assert first.changed and not again.changed
    assert again.event_ids == () and again.rows == () and again.state_refreshed is None
    assert [r["kind"] for r in event_rows(db.conn)] == ["item_installed", "item_removed"]


def test_recorder_sync_status_file_keeps_last_ok_through_a_failed_run_and_keeps_the_sha(
    tmp_path: Path,
) -> None:
    db, rec, files = recorder(tmp_path)
    db.store.upsert_marketplace("acme", "https://x/acme.git", current_sha="b" * 40)
    db.store.add_sync_run("acme", trigger="schedule", status="ok", to_sha="b" * 40)
    ok_stamp = format_utc_ms(db.clock.ms)
    db.clock.ms += 5000
    db.store.add_sync_run("acme", trigger="schedule", status="failed", error_code="E_X")
    db.store.upsert_marketplace("acme", "https://x/acme.git")  # no sha: keeps the known one
    db.conn.commit()
    assert rec.refresh_state() is True
    found = json.loads(files.sync_status_path.read_text())["marketplaces"]
    assert found == {
        "acme": {
            "current_sha": "b" * 40,
            "interval": None,
            "last_ok_at": ok_stamp,
            "last_status": "failed",
        }
    }


@pytest.mark.parametrize("op", ["rollback", "INSTALL", ""])
def test_recorder_refuses_an_op_it_cannot_record_and_writes_nothing(
    tmp_path: Path, op: Any
) -> None:
    db, rec, files = recorder(tmp_path)
    with pytest.raises(ValueError, match="cannot be recorded"):
        rec.record(planned(op), done(op), [row()], actor="user")
    assert event_rows(db.conn) == [] and db.store.installs() == ()
    assert not files.state_dir.exists() and not db.conn.in_transaction


def test_recorder_drift_event_carries_what_was_observed(tmp_path: Path) -> None:
    db, rec, _ = recorder(tmp_path)
    made = rec.record(planned("install"), done("install"), [row()], actor="user").rows[0]
    rec.record_drift(made.id, actor="user")
    rec.record_drift(made.id, actor="user", observed="missing")
    seen = [json.loads(r["attrs_json"]) for r in event_rows(db.conn) if r["kind"] == "item_drifted"]
    assert seen == [{"observed": "drifted"}, {"observed": "missing"}]


def test_recorder_update_without_a_version_change_names_no_from_version(tmp_path: Path) -> None:
    db, rec, _ = recorder(tmp_path)
    rec.record(planned("install"), done("install"), [row()], actor="user")
    db.clock.ms += 1000
    same_version = row(source_sha256="b" * 64, installed_sha256="c" * 64)
    rec.record(planned("update"), done("update"), [same_version], actor="sync")
    assert json.loads(event_rows(db.conn)[-1]["attrs_json"]) == {"op": "update"}
    unseen = row(skill="lint-md", target_path=SCOPE / ".agents" / "skills" / "lint-md")
    rec.record(planned("update", name="lint-md"), done("update"), [unseen], actor="sync")
    assert json.loads(event_rows(db.conn)[-1]["attrs_json"]) == {"op": "update"}

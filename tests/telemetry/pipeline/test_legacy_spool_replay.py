"""S05 pipeline M1, unit U15: lines the SHIPPED emitter wrote, drained into a real store.

Every spool line here was written by `yakiire.telemetry.hook.run` (through the builders of
`support.py`), so the migration proof starts from what the emitter really spools and not from what
a test author imagined. The story is the step-1 scenario of `support.write_scenario` plus a third
session (shell injection, a subagent, an explicit end) and a fourth that exists only as eval
traffic. It is drained with `drain_spool` into a `TelemetryStore` on a file database in a folder of
its own, so a canary scan of that folder never sees the raw ids that the spool legitimately holds.

What is proved: every event kind lands in the expected rows, the raw user ids appear only
pseudonymized (database, `-wal`, `-shm`, state file), the eval switch survives on the session, a
double fire stores once with the minimum time in either arrival order, a second drain and a replay
with a lost state file change no row, and a drain leaves the spool, the state folder and the output
of `top` and `unused` as they were. Expectations come from the story and from the spool lines
themselves, never from what the store printed. No conftest and no guard module is imported.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tests.telemetry.pipeline import support as s
from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.otlp_fixtures import PSEUDONYM_KEY
from yakiire.core.clock import FixedClock as StoreClock
from yakiire.telemetry.drain import STATE_FILE_NAME, DrainSummary, drain_spool
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.store import TelemetryStore, open_store

SESSION_THREE = "7c0f5a52-3a43-4b1e-9d7a-2e6c1f0b8a44"
SESSION_FOUR = "e1a9d0c4-52b7-4f3e-8c61-9b0d7a2f5e13"
USER_THREE = "ur-golden-0003"
RAW_IDS = (s.USER_ONE, s.USER_TWO, USER_THREE)
EVAL_ENVIRONMENT = {"YAKIIRE_EVAL": "1"}
EXTRA_EMITTED = 6
EMITTED = 27 + EXTRA_EMITTED
THREE_FIRST_MINUTE = 60  # the extra sessions start this many minutes before the clock
MS_PER_SECOND = 1000
# The clock of the story is noon UTC of a fixed day, not the wall clock: the story reaches up to 100
# minutes back and the spool files are named by UTC date, so near midnight a wall clock would split
# the story over two files.
NOON_UTC_MS = int(datetime(2026, 12, 22, 12, 0, tzinfo=UTC).timestamp()) * MS_PER_SECOND

#: What the story emits, by canonical event: the step-1 scenario plus the extra events.
EMITTED_EVENTS = {
    "session.started": 3,
    "skill.agent_chosen": 8,
    "skill.loaded": 6,
    "skill.load_failed": 1,
    "skill.user_typed": 9,
    "tool.called": 1,
    "session.ended": 2,
    "skill.shell_injected": 1,
    "subagent.started": 1,
    "subagent.stopped": 1,
}
#: What the store keeps: the double fire of `toolu_c0` (chosen and loaded) is one row each.
STORED_EVENTS = {
    **EMITTED_EVENTS,
    "skill.agent_chosen": 7,
    "skill.loaded": 5,
}
DOUBLE_FIRED = 2
DOUBLED_TOOL_USE_ID = "toolu_c0"
#: session -> (raw user id, is_eval, end reason of the session.ended event or None)
SESSIONS: dict[str, tuple[str, int, str | None]] = {
    s.SESSION_ONE: (s.USER_ONE, 1, "clear"),
    s.SESSION_TWO: (s.USER_TWO, 0, None),
    SESSION_THREE: (USER_THREE, 0, "logout"),
    SESSION_FOUR: (s.USER_TWO, 1, None),
}
TOP_AND_UNUSED = (("top", False), ("top", True), ("unused", False), ("unused", True))


@dataclass(frozen=True)
class Story:
    """A state folder whose spool the emitter wrote, and the clock it wrote it by."""

    home: Path
    clock: s.FixedClock

    @property
    def spool_dir(self) -> Path:
        return self.home / "telemetry" / "spool"


@dataclass(frozen=True)
class World:
    """The story drained once into a fresh store."""

    story: Story
    conn: sqlite3.Connection
    store: TelemetryStore
    state_path: Path
    summary: DrainSummary


def write_story(home: Path, clock: s.FixedClock) -> int:
    """The step-1 scenario and three more event groups, all through the shipped emitter."""
    emitted = s.write_scenario(home, clock)
    minute = THREE_FIRST_MINUTE

    def put(payload: dict[str, Any], user: str, environ: dict[str, str] | None = None) -> None:
        nonlocal emitted, minute
        minute -= 1
        s.emit(home, payload, user=user, now_ms=clock.ago(minute), environ=environ)
        emitted += 1

    event = s.hook_event
    put(event("SessionStart", SESSION_THREE, source="startup", model="a-model"), USER_THREE)
    put(
        event(
            "PreSkillShellCommand",
            SESSION_THREE,
            command_name="delta",
            command_source="plugin",
            invoked_by="user",
            tool_use_id="toolu_s0",
        ),
        USER_THREE,
    )
    put(event("SubagentStart", SESSION_THREE, agent_id="agent-1", agent_type="Explore"), USER_THREE)
    put(event("SubagentStop", SESSION_THREE, agent_id="agent-1", agent_type="Explore"), USER_THREE)
    put(event("SessionEnd", SESSION_THREE, reason="logout"), USER_THREE)
    put(
        event("SessionStart", SESSION_FOUR, source="startup", model="a-model"),
        s.USER_TWO,
        EVAL_ENVIRONMENT,
    )
    return emitted


def spool_rows(home: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in s.spool_lines(home)]


def make_store(conn: sqlite3.Connection, story: Story) -> TelemetryStore:
    clock = StoreClock(story.clock.now_ms)
    return TelemetryStore(conn, pseudonym_key=PSEUDONYM_KEY, clock=clock)


def drain(story: Story, store: TelemetryStore, state_path: Path) -> DrainSummary:
    clock = StoreClock(story.clock.now_ms)
    return drain_spool(story.spool_dir, state_path, store, clock=clock)


def count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"])


def table_rows(conn: sqlite3.Connection, table: str, order: str) -> list[tuple[Any, ...]]:
    return [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY {order}")]


def row_counts(conn: sqlite3.Connection) -> dict[str, int]:
    tables = ("tel_event", "tel_session", "tel_batch", "tel_user_alias")
    return {table: count(conn, table) for table in tables}


def event_rows(conn: sqlite3.Connection, **where: str) -> list[sqlite3.Row]:
    clause = " AND ".join(f"{column} = ?" for column in where) or "1 = 1"
    sql = f"SELECT * FROM tel_event WHERE {clause} ORDER BY ts, dedupe_key"
    return list(conn.execute(sql, tuple(where.values())))


def attrs_of(row: sqlite3.Row) -> Mapping[str, Any]:
    loaded = json.loads(row["attrs_json"])
    assert isinstance(loaded, dict)
    return loaded


def tree_listing(root: Path) -> dict[str, bytes | None]:
    """Every path below `root`: the bytes of a file, None for a folder."""
    return {
        str(path.relative_to(root)): path.read_bytes() if path.is_file() else None
        for path in sorted(root.rglob("*"))
    }


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    s.isolate(tmp_path, monkeypatch)


@pytest.fixture
def story(tmp_path: Path) -> Story:
    home = s.make_home(tmp_path)
    clock = s.FixedClock(NOON_UTC_MS)
    assert write_story(home, clock) == EMITTED
    return Story(home, clock)


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "pipeline" / "yakiire.db"


@pytest.fixture
def conn(db_path: Path) -> Iterator[sqlite3.Connection]:
    opened = open_store(db_path)
    opened.execute("PRAGMA wal_autocheckpoint=0")
    try:
        yield opened
    finally:
        opened.close()


@pytest.fixture
def world(tmp_path: Path, story: Story, conn: sqlite3.Connection) -> World:
    store = make_store(conn, story)
    state_path = tmp_path / "pipeline" / STATE_FILE_NAME
    return World(story, conn, store, state_path, drain(story, store, state_path))


# --- the fixture is the emitter's, and the drain reads all of it ---------------------------------


def test_the_story_is_what_the_shipped_emitter_spooled(story: Story) -> None:
    rows = spool_rows(story.home)
    assert len(rows) == EMITTED
    assert dict(Counter(row["event"] for row in rows)) == EMITTED_EVENTS
    assert {row["user_ref"] for row in rows} == set(RAW_IDS)
    assert {row["session_id"] for row in rows} == set(SESSIONS)


def test_the_drain_reads_every_emitted_line_and_loses_none(world: World) -> None:
    summary = world.summary
    spool_files = sorted(world.story.spool_dir.glob("*.jsonl"))
    assert summary.files == len(spool_files)
    assert summary.skipped_files == 0
    assert summary.lines_read == EMITTED
    assert summary.accepted == EMITTED - DOUBLE_FIRED
    assert summary.duplicate == DOUBLE_FIRED
    assert summary.rejected == 0
    assert summary.batches == 1
    assert summary.pending_partial_bytes == 0
    batch = world.conn.execute("SELECT * FROM tel_batch").fetchone()
    assert batch["channel"] == "spool"
    assert batch["records_total"] == EMITTED
    assert batch["records_accepted"] == EMITTED - DOUBLE_FIRED
    assert batch["records_duplicate"] == DOUBLE_FIRED
    assert batch["records_rejected"] == 0


# --- every event kind lands in rows ---------------------------------------------------------------


@pytest.mark.parametrize(("event_name", "stored"), sorted(STORED_EVENTS.items()))
def test_every_event_kind_the_shipped_emitter_writes_ingests_into_the_expected_rows(
    world: World, event_name: str, stored: int
) -> None:
    rows = event_rows(world.conn, event_name=event_name)
    assert len(rows) == stored
    emitted = [row for row in spool_rows(world.story.home) if row["event"] == event_name]
    assert {row["source"] for row in rows} == {"hook"}
    assert {row["agent"] for row in rows} == {row["agent"] for row in emitted}
    assert {row["session_id"] for row in rows} == {row["session_id"] for row in emitted}
    batch_id = world.conn.execute("SELECT id FROM tel_batch").fetchone()["id"]
    assert {row["batch_id"] for row in rows} == {batch_id}


def test_the_stored_events_add_up_to_the_emitted_ones_less_the_double_fire(world: World) -> None:
    assert count(world.conn, "tel_event") == EMITTED - DOUBLE_FIRED
    by_name = Counter(row["event_name"] for row in event_rows(world.conn))
    assert dict(by_name) == STORED_EVENTS


def test_agent_chosen_and_loaded_are_different_events_so_both_are_stored(world: World) -> None:
    rows = event_rows(world.conn, tool_use_id="toolu_c1")
    assert [row["event_name"] for row in rows] == ["skill.agent_chosen", "skill.loaded"]
    assert {row["dedupe_key"] for row in rows} == {
        "t:skill.agent_chosen:toolu_c1",
        "t:skill.loaded:toolu_c1",
    }
    assert {row["skill_key"] for row in rows} == {"alpha"}


def test_a_hook_row_without_a_tool_use_id_keys_on_the_envelope_id(world: World) -> None:
    typed = [row for row in spool_rows(world.story.home) if row["event"] == "skill.user_typed"]
    assert all("tool_use_id" not in row for row in typed)
    rows = event_rows(world.conn, event_name="skill.user_typed")
    assert {row["dedupe_key"] for row in rows} == {"h:" + row["envelope_id"] for row in typed}
    assert {attrs_of(row)["envelope_id"] for row in rows} == {row["envelope_id"] for row in typed}


def test_the_shell_injection_and_the_subagent_events_keep_their_ids(world: World) -> None:
    shell = event_rows(world.conn, event_name="skill.shell_injected")
    assert [(row["skill_key"], row["tool_use_id"]) for row in shell] == [("delta", "toolu_s0")]
    for name in ("subagent.started", "subagent.stopped"):
        rows = event_rows(world.conn, event_name=name)
        assert [(row["agent_id"], row["session_id"]) for row in rows] == [
            ("agent-1", SESSION_THREE)
        ]


# --- sessions ------------------------------------------------------------------------------------


@pytest.mark.parametrize("session_id", sorted(SESSIONS))
def test_every_session_row_is_merged_from_the_lines_of_that_session(
    world: World, session_id: str
) -> None:
    raw_user, _is_eval, reason = SESSIONS[session_id]
    lines = [row for row in spool_rows(world.story.home) if row["session_id"] == session_id]
    stamps = sorted(row["emitted_at"] for row in lines)
    ended = [row["emitted_at"] for row in lines if row["event"] == "session.ended"]
    row = world.conn.execute(
        "SELECT * FROM tel_session WHERE session_id = ?", (session_id,)
    ).fetchone()
    assert row["user_key"] == pseudonymize(raw_user, PSEUDONYM_KEY)
    assert row["user_key_rank"] == 1
    assert row["agent"] == lines[0]["agent"]
    assert (row["has_hook"], row["has_otel"]) == (1, 0)
    assert (row["started_at"], row["last_event_at"]) == (stamps[0], stamps[-1])
    assert row["ended_at"] == (ended[0] if ended else None)
    assert row["end_reason"] == reason


def test_exactly_the_sessions_of_the_story_exist(world: World) -> None:
    sessions = {
        row["session_id"] for row in world.conn.execute("SELECT session_id FROM tel_session")
    }
    assert sessions == set(SESSIONS)
    assert count(world.conn, "tel_session") == len(SESSIONS)


def test_is_eval_is_preserved_from_the_emitter_switch(world: World) -> None:
    stored = {
        row["session_id"]: row["is_eval"]
        for row in world.conn.execute("SELECT session_id, is_eval FROM tel_session")
    }
    assert stored == {session: flag for session, (_user, flag, _reason) in SESSIONS.items()}
    lines = spool_rows(world.story.home)
    tagged = {row["session_id"] for row in lines if row["is_eval"] is True}
    assert tagged == {session for session, flag in stored.items() if flag == 1}
    assert not tagged & {s.SESSION_TWO, SESSION_THREE}


# --- the raw user id never reaches the database ---------------------------------------------------


@pytest.mark.parametrize("is_checkpointed", [False, True])
def test_user_ref_appears_only_pseudonymized_in_db_wal_and_shm(
    world: World, db_path: Path, is_checkpointed: bool
) -> None:
    folder = db_path.parent
    if is_checkpointed:
        world.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    else:
        assert Path(f"{db_path}-wal").stat().st_size > 0  # the writes still sit in the WAL
    assert Path(f"{db_path}-shm").is_file()
    assert scan_tree(folder, [raw.encode() for raw in RAW_IDS]) == []
    pseudonyms = [pseudonymize(raw, PSEUDONYM_KEY).encode() for raw in RAW_IDS]
    for pseudonym in pseudonyms:
        assert scan_tree(folder, [pseudonym]) != []


def test_the_raw_user_ids_are_in_the_spool_so_the_canary_needles_are_real(story: Story) -> None:
    for raw in RAW_IDS:
        assert scan_tree(story.spool_dir, [raw.encode()]) != []


def test_no_stored_event_carries_a_user_id_or_a_team(world: World) -> None:
    for row in event_rows(world.conn):
        assert "user_ref" not in attrs_of(row)
        assert "team" not in attrs_of(row)


# --- the double fire ------------------------------------------------------------------------------


def doubled_lines(home: Path, event: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The earlier and the later envelope of the call that the second hook saw again."""
    copies = sorted(
        (
            row
            for row in spool_rows(home)
            if row["event"] == event and row.get("tool_use_id") == DOUBLED_TOOL_USE_ID
        ),
        key=lambda row: row["emitted_at"],
    )
    assert len(copies) == 2
    assert copies[0]["emitted_at"] < copies[1]["emitted_at"]
    assert copies[0]["envelope_id"] != copies[1]["envelope_id"]
    return copies[0], copies[1]


@pytest.mark.parametrize("event", ["skill.agent_chosen", "skill.loaded"])
def test_a_doubled_pre_tool_use_stores_once_with_the_minimum_ts(world: World, event: str) -> None:
    earlier, later = doubled_lines(world.story.home, event)
    rows = event_rows(world.conn, event_name=event, tool_use_id=DOUBLED_TOOL_USE_ID)
    assert len(rows) == 1
    assert rows[0]["ts"] == earlier["emitted_at"] != later["emitted_at"]
    assert attrs_of(rows[0])["envelope_id"] == earlier["envelope_id"]


@pytest.mark.parametrize("event", ["skill.agent_chosen", "skill.loaded"])
def test_a_doubled_call_that_arrives_late_first_still_ends_with_the_minimum_ts(
    tmp_path: Path, story: Story, conn: sqlite3.Connection, event: str
) -> None:
    earlier, later = doubled_lines(story.home, event)
    reversed_spool = tmp_path / "reversed-spool"
    reversed_spool.mkdir()
    for name, envelope in (("20260101.jsonl", later), ("20260102.jsonl", earlier)):
        line = json.dumps(envelope, separators=(",", ":")).encode() + b"\n"
        (reversed_spool / name).write_bytes(line)
    store = make_store(conn, story)
    state = tmp_path / "reversed-state" / STATE_FILE_NAME
    summary = drain_spool(reversed_spool, state, store, clock=StoreClock(story.clock.now_ms))
    assert (summary.accepted, summary.duplicate, summary.rejected) == (1, 1, 0)
    rows = event_rows(conn, event_name=event, tool_use_id=DOUBLED_TOOL_USE_ID)
    assert len(rows) == 1
    assert rows[0]["ts"] == earlier["emitted_at"]
    assert attrs_of(rows[0])["envelope_id"] == earlier["envelope_id"]
    batches = [row["id"] for row in conn.execute("SELECT id FROM tel_batch ORDER BY id")]
    assert len(batches) == 2
    assert rows[0]["batch_id"] == batches[-1]  # the row moved to the batch that carried the minimum


# --- drains that change nothing -------------------------------------------------------------------


def test_a_second_drain_changes_no_row_count(world: World) -> None:
    before = row_counts(world.conn)
    tables = {
        "tel_event": "dedupe_key",
        "tel_session": "session_id",
        "tel_batch": "id",
        "tel_user_alias": "alias_key",
    }
    snapshot = {name: table_rows(world.conn, name, order) for name, order in tables.items()}
    again = drain(world.story, world.store, world.state_path)
    assert (again.lines_read, again.accepted, again.duplicate, again.rejected) == (0, 0, 0, 0)
    assert again.batches == 0
    assert row_counts(world.conn) == before
    assert {name: table_rows(world.conn, name, order) for name, order in tables.items()} == snapshot


def test_a_replay_after_a_lost_state_file_adds_no_event_or_session(
    tmp_path: Path, world: World
) -> None:
    before = row_counts(world.conn)
    events = table_rows(world.conn, "tel_event", "dedupe_key")
    sessions = table_rows(world.conn, "tel_session", "session_id")
    replay_state = tmp_path / "replay-state" / STATE_FILE_NAME
    replay = drain(world.story, world.store, replay_state)
    assert replay.lines_read == EMITTED
    assert (replay.accepted, replay.rejected) == (0, 0)
    assert replay.duplicate == EMITTED
    after = row_counts(world.conn)
    assert after == {**before, "tel_batch": before["tel_batch"] + 1}
    assert table_rows(world.conn, "tel_event", "dedupe_key") == events
    assert table_rows(world.conn, "tel_session", "session_id") == sessions


# --- the drain is read-only towards the emitter's files -------------------------------------------


def test_spool_bytes_and_top_unused_output_are_unchanged_by_a_drain(
    tmp_path: Path, story: Story, conn: sqlite3.Connection
) -> None:
    config = s.make_catalog(tmp_path)

    def outputs() -> list[tuple[int, str, str]]:
        runs = []
        for command, as_json in TOP_AND_UNUSED:
            args = [command, "--source", "spool", "--home", str(story.home)]
            if command == "unused":
                args += ["--config-dir", str(config)]
            result = s.invoke(*args, *(["--json"] if as_json else []))
            assert result.exit_code == 0, result.output
            runs.append((result.exit_code, result.stdout, result.stderr))
        return runs

    spool_before = s.spool_bytes(story.home)
    outputs_before = outputs()
    summary = drain(story, make_store(conn, story), tmp_path / "pipeline" / STATE_FILE_NAME)
    assert summary.accepted == EMITTED - DOUBLE_FIRED
    assert s.spool_bytes(story.home) == spool_before
    assert outputs() == outputs_before


def test_a_drain_leaves_every_path_of_the_state_folder_as_it_was(
    tmp_path: Path, story: Story, conn: sqlite3.Connection
) -> None:
    before = tree_listing(story.home)
    assert any(name.startswith("telemetry/spool/") for name in before)
    drain(story, make_store(conn, story), tmp_path / "pipeline" / STATE_FILE_NAME)
    assert tree_listing(story.home) == before
    assert not (story.spool_dir / "rejected").exists()


def test_the_offsets_of_the_drain_cover_every_byte_of_every_spool_file(world: World) -> None:
    document = json.loads(world.state_path.read_bytes())
    offsets = {name: entry["offset"] for name, entry in document["files"].items()}
    sizes = {name: len(data) for name, data in s.spool_bytes(world.story.home).items()}
    assert offsets == sizes


# --- the --all-tools group ------------------------------------------------------------------------


def test_all_tools_group_emits_tool_called_and_a_skill_call_never_does(
    tmp_path: Path, conn: sqlite3.Connection
) -> None:
    home = s.make_home(tmp_path)
    clock = s.FixedClock(NOON_UTC_MS)
    tools = ("Bash", "Read", "Edit")
    minute = 30
    for number, tool in enumerate(tools):
        minute -= 1
        payload = s.other_tool(tool, f"toolu_x{number}")
        s.emit(home, payload, user=s.USER_ONE, now_ms=clock.ago(minute))
    for number in range(2):
        minute -= 1
        s.emit(
            home, s.chosen("alpha", f"toolu_k{number}"), user=s.USER_ONE, now_ms=clock.ago(minute)
        )
    story = Story(home, clock)
    summary = drain(story, make_store(conn, story), tmp_path / "pipeline" / STATE_FILE_NAME)
    assert (summary.lines_read, summary.accepted, summary.rejected) == (5, 5, 0)
    called = event_rows(conn, event_name="tool.called")
    assert [attrs_of(row)["tool_name"] for row in called] == list(tools)
    assert all(row["skill_key"] is None for row in called)
    chosen = event_rows(conn, event_name="skill.agent_chosen")
    assert [row["skill_key"] for row in chosen] == ["alpha", "alpha"]
    assert {row["event_name"] for row in event_rows(conn)} == {"tool.called", "skill.agent_chosen"}
    assert not {row["tool_use_id"] for row in called} & {row["tool_use_id"] for row in chosen}


def test_the_story_has_one_tool_called_and_it_is_not_a_skill_call(world: World) -> None:
    called = event_rows(world.conn, event_name="tool.called")
    assert [(row["tool_use_id"], attrs_of(row)["tool_name"]) for row in called] == [
        ("toolu_t0", "Bash")
    ]
    skill_ids = {
        row["tool_use_id"]
        for row in spool_rows(world.story.home)
        if row["event"].startswith("skill.") and "tool_use_id" in row
    }
    assert "toolu_t0" not in skill_ids
    assert not skill_ids & {row["tool_use_id"] for row in called}

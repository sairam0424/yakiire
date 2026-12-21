"""S05 pipeline M2, unit U22: the privacy canary over the whole telemetry home, end to end.

The pipeline runs for real on a file database: the sentinel and the raw ids `ur-1` and `u-9` enter
through the two routes a record can take (the OTLP decoder and a spool envelope drained by
`drain_spool`; the store refuses a denylisted key before any write, so the decoder and the drain are
the places where the keys `prompt`, `prompt_text`, `tool_input` and `command_args` are met and
dropped), the invocations are built and sealed rules run, the installs are drained with an identity
file that holds the raw `ur-1`, `rollup` runs full and incremental, one run is forced to fail with
that identity in hand, and `prune` deletes the old raw rows. After each of those points every file
of the telemetry home (database, `-wal`, `-shm` and the state file of the drain) is scanned byte by
byte for the sentinel and the raw ids, with the WAL still unchecked (autocheckpoint off) and again
after the checkpoint of `prune` and after the connection is closed.

The raw inputs live in a second folder (the spool, with its raw `user_ref`, and `identity.json`):
that is where the product keeps them (S05-17 is a documented limit, the spool is not pruned), so
the scan root is the folder the pipeline itself writes. The scan of the inputs folder is the
control that proves the needles are really on disk and the scanner finds them. The store is built
with the fixed test key (so the stored pseudonyms are the same on every run and a three byte needle
cannot match one by chance); the key file has its own canary in the M1 tests.

Also pinned here: `db`, `-wal` and `-shm` are 0600 and the home is 0700 after every step even when
the files were loosened before it, `tel_rollup_run.error` is the class name of the failure and
never a record value or the identity, and `render_text` of a skill whose name carries control
characters prints none of them. No conftest and no guard module is imported, nothing is mocked,
and files live under `tmp_path`.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Callable, Iterator
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.inv_support import (
    PSEUDONYM_KEY,
    StoreClock,
    hook_event,
    ingest,
    make_store,
    otel_event,
    t3_records,
)
from tests.telemetry.pipeline.otlp_fixtures import (
    SENTINEL,
    T2_SCOPE,
    USER_REF,
    body_of,
    log_record,
)
from yakiire.core.db import open_db
from yakiire.telemetry import otlp
from yakiire.telemetry.drain import STATE_FILE_NAME, DrainSummary, drain_spool
from yakiire.telemetry.inv_write import InstallIdentity, prune, read_install_identity
from yakiire.telemetry.invocations import DeriveConfig
from yakiire.telemetry.measure_display import render_text
from yakiire.telemetry.measures import get_measures
from yakiire.telemetry.pipeline_types import DecodeResult
from yakiire.telemetry.pseudonym import pseudonymize
from yakiire.telemetry.rollup import RollupSummary, rollup
from yakiire.telemetry.store import TelemetryStore, open_store

SHORT_ID: Final[str] = "u-9"
NEEDLES: Final[tuple[bytes, ...]] = (SENTINEL.encode(), USER_REF.encode(), SHORT_ID.encode())
SESSION: Final[str] = "S-CAN"
PROMPT: Final[str] = "P-CAN"
SKILL: Final[str] = "alpha"
LATE_SESSION: Final[str] = "S-LATE"
FAILURE_MARKER: Final[str] = "refused-write-marker-0042"
FIRST_NOW: Final[str] = "2026-11-26T10:10:00Z"
LATE_STORE_NOW: Final[str] = "2026-11-26T10:25:00.000Z"
FAIL_NOW: Final[str] = "2026-11-26T10:30:00Z"
RECOVER_NOW: Final[str] = "2026-11-26T10:40:00Z"
PRUNE_NOW: Final[str] = "2027-06-01T00:00:00Z"
FILE_MODE: Final[int] = 0o600
HOME_MODE: Final[int] = 0o700
DB_NAME: Final[str] = "yakiire.db"
HOSTILE_SKILL: Final[str] = "al\x1b[31mpha\x07\r\nforged"


@dataclass(frozen=True, slots=True)
class Rig:
    """One telemetry home with an open connection, the raw inputs kept in a folder of their own."""

    home: Path
    inputs: Path
    conn: sqlite3.Connection
    store: TelemetryStore
    clock: StoreClock
    identity: InstallIdentity
    decoded: DecodeResult
    drained: DrainSummary

    @property
    def db(self) -> Path:
        return self.home / DB_NAME

    @property
    def wal(self) -> Path:
        return Path(f"{self.db}-wal")

    @property
    def shm(self) -> Path:
        return Path(f"{self.db}-shm")

    @property
    def files(self) -> tuple[Path, Path, Path]:
        return (self.db, self.wal, self.shm)


# --- the raw inputs: an OTLP body, spool envelopes and an identity file ------------------------


def _common(sequence: int) -> list[tuple[str, object]]:
    return [
        ("session.id", SESSION),
        ("prompt.id", PROMPT),
        ("event.sequence", sequence),
        ("user.id", SHORT_ID),
        ("terminal.type", "iTerm.app"),
    ]


def canary_body() -> dict[str, object]:
    """Four records that carry the sentinel in the keys the privacy rules drop."""
    activated = log_record(
        "skill_activated",
        _common(0)
        + [
            ("skill.name", SKILL),
            ("invocation_trigger", "user-slash"),
            ("skill.source", "projectSettings"),
        ],
        ts_iso="2026-11-26T10:00:00.000Z",
    )
    request = log_record(
        "api_request",
        _common(1)
        + [
            ("model", "claude-haiku-5-5"),
            ("cost_usd", 0.00022101),
            ("cost_usd_micros", 221),
            ("input_tokens", 4),
            ("output_tokens", 66),
            ("cache_read_tokens", 18431),
            ("cache_creation_tokens", 18667),
            ("request_id", "req-can-1"),
            ("skill.name", SKILL),
            ("tool_input", SENTINEL),
        ],
        ts_iso="2026-11-26T10:00:01.000Z",
    )
    tool = log_record(
        "tool_result",
        _common(2)
        + [
            ("tool_name", "Read"),
            ("tool_use_id", "T-can-read"),
            ("request_id", "req-can-1"),
            ("success", True),
            ("duration_ms", 12),
            ("tool_input", SENTINEL),
            ("command_args", SENTINEL),
        ],
        ts_iso="2026-11-26T10:00:02.000Z",
    )
    prompt = log_record(
        "user_prompt",
        _common(3) + [("prompt", SENTINEL), ("prompt_text", SENTINEL), ("prompt_length", 20)],
        ts_iso="2026-11-26T10:00:03.000Z",
    )
    resource = [
        ("service.name", "claude-code"),
        ("service.version", "2.1.332"),
        ("enduser.id", USER_REF),
    ]
    return dict(body_of(resource, T2_SCOPE, [activated, request, tool, prompt]))


def _envelope(envelope_id: str, event: str, **fields: object) -> dict[str, object]:
    """A spool envelope of the raw user `ur-1` that also carries the sentinel in four fields."""
    base: dict[str, object] = {
        "schema": 1,
        "envelope_id": envelope_id,
        "emitted_at": "2026-11-26T10:00:00.000Z",
        "agent": "claude-code",
        "event": event,
        "session_id": SESSION,
        "user_ref": USER_REF,
        "team": "team-a",
        "is_eval": False,
        "prompt": SENTINEL,
        "prompt_text": SENTINEL,
        "tool_input": SENTINEL,
        "command_args": SENTINEL,
    }
    return {**base, **fields}


def write_inputs(inputs: Path) -> None:
    """The spool file and `identity.json` an operator keeps outside the telemetry home."""
    spool = inputs / "spool"
    spool.mkdir(parents=True)
    lines = [
        _envelope("01HZX3K8Q1V5N7M2R4T6W8Y0AC1", "session.started"),
        _envelope(
            "01HZX3K8Q1V5N7M2R4T6W8Y0AC2",
            "skill.user_typed",
            skill=SKILL,
            prompt_id=PROMPT,
            expansion_type="slash_command",
        ),
    ]
    body = b"\n".join(json.dumps(line, separators=(",", ":")).encode() for line in lines) + b"\n"
    (spool / "hook.jsonl").write_bytes(body)
    identity = {"enabled": True, "user_ref": USER_REF, "team": "team-a"}
    (inputs / "identity.json").write_bytes(json.dumps(identity).encode())


def add_install_event(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT INTO ins_event (id, ts, kind, agent, plugin, skill, version, source_sha256,"
        " actor, delivered_at) VALUES ('ins-can-1', '2026-11-26T09:00:00.000Z', 'item_installed',"
        " 'claude-code', 'plug', 'plug:skill-a', NULL, NULL, 'user', NULL)"
    )
    conn.commit()
    assert not conn.in_transaction


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    """The raw inputs ingested through the decoder and the drain; the WAL is left unchecked."""
    inputs = tmp_path / "inputs"
    write_inputs(inputs)
    identity = read_install_identity(inputs)
    assert identity is not None
    home = tmp_path / "telemetry"
    conn = open_store(home / DB_NAME)
    try:
        conn.execute("PRAGMA wal_autocheckpoint=0")
        clock = StoreClock()
        store = make_store(conn, clock=clock)
        raw = json.dumps(canary_body(), separators=(",", ":")).encode()
        decoded = otlp.decode_logs(raw, otlp.JSON_TYPE, None, receive_ms=clock.now_ms())
        store.ingest(decoded, channel="otlp-logs")
        drained = drain_spool(inputs / "spool", home / STATE_FILE_NAME, store, clock=clock)
        ingest(store, t3_records())
        add_install_event(conn)
        yield Rig(home, inputs, conn, store, clock, identity, decoded, drained)
    finally:
        conn.close()


# --- the steps of the story ---------------------------------------------------------------------


def run_rollup(rig: Rig, now: str, *, full: bool = False) -> RollupSummary:
    return rollup(
        rig.conn,
        since=None,
        cfg=DeriveConfig(now=now),
        full=full,
        identity=rig.identity,
        pseudonym_key=PSEUDONYM_KEY,
    )


def add_late_batch(rig: Rig) -> None:
    """A session received after the first run: only its `received_at` selects it later."""
    rig.clock.set(LATE_STORE_NOW)
    ts = "2026-11-26T10:20:00.000Z"
    ingest(
        rig.store,
        [
            otel_event(
                "skill_activated",
                ts=ts,
                session=LATE_SESSION,
                prompt="P-LATE",
                skill="late-skill",
                invocation_trigger="user-slash",
            ),
            hook_event(
                "skill.user_typed",
                session=LATE_SESSION,
                ts=ts,
                prompt="P-LATE",
                skill="late-skill",
                envelope_id="env-late",
                expansion_type="slash_command",
            ),
        ],
    )


def refuse_late_session(conn: sqlite3.Connection) -> None:
    """A trigger that refuses the write of the late session (its text holds no needle)."""
    conn.execute(
        "CREATE TRIGGER refuse_late BEFORE INSERT ON tel_invocation"
        f" WHEN NEW.session_id = '{LATE_SESSION}'"
        f" BEGIN SELECT RAISE(ABORT, '{FAILURE_MARKER}'); END"
    )
    conn.commit()
    assert not conn.in_transaction


def allow_late_session(conn: sqlite3.Connection) -> None:
    conn.execute("DROP TRIGGER refuse_late")
    conn.commit()
    assert not conn.in_transaction


def failing_rollup(rig: Rig) -> None:
    """A run that fails while it builds the late session, the identity file in hand."""
    refuse_late_session(rig.conn)
    with pytest.raises(sqlite3.IntegrityError, match=FAILURE_MARKER):
        run_rollup(rig, FAIL_NOW)


def recover(rig: Rig) -> RollupSummary:
    """Lift the refusal and run the incremental rollup that finishes the late session."""
    allow_late_session(rig.conn)
    return run_rollup(rig, RECOVER_NOW)


def whole_story(rig: Rig) -> None:
    """Full rollup, late batch, a failed incremental run, then the incremental run that recovers."""
    assert run_rollup(rig, FIRST_NOW, full=True).sessions_built >= 2
    add_late_batch(rig)
    failing_rollup(rig)
    assert recover(rig).sessions_built >= 1


@pytest.fixture
def story(rig: Rig) -> Rig:
    whole_story(rig)
    return rig


# --- helpers of the checks ----------------------------------------------------------------------


def leaks(root: Path) -> list[Path]:
    """The files below `root` that hold the sentinel or a raw id."""
    return scan_tree(root, list(NEEDLES))


def tables_holding(conn: sqlite3.Connection, needle: str) -> list[str]:
    """The tables with a row whose text holds `needle` (a check on values, not on file bytes)."""
    names = [
        str(row[0])
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            " ORDER BY name"
        )
    ]
    return [
        name
        for name in names
        if any(needle in repr(tuple(row)) for row in conn.execute(f'SELECT * FROM "{name}"'))
    ]


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def loosen(rig: Rig) -> None:
    for path in rig.files:
        assert path.is_file(), path.name
        os.chmod(path, 0o666)
        assert mode_of(path) & 0o077, path.name  # the test has teeth: the files really are loose


def assert_tight(rig: Rig, step: str) -> None:
    for path in rig.files:
        assert path.is_file(), (step, path.name)
        assert mode_of(path) == FILE_MODE, (step, path.name)
    assert mode_of(rig.home) == HOME_MODE, step


# --- the routes and the scan are live -----------------------------------------------------------


def test_the_sentinel_and_the_raw_ids_really_enter_and_the_scan_sees_them_where_they_live(
    rig: Rig,
) -> None:
    assert rig.decoded.attrs_dropped > 0  # the decoder met denylisted keys and dropped them
    assert rig.drained.accepted == 2 and rig.drained.rejected == 0
    in_inputs = {path.name for path in leaks(rig.inputs)}
    assert in_inputs == {"hook.jsonl", "identity.json"}  # the raw ids are on disk, and found
    assert rig.wal.stat().st_size > 0  # the WAL holds the writes, so the scans below are not empty


def test_the_scan_finds_a_needle_planted_in_the_home(story: Rig) -> None:
    planted = story.home / "planted.log"
    planted.write_bytes(b"x" * 10 + SENTINEL.encode() + b"y" * 10)
    assert leaks(story.home) == [planted]


def test_the_pipeline_built_what_the_canary_covers(story: Rig) -> None:
    conn = story.conn
    skills = {str(row[0]) for row in conn.execute("SELECT DISTINCT skill_key FROM tel_invocation")}
    assert {SKILL, "late-skill"} <= skills
    tools = [str(row[0]) for row in conn.execute("SELECT tools_json FROM tel_invocation")]
    for text in tools:
        assert set(json.loads(text)) <= {"Read", "Bash"}  # tool names only, never an argument
    assert conn.execute("SELECT count(*) FROM tel_install_event").fetchone()[0] == 1
    assert conn.execute("SELECT count(*) FROM tel_measure_window").fetchone()[0] > 0
    runs = [str(row[0]) for row in conn.execute("SELECT status FROM tel_rollup_run ORDER BY id")]
    assert sorted(runs) == ["failed", "ok", "ok"]
    assert tables_holding(conn, SENTINEL) == []


# --- the home holds neither the sentinel nor a raw id ------------------------------------------


def test_db_wal_shm_and_state_files_are_clean_after_the_whole_story_with_an_unchecked_wal(
    story: Rig,
) -> None:
    assert story.wal.stat().st_size > 0
    assert (story.home / STATE_FILE_NAME).is_file()  # the state file is inside the scanned tree
    assert leaks(story.home) == []


def test_the_pseudonyms_of_both_raw_ids_are_present_so_the_scan_is_not_empty(story: Rig) -> None:
    found = {
        path.name
        for path in scan_tree(story.home, [pseudonymize(USER_REF, PSEUDONYM_KEY).encode()])
    }
    assert found <= {DB_NAME, f"{DB_NAME}-wal"}
    assert found
    other = scan_tree(story.home, [pseudonymize(SHORT_ID, PSEUDONYM_KEY).encode()])
    assert other


def test_a_failed_run_leaves_the_home_clean_before_and_after_the_recovery(rig: Rig) -> None:
    run_rollup(rig, FIRST_NOW, full=True)
    add_late_batch(rig)
    failing_rollup(rig)
    assert leaks(rig.home) == []  # the failed run is on disk, its trigger and marker included
    recover(rig)
    assert leaks(rig.home) == []


def test_prune_truncates_the_wal_and_the_home_stays_clean_open_and_closed(story: Rig) -> None:
    summary = prune(story.conn, now=PRUNE_NOW)
    assert summary.checkpointed
    assert summary.events_other > 0  # raw rows really went
    assert story.wal.stat().st_size == 0
    assert leaks(story.home) == []
    story.conn.close()
    assert story.db.stat().st_size > 0
    assert leaks(story.home) == []
    assert scan_tree(story.home, [pseudonymize(USER_REF, PSEUDONYM_KEY).encode()]) == [story.db]


def test_a_denylisted_key_in_a_stored_row_never_reaches_a_derived_table(story: Rig) -> None:
    """Defence in depth: the builder copies tool NAMES only, whatever a stored row carries."""
    conn = story.conn
    batch = conn.execute("SELECT id FROM tel_batch ORDER BY id LIMIT 1").fetchone()[0]
    stored = {"tool_name": "Write", "tool_input": SENTINEL, "command_args": SENTINEL}
    conn.execute(
        "INSERT INTO tel_event (id, dedupe_key, ts, received_at, batch_id, source, agent,"
        " event_name, session_id, prompt_id, tool_use_id, attrs_json)"
        " VALUES ('ev-stored', 't:tool_result:T-stored', '2026-11-26T10:00:04.000Z',"
        " '2026-11-26T10:00:04.000Z', ?, 'otel', 'claude-code', 'tool_result', ?, ?,"
        " 'T-stored', ?)",
        (batch, SESSION, PROMPT, json.dumps(stored, sort_keys=True)),
    )
    conn.commit()
    assert tables_holding(conn, SENTINEL) == ["tel_event"]  # the planted row, nowhere else yet
    run_rollup(story, "2026-11-26T10:50:00Z", full=True)
    row = conn.execute(
        "SELECT tools_json FROM tel_invocation WHERE session_id = ? AND skill_key = ?",
        (SESSION, SKILL),
    ).fetchone()
    assert json.loads(row["tools_json"]) == {"Read": 1, "Write": 1}  # the row was really counted
    assert tables_holding(conn, SENTINEL) == ["tel_event"]  # and none of its values was copied


# --- the modes ----------------------------------------------------------------------------------


def test_every_step_leaves_db_wal_and_shm_at_0600_and_the_home_at_0700(rig: Rig) -> None:
    assert_tight(rig, "ingest")
    steps: list[tuple[str, Callable[[], object]]] = [
        ("first-rollup", lambda: run_rollup(rig, FIRST_NOW, full=True)),
        ("late-ingest", lambda: add_late_batch(rig)),
        ("failed-rollup", lambda: failing_rollup(rig)),
        ("recovery", lambda: recover(rig)),
        ("prune", lambda: prune(rig.conn, now=PRUNE_NOW)),
    ]
    for name, step in steps:
        loosen(rig)
        step()
        assert_tight(rig, name)


# --- the error column ---------------------------------------------------------------------------


def test_the_error_column_is_the_class_name_after_a_forced_failure_with_an_identity(
    rig: Rig,
) -> None:
    run_rollup(rig, FIRST_NOW, full=True)
    add_late_batch(rig)
    failing_rollup(rig)
    rows = rig.conn.execute("SELECT * FROM tel_rollup_run WHERE status = 'failed'").fetchall()
    assert len(rows) == 1
    assert rows[0]["error"] == "IntegrityError"
    for run in rig.conn.execute("SELECT * FROM tel_rollup_run").fetchall():
        text = repr(tuple(run))
        for needle in (SENTINEL, USER_REF, SHORT_ID, rig.identity.user_ref, FAILURE_MARKER):
            assert needle not in text, needle


def test_the_error_column_never_carries_a_record_value_from_the_exception_message() -> None:
    with closing(open_db(":memory:")) as conn:
        store = make_store(conn)
        ingest(
            store,
            [
                otel_event(
                    "skill_activated",
                    ts="2026-11-26T10:00:00.000Z",
                    session="S-ERR",
                    prompt="P-ERR",
                    skill=SKILL,
                    invocation_trigger="user-slash",
                )
            ],
        )
        conn.execute(
            "CREATE TRIGGER refuse BEFORE INSERT ON tel_invocation"
            f" BEGIN SELECT RAISE(ABORT, 'payload {SENTINEL} of {USER_REF}'); END"
        )
        conn.commit()
        with pytest.raises(sqlite3.IntegrityError, match=SENTINEL):  # the message carries the value
            rollup(conn, since=None, cfg=DeriveConfig(now=FIRST_NOW), full=True)
        rows = conn.execute("SELECT * FROM tel_rollup_run").fetchall()
        assert [(row["status"], row["error"]) for row in rows] == [("failed", "IntegrityError")]
        assert SENTINEL not in repr(tuple(rows[0]))
        assert USER_REF not in repr(tuple(rows[0]))


# --- what is printed ----------------------------------------------------------------------------


def test_render_text_of_a_skill_with_control_characters_prints_none_of_them() -> None:
    with closing(open_db(":memory:")) as conn:
        store = make_store(conn)
        ts = "2026-11-26T10:00:00.000Z"
        ingest(
            store,
            [
                otel_event(
                    "skill_activated",
                    ts=ts,
                    session="S-CTRL",
                    prompt="P-CTRL",
                    skill=HOSTILE_SKILL,
                    invocation_trigger="user-slash",
                ),
                hook_event(
                    "skill.user_typed",
                    session="S-CTRL",
                    ts=ts,
                    prompt="P-CTRL",
                    skill=HOSTILE_SKILL,
                    envelope_id="env-ctrl",
                    expansion_type="slash_command",
                ),
            ],
        )
        rollup(conn, since=None, cfg=DeriveConfig(now=FIRST_NOW), full=True)
        measures = get_measures(conn, HOSTILE_SKILL)
    assert measures is not None, (
        "the hostile name must reach a stored window for the check to count"
    )
    text = render_text(measures)
    raw = [c for c in text if c != "\n" and (ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F)]
    assert raw == []
    assert text.count("\n") == 11  # twelve lines: the line break inside the name did not add one
    assert r"al\x1b[31mpha\x07\r\nforged" in text

"""S05 pipeline M3, unit U12 (plan step 12): hook spool to dashboard, every step at command level.

`support.write_scenario` has the SHIPPED emitter spool a fixed story of use; then, through the
unregistered `pipeline_app` and `dash_app`: `ingest --spool`, `rollup`, `measures`, `leaders`,
`doctor` and `dash build`. Every step exits 0 and every count is not zero (rows in `tel_event`,
`tel_invocation` and `tel_measure_window`; the site holds the index, the health page, the marker and
one page per ranked skill). The late-data test runs the same spool in two parts through the
incremental rollup and compares it with one `rollup --full` over a second home. The slow test
replaces the in-process emitter by the installed `yakiire-hook` program, one process per event.
Sockets are forbidden and no value is special-cased on the input: every expectation is read from
the database or from the output of another command.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from typing import Any, Final

import pytest

from tests.telemetry.pipeline import cli_db_support as dbs
from tests.telemetry.pipeline import cli_support as cs
from tests.telemetry.pipeline import flow_support as fs
from tests.telemetry.pipeline import support
from yakiire.core.config import db_path
from yakiire.dash.names import HEALTH_FILE, INDEX_FILE, MARKER_NAME, page_name
from yakiire.dash.read import LEADER_KEYS
from yakiire.telemetry.store import open_store

EXIT_OK: Final[int] = 0
EXIT_FAILED: Final[int] = 1
COUNTED_TABLES: Final[tuple[str, ...]] = ("tel_event", "tel_invocation", "tel_measure_window")
EVAL_SKILL: Final[str] = "evalonly"
LEADERS_LIMIT: Final[str] = "200"
#: Of the 5 parts in 5, the first 3 are ingested before the first rollup of the late-data test.
EARLY_PARTS: Final[int] = 3
ALL_PARTS: Final[int] = 5
FAR_FUTURE: Final[str] = "2999-01-01T00:00:00.000Z"


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.isolate(tmp_path, monkeypatch)
    cs.forbid_sockets(monkeypatch)
    for name in [name for name in os.environ if name.startswith("OTEL_LOG_")]:
        monkeypatch.delenv(name)


def _ranked_skills(home: Path) -> list[str]:
    """The skills of the five owner rankings (the dashboard lists the same ones)."""
    keys: set[str] = set()
    for by in LEADER_KEYS:
        args = ("leaders", "--by", by, "--limit", LEADERS_LIMIT, "--home", str(home))
        result = cs.run(*args, "--json")
        assert (result.exit_code, result.stderr) == (EXIT_OK, "")
        keys.update(str(row["skill_key"]) for row in json.loads(result.stdout)["rows"])
    return sorted(keys)


def _site_files(out: Path) -> set[str]:
    return {path.relative_to(out).as_posix() for path in out.rglob("*") if path.is_file()}


def _ok(home: Path, *args: str) -> dict[str, Any]:
    """Run one command of `pipeline_app` with `--json` over `home`; its exit code must be 0."""
    result = cs.run(*args, "--home", str(home), "--json")
    assert (result.exit_code, result.stderr) == (EXIT_OK, "")
    document: dict[str, Any] = json.loads(result.stdout)
    return document


# --- the whole flow ------------------------------------------------------------------------------


def test_every_step_exits_zero_and_every_count_is_not_zero(tmp_path: Path) -> None:
    flow = fs.run_flow(tmp_path)
    assert flow.emitted > 0
    assert fs.failed_steps(flow.steps) == []
    assert [step.name for step in flow.steps] == [
        "token",
        "ingest-spool",
        "rollup",
        "measures",
        "leaders",
        "doctor",
        "dash-build",
    ]
    for table in COUNTED_TABLES:
        assert dbs.count(flow.home, table) > 0, table
    ingest = flow.step("ingest-spool").document()
    assert ingest["accepted"] > 0 and ingest["rejected"] == 0
    rollup = flow.step("rollup").document()
    assert rollup["sessions_built"] > 0 and rollup["windows"] > 0
    measures = flow.step("measures").document()
    assert (measures["skill_key"], measures["invocations"] > 0) == (fs.SKILL, True)
    leaders = flow.step("leaders").document()
    assert leaders["rows"] and leaders["window_end"] is not None
    assert flow.step("doctor").document()["ok"] is True


def test_the_site_holds_the_index_the_health_page_the_marker_and_a_page_per_ranked_skill(
    tmp_path: Path,
) -> None:
    flow = fs.run_flow(tmp_path)
    ranked = _ranked_skills(flow.home)
    assert fs.SKILL in ranked
    expected = {INDEX_FILE, HEALTH_FILE, MARKER_NAME, *(page_name(key) for key in ranked)}
    assert _site_files(flow.out) == expected
    marker = json.loads((flow.out / MARKER_NAME).read_text(encoding="utf-8"))
    assert set(marker["files"]) == expected - {MARKER_NAME}


def test_a_second_run_of_every_step_changes_nothing(tmp_path: Path) -> None:
    flow = fs.run_flow(tmp_path)
    events = dbs.count(flow.home, "tel_event")
    rows = dbs.invocations(flow.home)
    again = fs.run_steps(flow.home, flow.out, make_token=False)
    assert fs.failed_steps(again) == []
    second = {step.name: step for step in again}["ingest-spool"].document()
    assert second["accepted"] == 0
    assert dbs.count(flow.home, "tel_event") == events
    assert dbs.invocations(flow.home) == rows


def test_eval_traffic_reaches_no_measure_and_no_page(tmp_path: Path) -> None:
    flow = fs.run_flow(tmp_path)
    assert dbs.rows(flow.home, "SELECT count(*) FROM tel_invocation WHERE is_eval = 1")[0][0] > 0
    assert EVAL_SKILL not in _ranked_skills(flow.home)
    assert _ok(flow.home, "measures", EVAL_SKILL)["invocations"] == 0
    pages = [path.read_text(encoding="utf-8") for path in flow.out.rglob("*.html")]
    assert pages and not any(EVAL_SKILL in page for page in pages)


def test_doctor_fails_when_the_newest_rollup_failed(tmp_path: Path) -> None:
    flow = fs.run_flow(tmp_path)
    assert flow.step("doctor").document()["ok"] is True
    with closing(open_store(db_path(flow.home))) as conn:
        conn.execute(
            "INSERT INTO tel_rollup_run (id, started_at, finished_at, from_ts, to_ts,"
            " sessions_built, status, error) VALUES ('run-failed', ?, ?, ?, ?, 0, 'failed', 'x')",
            (FAR_FUTURE,) * 4,
        )
        conn.commit()
    result = cs.run("doctor", "--home", str(flow.home), "--json")
    assert result.exit_code == EXIT_FAILED
    document = json.loads(result.stdout)
    statuses = {check["id"]: check["status"] for check in document["checks"]}
    assert (document["ok"], statuses["last_rollup"]) == (False, "fail")


# --- late data: the incremental rollup against one full rollup -----------------------------------


def _scenario_home(root: Path) -> Path:
    root.mkdir()
    home = support.make_home(root)
    support.write_scenario(home, support.FixedClock())
    return home


def _seeded_home(root: Path, identity: bytes) -> Path:
    root.mkdir()
    home = support.make_home(root)
    fs.seed_home(home, identity)
    return home


def test_an_incremental_rollup_after_late_data_equals_a_full_rollup(tmp_path: Path) -> None:
    source = _scenario_home(tmp_path / "source")
    identity = (source / "telemetry" / "identity.json").read_bytes()
    files = fs.spool_files(source)
    total = sum(len(lines) for lines in files.values())
    head, tail = fs.split_lines(files, total * EARLY_PARTS // ALL_PARTS)
    assert head and tail
    late = _seeded_home(tmp_path / "late", identity)
    fs.put_spool(late, head)
    assert _ok(late, "ingest", "--spool")["accepted"] > 0
    assert _ok(late, "rollup")["sessions_built"] > 0
    before = dbs.invocations(late)
    assert before
    fs.wait_for_next_millisecond()
    fs.put_spool(late, tail, append=True)
    assert _ok(late, "ingest", "--spool")["accepted"] > 0
    assert _ok(late, "rollup")["sessions_built"] > 0
    full = _seeded_home(tmp_path / "full", identity)
    fs.put_spool(full, files)
    assert _ok(full, "ingest", "--spool")["accepted"] > 0
    assert _ok(full, "rollup", "--full")["sessions_built"] > 0
    assert dbs.invocations(late) != before  # the late part changed the answer
    assert dbs.invocations(late) == dbs.invocations(full)


# --- the same flow with the real emitter process -------------------------------------------------


def _emitter_events() -> list[dict[str, Any]]:
    return [
        support.chosen("alpha", "toolu_s0"),
        support.loaded("alpha", "toolu_s0"),
        support.chosen("beta", "toolu_s1"),
        support.loaded("beta", "toolu_s1"),
        support.typed("alpha", "p-s0"),
        support.chosen("alpha", "toolu_s2"),
        support.loaded("alpha", "toolu_s2"),
        support.load_failed("beta", "toolu_s3"),
    ]


@pytest.mark.slow
def test_the_installed_emitter_process_feeds_the_whole_flow(tmp_path: Path) -> None:
    emitter = Path(sys.executable).parent / "yakiire-hook"
    assert emitter.is_file(), f"{emitter} is not installed; run `uv sync`"
    home = support.make_home(tmp_path)
    support.set_user(home, support.USER_ONE)
    environ = {"YAKIIRE_HOME": str(home), "PATH": os.environ.get("PATH", "")}
    for payload in _emitter_events():
        done = subprocess.run(
            [str(emitter), "--agent", "claude-code"],
            input=json.dumps(payload).encode(),
            capture_output=True,
            env=environ,
            check=False,
        )
        assert (done.returncode, done.stdout, done.stderr) == (EXIT_OK, b"", b"")
    assert support.spool_lines(home)
    steps = fs.run_steps(home, tmp_path / "site")
    assert fs.failed_steps(steps) == []
    for table in COUNTED_TABLES:
        assert dbs.count(home, table) > 0, table
    pages = {path.name for path in (tmp_path / "site" / "skills").glob("*.html")}
    assert page_name(fs.SKILL).rsplit("/", 1)[1] in pages

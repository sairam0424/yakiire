"""`lint check --record`: one run into the `cat_lint_*` tables (S01 4.3, D-S01-16).

The tables are the ones `core/store_schema.sql` already holds; the store writes one run row, one
row per result and one per finding, in one transaction, with a ULID key for each, after the exit
code is known (it is a column). The tests read the rows back from `open_db(":memory:")`. Every
column of the first rows is checked against a report made by hand whose counts are all different
primes, so a column written with another's value shows. The text of the rows (the cut at 80
characters and the redaction) is in `test_store_text.py`.
"""

import inspect
import sqlite3
from pathlib import Path

import pytest

from tests.core.lint.helpers import GOOD_SKILL, write_files
from tests.core.lint.store_helpers import (
    FINISHED,
    SHA_A,
    SHA_B,
    STARTED,
    counts,
    lint_report,
    new_db,
    record,
    rows,
    rule_finding,
    skill_result,
    stage_report,
    summary,
)
from tests.support.trees import copy_fixture
from yakiire.core.clock import FixedClock
from yakiire.core.config import db_path
from yakiire.core.db import ensure_schema, open_db
from yakiire.core.ids import is_ulid
from yakiire.core.lint.engine import MANIFEST_PATH, lint_paths
from yakiire.core.lint.models import Coverage, LintContext
from yakiire.core.lint.store import RecordError, latest_result_for_hash, record_report
from yakiire.core.skillfmt.constants import RULESET_VERSION, Severity, Tier
from yakiire.core.skillfmt.errors import YakiireLintError

CLOCK_MS = 1_795_000_000_000
NOTHING = {"cat_lint_run": 0, "cat_lint_skill_result": 0, "cat_lint_finding": 0}


@pytest.fixture(autouse=True)
def _work_in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Discovery shows paths relative to the working folder."""
    monkeypatch.chdir(tmp_path)


# --- the run row ---------------------------------------------------------------------------------


def test_the_run_row_holds_what_the_report_and_the_call_say() -> None:
    conn = new_db()
    results = (
        skill_result("skills/a", summary_=summary(gate="fail")),
        skill_result("skills/b", summary_=summary(gate="pass")),
        skill_result("skills/c", summary_=summary(gate="fail")),
    )
    run_id = record(conn, lint_report(*results), exit_code=3)
    (row,) = rows(conn, "cat_lint_run")
    assert dict(row) == {
        "id": run_id,
        "started_at": STARTED,
        "finished_at": FINISHED,
        "ruleset_version": RULESET_VERSION,
        "tier": "core",
        "targets_json": '["claude-code","agent-skills"]',
        "claude_version": "2.1.337",
        "coverage": "partial",
        "skills_total": 3,
        "skills_gate_failed": 2,
        "exit_code": 3,
    }
    assert is_ulid(run_id)


@pytest.mark.parametrize("tier", ["domain", "core", "always-on"])
def test_each_tier_of_the_check_constraint_is_recorded(tier: Tier) -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(), tier=tier))
    assert rows(conn, "cat_lint_run")[0]["tier"] == tier


@pytest.mark.parametrize("coverage", ["complete", "partial"])
def test_each_coverage_of_the_check_constraint_is_recorded(coverage: Coverage) -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(), coverage=coverage))
    assert rows(conn, "cat_lint_run")[0]["coverage"] == coverage


def test_the_targets_are_kept_in_the_order_given_as_compact_json() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(), targets=("codex", "gemini", "claude-ai")))
    assert rows(conn, "cat_lint_run")[0]["targets_json"] == '["codex","gemini","claude-ai"]'


def test_a_report_with_no_claude_version_stores_null() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(), claude_version=None))
    assert rows(conn, "cat_lint_run")[0]["claude_version"] is None


@pytest.mark.parametrize("code", [0, 1, 2, 3])
def test_the_exit_code_is_stored_as_given(code: int) -> None:
    conn = new_db()
    record(conn, lint_report(skill_result()), exit_code=code)
    assert rows(conn, "cat_lint_run")[0]["exit_code"] == code


def test_a_report_with_no_skills_is_a_run_with_no_results() -> None:
    conn = new_db()
    record(conn, lint_report())
    (row,) = rows(conn, "cat_lint_run")
    assert (row["skills_total"], row["skills_gate_failed"]) == (0, 0)
    assert counts(conn) == {"cat_lint_run": 1, "cat_lint_skill_result": 0, "cat_lint_finding": 0}


def test_the_exit_code_and_both_stamps_can_only_be_given_by_name() -> None:
    parameters = inspect.signature(record_report).parameters
    for name in ("exit_code", "started_at", "finished_at"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert list(parameters)[:3] == ["conn", "report", "ctx"]


# --- the result rows -----------------------------------------------------------------------------


def test_a_result_row_holds_every_count_of_its_summary_and_its_stages() -> None:
    conn = new_db()
    run_id = record(conn, lint_report(skill_result("skills/demo", stages=stage_report())))
    (row,) = rows(conn, "cat_lint_skill_result")
    assert dict(row) == {
        "id": row["id"],
        "run_id": run_id,
        "scope": "skill",
        "skill_path": "skills/demo",
        "skill_name": "demo",
        "skill_sha256": SHA_A,
        "gate": "fail",
        "errors": 2,
        "warnings": 3,
        "infos": 5,
        "blocking": 7,
        "suppressed": 11,
        "rules_applicable": 13,
        "rules_passed": 17,
        "nonblocking_applicable": 19,
        "nonblocking_passed": 23,
        "stage1_tokens": 29,
        "stage2_file_lines": 37,
        "stage2_body_tokens": 47,
        "stage3_files": 3,
        "stage3_bytes": 173,
    }
    assert is_ulid(row["id"])


def test_stage_one_is_recorded_by_the_tokens_that_load_not_the_tokens_of_the_text() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(stages=stage_report(tokens=31, effective=0))))
    assert rows(conn, "cat_lint_skill_result")[0]["stage1_tokens"] == 0


def test_a_passing_plugin_result_is_recorded_as_such() -> None:
    conn = new_db()
    plugin = skill_result(
        "plugins/p", scope="plugin", name=None, sha=SHA_B, summary_=summary(gate="pass")
    )
    record(conn, lint_report(plugin))
    (row,) = rows(conn, "cat_lint_skill_result")
    assert (row["scope"], row["skill_name"], row["skill_sha256"], row["gate"]) == (
        "plugin",
        None,
        SHA_B,
        "pass",
    )


def test_a_result_with_no_stages_has_null_stage_columns() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(stages=None)))
    (row,) = rows(conn, "cat_lint_skill_result")
    stage_columns = (
        "stage1_tokens",
        "stage2_file_lines",
        "stage2_body_tokens",
        "stage3_files",
        "stage3_bytes",
    )
    assert [row[name] for name in stage_columns] == [None] * 5


def test_a_result_with_no_stage_one_has_only_that_column_null() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(stages=stage_report(with_stage1=False))))
    (row,) = rows(conn, "cat_lint_skill_result")
    assert row["stage1_tokens"] is None
    assert (row["stage2_file_lines"], row["stage2_body_tokens"]) == (37, 47)
    assert (row["stage3_files"], row["stage3_bytes"]) == (3, 173)


def test_a_result_with_no_stage_two_has_only_those_columns_null() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(stages=stage_report(with_stage2=False))))
    (row,) = rows(conn, "cat_lint_skill_result")
    assert row["stage1_tokens"] == 29
    assert (row["stage2_file_lines"], row["stage2_body_tokens"]) == (None, None)
    assert (row["stage3_files"], row["stage3_bytes"]) == (3, 173)


def test_a_result_with_no_name_and_no_hash_stores_nulls() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(name=None, sha=None)))
    (row,) = rows(conn, "cat_lint_skill_result")
    assert (row["skill_name"], row["skill_sha256"]) == (None, None)


def test_results_are_written_in_the_order_of_the_report() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result("skills/z"), skill_result("skills/a")))
    paths = [row["skill_path"] for row in rows(conn, "cat_lint_skill_result")]
    assert paths == ["skills/z", "skills/a"]


def test_the_same_path_may_be_recorded_in_two_runs() -> None:
    conn = new_db()
    first = record(conn, lint_report(skill_result("skills/a")))
    second = record(conn, lint_report(skill_result("skills/a")))
    owners = [row["run_id"] for row in rows(conn, "cat_lint_skill_result")]
    assert owners == [first, second]


# --- the finding rows ----------------------------------------------------------------------------


def test_a_finding_row_holds_every_field_of_the_finding() -> None:
    conn = new_db()
    shown = rule_finding(
        "SK-WF-001",
        "warn",
        message="step 1: no soft-verify cue",
        file="skills/demo/SKILL.md",
        line=8,
        col=2,
        hint="add a cue",
        data={"b": 2, "a": ["x", 1]},
        blocking=True,
    )
    record(conn, lint_report(skill_result(findings=[shown])))
    (result,) = rows(conn, "cat_lint_skill_result")
    (row,) = rows(conn, "cat_lint_finding")
    assert dict(row) == {
        "id": row["id"],
        "result_id": result["id"],
        "rule_id": "SK-WF-001",
        "severity": "warn",
        "blocking": 1,
        "suppressed": 0,
        "source": "yakiire",
        "file": "skills/demo/SKILL.md",
        "line": 8,
        "col": 2,
        "message": "step 1: no soft-verify cue",
        "hint": "add a cue",
        "data_json": '{"a":["x",1],"b":2}',
    }
    assert is_ulid(row["id"])


@pytest.mark.parametrize("severity", ["error", "warn", "info"])
def test_each_severity_of_the_check_constraint_is_recorded(severity: Severity) -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(findings=[rule_finding(severity=severity)])))
    assert rows(conn, "cat_lint_finding")[0]["severity"] == severity


def test_a_suppressed_finding_is_recorded_as_suppressed_and_not_blocking() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(findings=[rule_finding(suppressed=True)])))
    (row,) = rows(conn, "cat_lint_finding")
    assert (row["suppressed"], row["blocking"]) == (1, 0)


def test_a_finding_of_the_claude_validate_adapter_keeps_its_source() -> None:
    conn = new_db()
    shown = rule_finding("SK-EXT-001", source="claude-plugin-validate")
    record(conn, lint_report(skill_result(findings=[shown])))
    assert rows(conn, "cat_lint_finding")[0]["source"] == "claude-plugin-validate"


def test_a_finding_with_no_hint_and_no_data_stores_null_and_an_empty_object() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(findings=[rule_finding(hint=None, data={})])))
    (row,) = rows(conn, "cat_lint_finding")
    assert row["hint"] is None
    assert row["data_json"] == "{}"


def test_findings_are_written_in_the_order_of_their_result_and_belong_to_it() -> None:
    conn = new_db()
    first = skill_result("skills/a", findings=[rule_finding(line=1), rule_finding(line=2)])
    second = skill_result("skills/b", findings=[rule_finding(line=3)])
    record(conn, lint_report(first, second))
    owners = {row["skill_path"]: row["id"] for row in rows(conn, "cat_lint_skill_result")}
    found = [(row["result_id"], row["line"]) for row in rows(conn, "cat_lint_finding")]
    assert found == [(owners["skills/a"], 1), (owners["skills/a"], 2), (owners["skills/b"], 3)]


# --- the keys ------------------------------------------------------------------------------------


def test_the_keys_sort_in_the_order_the_rows_were_made() -> None:
    conn = new_db()
    first = skill_result("skills/a", findings=[rule_finding(line=1), rule_finding(line=2)])
    second = skill_result("skills/b", findings=[rule_finding(line=3)])
    run_id = record(conn, lint_report(first, second))
    keys = [
        *((row["id"], "run") for row in rows(conn, "cat_lint_run")),
        *((row["id"], row["skill_path"]) for row in rows(conn, "cat_lint_skill_result")),
        *((row["id"], f"finding {row['line']}") for row in rows(conn, "cat_lint_finding")),
    ]
    made = [label for _, label in sorted(keys)]
    assert made == ["run", "skills/a", "finding 1", "finding 2", "skills/b", "finding 3"]
    assert sorted(keys)[0][0] == run_id
    assert len({key for key, _ in keys}) == len(keys)


def test_a_later_run_has_a_greater_key_than_every_key_of_an_earlier_one() -> None:
    conn = new_db()
    shown = skill_result(findings=[rule_finding(), rule_finding()])
    first = record(conn, lint_report(shown))
    second = record(conn, lint_report(shown))
    earlier = [row["id"] for row in rows(conn, "cat_lint_skill_result")[:1]]
    earlier += [row["id"] for row in rows(conn, "cat_lint_finding")[:2]]
    assert second > first
    assert all(second > key for key in earlier)


def test_the_run_id_the_call_returns_is_the_one_of_the_row() -> None:
    conn = new_db()
    run_id = record(conn, lint_report(skill_result()))
    assert [row["id"] for row in rows(conn, "cat_lint_run")] == [run_id]


# --- when the write fails ------------------------------------------------------------------------


def test_a_failure_halfway_writes_nothing_and_leaves_the_connection_usable() -> None:
    conn = new_db()
    good = skill_result("skills/a", findings=[rule_finding()])
    rogue = skill_result("skills/b", findings=[rule_finding(), rule_finding(source="rogue")])
    with pytest.raises(RecordError):
        record(conn, lint_report(good, rogue))
    assert counts(conn) == NOTHING
    assert not conn.in_transaction
    record(conn, lint_report(good))
    assert counts(conn) == {"cat_lint_run": 1, "cat_lint_skill_result": 1, "cat_lint_finding": 1}


def test_a_source_the_table_does_not_allow_is_refused_with_the_constraint_named() -> None:
    conn = new_db()
    with pytest.raises(RecordError) as raised:
        record(conn, lint_report(skill_result(findings=[rule_finding(source="rogue")])))
    assert str(raised.value) == f"cannot record the run: {raised.value.__cause__}"
    assert "CHECK constraint failed" in str(raised.value)
    assert isinstance(raised.value.__cause__, sqlite3.IntegrityError)


def test_two_results_with_one_path_in_one_run_are_refused_and_nothing_is_written() -> None:
    conn = new_db()
    twice = lint_report(skill_result("skills/a"), skill_result("skills/a", sha=SHA_B))
    with pytest.raises(RecordError) as raised:
        record(conn, twice)
    assert "UNIQUE constraint failed" in str(raised.value)
    assert counts(conn) == NOTHING


def test_a_database_that_cannot_be_written_is_a_record_error() -> None:
    conn = new_db()
    conn.execute("PRAGMA query_only = ON")
    with pytest.raises(RecordError) as raised:
        record(conn, lint_report(skill_result()))
    assert "readonly" in str(raised.value)
    assert isinstance(raised.value.__cause__, sqlite3.OperationalError)
    assert not conn.in_transaction


def test_a_record_error_is_a_lint_error_that_ends_the_command_with_exit_code_two() -> None:
    assert issubclass(RecordError, YakiireLintError)
    assert RecordError.exit_code == 2
    assert not issubclass(RecordError, sqlite3.Error)


# --- the time stamps -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "stamp",
    [
        "2026-11-26T10:00:00Z",
        "2026-11-26T10:00:00.6Z",
        "2026-11-26T10:00:00.600Z",
        "2026-11-26T10:00:00.123456789Z",
    ],
)
def test_a_utc_stamp_with_or_without_a_fraction_is_accepted(stamp: str) -> None:
    conn = new_db()
    record(conn, lint_report(skill_result()), started_at=stamp, finished_at=stamp)
    (row,) = rows(conn, "cat_lint_run")
    assert (row["started_at"], row["finished_at"]) == (stamp, stamp)


@pytest.mark.parametrize(
    "stamp",
    [
        "",
        "2026-11-26",
        "2026-11-26T10:00:00",
        "2026-11-26T10:00:00+00:00",
        "2026-11-26 10:00:00Z",
        " 2026-11-26T10:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "not a time",
    ],
)
@pytest.mark.parametrize("which", ["started_at", "finished_at"])
def test_a_stamp_that_is_not_utc_with_a_z_is_refused_before_anything_is_written(
    stamp: str, which: str
) -> None:
    conn = new_db()
    started = stamp if which == "started_at" else STARTED
    finished = stamp if which == "finished_at" else FINISHED
    with pytest.raises(ValueError, match="UTC|impossible"):
        record(conn, lint_report(skill_result()), started_at=started, finished_at=finished)
    assert counts(conn) == NOTHING


# --- the latest result of a content hash --------------------------------------------------------


def test_no_result_for_a_hash_that_was_never_recorded() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result(sha=SHA_A)))
    assert latest_result_for_hash(conn, SHA_B) is None
    assert latest_result_for_hash(new_db(), SHA_A) is None


def test_the_latest_result_of_a_hash_is_the_one_of_the_latest_run() -> None:
    conn = new_db()
    record(conn, lint_report(skill_result("skills/a", sha=SHA_A, summary_=summary(errors=100))))
    record(conn, lint_report(skill_result("skills/a", sha=SHA_B)))
    newest = record(conn, lint_report(skill_result("skills/moved", sha=SHA_A)))
    row = latest_result_for_hash(conn, SHA_A)
    assert row is not None
    assert (row["run_id"], row["skill_path"], row["errors"]) == (newest, "skills/moved", 2)
    assert row["gate"] == "fail"


def test_a_skill_result_is_preferred_to_a_plugin_result_of_the_same_run_and_hash() -> None:
    conn = new_db()
    plugin = skill_result("plugins/p", scope="plugin", sha=SHA_A, name=None)
    skill = skill_result("skills/s", scope="skill", sha=SHA_A)
    record(conn, lint_report(skill, plugin))
    row = latest_result_for_hash(conn, SHA_A)
    assert row is not None
    assert (row["scope"], row["skill_path"]) == ("skill", "skills/s")


def test_of_two_skills_with_one_hash_in_one_run_the_later_written_is_returned() -> None:
    conn = new_db()
    record(
        conn, lint_report(skill_result("skills/a", sha=SHA_A), skill_result("skills/b", sha=SHA_A))
    )
    row = latest_result_for_hash(conn, SHA_A)
    assert row is not None
    assert row["skill_path"] == "skills/b"


# --- a real run ----------------------------------------------------------------------------------


def _real_context(tmp_path: Path) -> LintContext:
    return LintContext(clock=FixedClock(CLOCK_MS), cwd=tmp_path)


def test_a_real_run_is_recorded_with_the_numbers_of_its_report(tmp_path: Path) -> None:
    root = copy_fixture("skills/plug-skill", tmp_path / "plug-skill")
    ctx = _real_context(tmp_path)
    report = lint_paths([root], ctx)
    conn = new_db()
    run_id = record_report(conn, report, ctx, exit_code=0, started_at=STARTED, finished_at=FINISHED)
    (shown,) = report.skills
    (result,) = rows(conn, "cat_lint_skill_result")
    assert result["run_id"] == run_id
    assert (result["skill_path"], result["skill_name"], result["skill_sha256"]) == (
        "plug-skill",
        "plug-skill",
        shown.skill_sha256,
    )
    assert (result["errors"], result["warnings"], result["infos"]) == (0, 3, 0)
    assert (result["blocking"], result["gate"]) == (0, "pass")
    assert (result["rules_applicable"], result["rules_passed"]) == (44, 41)
    assert (result["nonblocking_applicable"], result["nonblocking_passed"]) == (26, 23)
    assert (result["stage1_tokens"], result["stage2_file_lines"]) == (33, 8)
    assert (result["stage2_body_tokens"], result["stage3_files"], result["stage3_bytes"]) == (
        27,
        0,
        0,
    )
    found = rows(conn, "cat_lint_finding", order="line, rule_id")
    assert [(row["rule_id"], row["line"], row["col"]) for row in found] == [
        ("SK-WF-003", 1, 1),
        ("SK-WF-001", 8, 1),
        ("SK-WF-002", 8, 1),
    ]
    assert {row["file"] for row in found} == {"plug-skill/SKILL.md"}
    assert [row["message"] for row in found] == [item.message for item in shown.findings]


def test_a_folder_that_is_a_skill_and_a_plugin_root_is_recorded_as_both(tmp_path: Path) -> None:
    root = write_files(
        tmp_path / "demo", {"SKILL.md": GOOD_SKILL, MANIFEST_PATH: '{"name": "demo"}'}
    )
    ctx = _real_context(tmp_path)
    report = lint_paths([root], ctx)
    assert [(item.path, item.scope) for item in report.skills] == [
        ("demo", "plugin"),
        ("demo", "skill"),
    ]
    conn = new_db()
    record(conn, report, ctx=ctx)
    stored = {row["scope"]: row["skill_path"] for row in rows(conn, "cat_lint_skill_result")}
    assert stored == {"skill": "demo", "plugin": f"demo/{MANIFEST_PATH}"}


def test_the_record_survives_closing_and_opening_the_database_file(tmp_path: Path) -> None:
    path = db_path(tmp_path / "home")
    conn = open_db(path)
    run_id = record(conn, lint_report(skill_result(findings=[rule_finding()])))
    conn.close()
    again = open_db(path)
    assert [row["id"] for row in rows(again, "cat_lint_run")] == [run_id]
    assert counts(again) == {"cat_lint_run": 1, "cat_lint_skill_result": 1, "cat_lint_finding": 1}


def test_a_plugin_result_that_shares_no_path_with_a_skill_keeps_its_own_path() -> None:
    conn = new_db()
    plugin = skill_result("plugins/p", scope="plugin", name=None, sha=SHA_B)
    record(conn, lint_report(plugin, skill_result("plugins/p/skills/s", sha=SHA_A)))
    stored = {row["scope"]: row["skill_path"] for row in rows(conn, "cat_lint_skill_result")}
    assert stored == {"plugin": "plugins/p", "skill": "plugins/p/skills/s"}


def test_the_working_folder_as_skill_and_plugin_stores_the_plugin_under_its_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_files(
        tmp_path / "demo", {"SKILL.md": GOOD_SKILL, MANIFEST_PATH: '{"name": "demo"}'}
    )
    monkeypatch.chdir(root)
    ctx = _real_context(root)
    report = lint_paths([Path(".")], ctx)
    assert {(item.path, item.scope) for item in report.skills} == {
        (".", "plugin"),
        (".", "skill"),
    }
    conn = new_db()
    record(conn, report, ctx=ctx)
    stored = {row["scope"]: row["skill_path"] for row in rows(conn, "cat_lint_skill_result")}
    assert stored == {"skill": ".", "plugin": MANIFEST_PATH}


def test_the_write_is_one_transaction_even_on_a_connection_that_commits_by_itself() -> None:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.row_factory = sqlite3.Row
    ensure_schema(conn)
    rogue = skill_result("skills/b", findings=[rule_finding(source="rogue")])
    with pytest.raises(RecordError):
        record(conn, lint_report(skill_result("skills/a", findings=[rule_finding()]), rogue))
    assert counts(conn) == NOTHING
    assert not conn.in_transaction


def test_a_transaction_the_caller_left_open_is_refused_and_left_alone() -> None:
    conn = new_db()
    conn.execute("BEGIN")
    with pytest.raises(RecordError) as raised:
        record(conn, lint_report(skill_result()))
    assert "within a transaction" in str(raised.value)
    assert conn.in_transaction
    assert counts(conn) == NOTHING
    conn.rollback()


def test_the_latest_result_is_a_row_even_on_a_connection_that_returns_tuples() -> None:
    conn = sqlite3.connect(":memory:")
    ensure_schema(conn)
    record(conn, lint_report(skill_result(sha=SHA_A)))
    row = latest_result_for_hash(conn, SHA_A)
    assert isinstance(row, sqlite3.Row)
    assert (row["gate"], row["skill_path"]) == ("fail", "skills/demo")


def test_the_key_decides_between_two_results_of_one_run_and_one_hash_not_the_row_order() -> None:
    conn = new_db()
    record(
        conn, lint_report(skill_result("skills/a", sha=SHA_A), skill_result("skills/b", sha=SHA_A))
    )
    first, second = (row["id"] for row in rows(conn, "cat_lint_skill_result"))
    # swap the two keys: the row written last now has the smaller key
    conn.execute("UPDATE cat_lint_skill_result SET id = 'swap' WHERE id = ?", (first,))
    conn.execute("UPDATE cat_lint_skill_result SET id = ? WHERE id = ?", (first, second))
    conn.execute("UPDATE cat_lint_skill_result SET id = ? WHERE id = 'swap'", (second,))
    row = latest_result_for_hash(conn, SHA_A)
    assert row is not None
    assert (row["id"], row["skill_path"]) == (second, "skills/a")

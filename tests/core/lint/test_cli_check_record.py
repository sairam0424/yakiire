"""`yakiire lint check --record [--home PATH]`: one run into the `cat_lint_*` tables.

The only database write of the lint commands. It opens the store (creating the state folder with
mode 0700 only then), writes after the exit code is known, so the `exit_code` column is the exit
code of the command, and says `note: recorded run <ULID>` on standard error. The state folder is
`--home` (absolute), else `$YAKIIRE_HOME`, else `~/.yakiire`; nothing is created without `--record`.
"""

import re
import sqlite3
import stat
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.cli_helpers import (
    SPEC,
    ULID_RE,
    bad_colon,
    crowded_skills_folder,
    good_skill,
    lint,
    skill_with_unknown_keys,
)
from tests.core.tree_hash_goldens_v2 import CHECKING_API_HEALTH_HASH
from tests.support.paths import REPO_ROOT
from yakiire.core.lint.store import latest_result_for_hash

STAMP_RE: Final = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
NOTE_RE: Final = re.compile(r"note: recorded run ([0-9A-Z]{26})\n")


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    return tmp_path


def _rows(home: Path, table: str) -> list[sqlite3.Row]:
    conn = sqlite3.connect(home / "yakiire.db")
    conn.row_factory = sqlite3.Row
    try:
        return list(conn.execute(f"SELECT * FROM {table} ORDER BY id"))
    finally:
        conn.close()


def _run_id(stderr: str) -> str:
    found = NOTE_RE.search(stderr)
    assert found is not None, stderr
    return found.group(1)


def test_a_recorded_run_is_one_run_one_result_and_its_findings(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    home = in_tmp / "state"
    result = lint("check", "bad-colon", *SPEC, "--record", "--home", str(home))
    assert result.exit_code == 1
    run_id = _run_id(result.stderr)
    assert ULID_RE.fullmatch(run_id)
    (run,) = _rows(home, "cat_lint_run")
    assert run["id"] == run_id
    assert run["exit_code"] == 1 and run["tier"] == "domain" and run["coverage"] == "complete"
    assert run["ruleset_version"] == "1.0.0" and run["claude_version"] is None
    assert run["targets_json"] == '["claude-code","agent-skills"]'
    assert run["skills_total"] == 1 and run["skills_gate_failed"] == 1
    assert STAMP_RE.fullmatch(run["started_at"]) and STAMP_RE.fullmatch(run["finished_at"])
    assert run["started_at"] <= run["finished_at"]
    (skill,) = _rows(home, "cat_lint_skill_result")
    assert skill["run_id"] == run_id and skill["skill_path"] == "bad-colon"
    assert skill["gate"] == "fail" and skill["errors"] == 1 and skill["blocking"] == 1
    (found,) = _rows(home, "cat_lint_finding")
    assert found["result_id"] == skill["id"] and found["rule_id"] == "SK-FM-003"
    assert found["blocking"] == 1 and (found["line"], found["col"]) == (3, 33)


def test_the_standard_output_is_the_same_with_and_without_recording(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    plain_run = lint("check", "bad-colon", *SPEC)
    recorded = lint("check", "bad-colon", *SPEC, "--record", "--home", str(in_tmp / "state"))
    assert recorded.stdout == plain_run.stdout
    assert recorded.exit_code == plain_run.exit_code == 1


def test_the_exit_code_column_is_the_exit_code_of_the_command(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    home = in_tmp / "state"
    lint("check", "bad-colon", *SPEC, "--record", "--home", str(home))
    lint(
        "check", "bad-colon", "--record", "--home", str(home), "--fail-on", "warn", "--tier", "core"
    )
    good_skill(in_tmp)
    lint("check", "checking-api-health", "--record", "--home", str(home))
    codes = sorted(row["exit_code"] for row in _rows(home, "cat_lint_run"))
    assert codes == [0, 1, 1]


def test_a_gate_that_fails_under_a_lax_fail_on_records_exit_zero_and_a_failed_gate(
    in_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(REPO_ROOT)
    home = in_tmp / "state"
    result = lint(
        "check",
        "tests/fixtures/skills/plug-skill",
        "--tier",
        "core",
        "--fail-on",
        "error",
        "--record",
        "--home",
        str(home),
    )
    assert result.exit_code == 0
    (run,) = _rows(home, "cat_lint_run")
    assert run["exit_code"] == 0 and run["skills_gate_failed"] == 1
    assert _rows(home, "cat_lint_skill_result")[0]["gate"] == "fail"


def test_the_hash_of_the_skill_is_recorded_and_found_again(in_tmp: Path) -> None:
    good_skill(in_tmp)
    home = in_tmp / "state"
    lint("check", "checking-api-health", "--record", "--home", str(home))
    conn = sqlite3.connect(home / "yakiire.db")
    conn.row_factory = sqlite3.Row
    try:
        latest = latest_result_for_hash(conn, CHECKING_API_HEALTH_HASH)
    finally:
        conn.close()
    assert latest is not None and latest["skill_path"] == "checking-api-health"


def test_two_runs_are_two_rows_and_the_second_id_sorts_after_the_first(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    home = in_tmp / "state"
    first = _run_id(lint("check", "bad-colon", *SPEC, "--record", "--home", str(home)).stderr)
    second = _run_id(lint("check", "bad-colon", *SPEC, "--record", "--home", str(home)).stderr)
    assert first < second
    assert len(_rows(home, "cat_lint_run")) == 2


def test_the_state_folder_is_created_private(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    home = in_tmp / "fresh" / "state"
    lint("check", "bad-colon", *SPEC, "--record", "--home", str(home))
    assert stat.S_IMODE(home.stat().st_mode) == 0o700


def test_the_default_state_folder_is_yakiire_home(
    in_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_colon(in_tmp)
    home = in_tmp / "from-env"
    monkeypatch.setenv("YAKIIRE_HOME", str(home))
    result = lint("check", "bad-colon", *SPEC, "--record")
    assert (home / "yakiire.db").is_file() and result.stderr.startswith("note: recorded run ")


def test_without_either_the_state_folder_is_dot_yakiire_in_the_home_folder(
    in_tmp: Path,
) -> None:
    bad_colon(in_tmp)
    lint("check", "bad-colon", *SPEC, "--record")
    assert (in_tmp / "home" / ".yakiire" / "yakiire.db").is_file()


def test_the_flag_beats_the_environment(in_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad_colon(in_tmp)
    monkeypatch.setenv("YAKIIRE_HOME", str(in_tmp / "from-env"))
    lint("check", "bad-colon", *SPEC, "--record", "--home", str(in_tmp / "from-flag"))
    assert (in_tmp / "from-flag" / "yakiire.db").is_file()
    assert not (in_tmp / "from-env").exists()


def test_a_home_with_a_tilde_is_expanded(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    lint("check", "bad-colon", *SPEC, "--record", "--home", "~/state")
    assert (in_tmp / "home" / "state" / "yakiire.db").is_file()


def test_a_relative_home_is_a_usage_error(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", *SPEC, "--record", "--home", "state")
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: --home must be an absolute path, got 'state'"
    assert not (in_tmp / "state").exists()


def test_a_relative_yakiire_home_is_a_usage_error(
    in_tmp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_colon(in_tmp)
    monkeypatch.setenv("YAKIIRE_HOME", "state")
    result = lint("check", "bad-colon", *SPEC, "--record")
    assert result.exit_code == 2
    assert "YAKIIRE_HOME must be an absolute path" in result.stderr


def test_a_home_without_record_is_a_usage_error_and_creates_nothing(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("check", "bad-colon", *SPEC, "--home", str(in_tmp / "state"))
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: --home is used only with --record"
    assert result.stdout == "" and not (in_tmp / "state").exists()
    again = lint("check", "bad-colon", *SPEC, "--no-record", "--home", str(in_tmp / "state"))
    assert again.exit_code == 2


def test_nothing_is_created_without_the_flag(in_tmp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad_colon(in_tmp)
    state = in_tmp / "state"
    monkeypatch.setenv("YAKIIRE_HOME", str(state))
    before = sorted(item.name for item in in_tmp.rglob("*"))
    lint("check", "bad-colon", *SPEC)
    lint("check", "bad-colon", *SPEC, "--json", "--no-record")
    assert not state.exists() and not (in_tmp / "home").exists()
    assert sorted(item.name for item in in_tmp.rglob("*")) == before


def test_a_state_folder_that_cannot_be_opened_is_a_usage_error(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    (in_tmp / "blocker").write_text("a file, not a folder\n", encoding="utf-8")
    result = lint(
        "check", "bad-colon", *SPEC, "--record", "--home", str(in_tmp / "blocker" / "state")
    )
    assert result.exit_code == 2
    assert result.stderr.startswith("error: cannot open the database ")
    assert "note: recorded run" not in result.stderr


def test_a_run_that_ends_in_a_usage_error_records_nothing(in_tmp: Path) -> None:
    result = lint("check", "nowhere", "--record", "--home", str(in_tmp / "state"))
    assert result.exit_code == 2
    assert not (in_tmp / "state").exists()


def test_a_partial_run_records_exit_three_and_its_coverage(in_tmp: Path) -> None:
    crowded_skills_folder(in_tmp, 501)
    home = in_tmp / "state"
    result = lint("check", "skills", "--select", "SK-LAY-001", "--record", "--home", str(home))
    assert result.exit_code == 3
    (run,) = _rows(home, "cat_lint_run")
    assert run["exit_code"] == 3 and run["coverage"] == "partial" and run["skills_total"] == 500


def test_the_note_names_the_run_after_the_other_notes(in_tmp: Path) -> None:
    skill_with_unknown_keys(in_tmp, 201)
    result = lint(
        "check", "demo", "--select", "SK-FM-005", "--record", "--home", str(in_tmp / "state")
    )
    notes = result.stderr.strip().splitlines()
    assert len(notes) == 2 and notes[0].startswith("note: showing the first 200 of 201")
    assert NOTE_RE.fullmatch(notes[1] + "\n")


def test_recording_with_json_output_still_prints_only_the_json(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint(
        "check", "bad-colon", *SPEC, "--json", "--record", "--home", str(in_tmp / "state")
    )
    assert result.stdout.startswith("{") and "recorded" not in result.stdout
    assert _run_id(result.stderr)


def test_the_home_in_the_cannot_open_message_is_shown_escaped(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    (in_tmp / "blocker").write_text("a file, not a folder\n", encoding="utf-8")
    home = in_tmp / "blocker" / "st\x1b[2Jate"
    result = lint("check", "bad-colon", *SPEC, "--record", "--home", str(home))
    assert result.exit_code == 2 and "\x1b" not in result.stderr
    assert "st\\x1b[2Jate" in result.stderr.splitlines()[0]

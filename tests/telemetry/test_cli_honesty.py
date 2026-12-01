"""`top` and `unused` say what they could not see, instead of printing a result that looks normal.

Four people tried the release candidate on invented setups. Every number was right; what confused
them was silence: zero files read, a history behind a symlink, skills that only ever ran halfway, a
window that reaches past the oldest session. Each test here is one of those cases.
"""

import json
import os
import re
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.telemetry.inventory_helpers import make_config
from tests.telemetry.transcript_helpers import (
    assistant_skill,
    expansion,
    skill_result,
    typed,
    write_transcript,
)
from yakiire.cli import app
from yakiire.core.clock import format_utc_ms

runner = CliRunner()
# typer colours its error box when GITHUB_ACTIONS is set; a code can split a word
ANSI_CODES = re.compile(r"\x1b\[[0-9;]*m")
DAY_SECONDS = 86_400
needs_non_root = pytest.mark.skipif(os.geteuid() == 0, reason="root can open any file")


def invoke(*args: str, env: dict[str, str] | None = None) -> Any:
    return runner.invoke(app, ["telemetry", *args], env=env)


def _stamped(rows: list[dict[str, Any]], hours: float = 1) -> list[dict[str, Any]]:
    when = format_utc_ms(int(time.time() * 1000) - int(hours * 3_600_000))
    for row in rows:
        row["timestamp"] = when
    return rows


def _history(projects: Path) -> Path:
    """alpha answered, beta only attempted, `loop` typed (built in, not on disk)."""
    rows = [
        typed("loop", "p1", 1),
        expansion(2),
        assistant_skill("alpha", "t1", 3),
        skill_result("t1", 4),
        assistant_skill("beta", "t9", 5),
    ]
    write_transcript(projects / "project-a", "s.jsonl", _stamped(rows))
    return projects


def _setup(tmp_path: Path) -> tuple[Path, Path]:
    config = make_config(
        tmp_path / "cfg",
        user_skills=["alpha", "beta", "gamma", "switched"],
        overrides=["switched"],
        plugins={"live@m": {"skills": ["one"], "enabled": True}, "dead@m": {"enabled": False}},
    )
    return config, _history(tmp_path / "cfg" / "projects")


def _unused(config: Path, *extra: str) -> Any:
    return invoke("unused", "--config-dir", str(config), *extra)


def _json(result: Any) -> dict[str, Any]:
    assert result.exit_code == 0, result.output
    loaded = json.loads(result.stdout)
    assert isinstance(loaded, dict)
    return loaded


# --- nothing was read -----------------------------------------------------------------------------


def test_unused_says_so_when_the_projects_folder_holds_no_session_file(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    (config / "projects").mkdir()
    result = _unused(config)
    assert result.exit_code == 0
    assert "no session files under" in result.output and "nothing can be counted" in result.output


def test_top_says_so_when_the_projects_folder_holds_no_session_file(tmp_path: Path) -> None:
    (tmp_path / "projects").mkdir()
    result = invoke("top", "--projects-dir", str(tmp_path / "projects"))
    assert "no session files under" in result.output


def test_unused_says_so_when_no_session_file_was_written_in_the_window(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    old = write_transcript(config / "projects" / "p", "old.jsonl", _stamped([typed("x", "p", 1)]))
    moment = time.time() - 40 * DAY_SECONDS
    os.utime(old, (moment, moment))
    result = _unused(config, "--days", "7")
    assert "no session file was written in this window" in result.output
    assert "says nothing about use" in result.output


def test_a_window_with_session_files_does_not_get_the_empty_window_note(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    output = _unused(config).output
    assert "no session file" not in output and "nothing can be counted" not in output


def test_unused_says_so_when_it_found_no_skills_at_all(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg")
    _history(config / "projects")
    output = _unused(config).output
    assert "no skills found under" in output and str(config) in output


def test_no_skills_found_is_not_said_when_everything_is_switched_off(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"], overrides=["alpha"])
    _history(config / "projects")
    assert "no skills found" not in _unused(config).output


# --- a missing folder, said for who is reading ---------------------------------------------------


def test_a_missing_default_history_is_explained_for_a_new_user(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    result = _unused(config)
    assert result.exit_code == 2
    assert "yet" in result.output and "first session" in result.output
    assert "CLAUDE_CONFIG_DIR" in result.output


def test_a_missing_folder_you_named_is_not_told_to_name_it(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    nowhere = tmp_path / "nowhere"
    result = _unused(config, "--projects-dir", str(nowhere))
    assert result.exit_code == 2
    assert str(nowhere) in result.output and "you gave" in result.output
    assert "first session" not in result.output


# --- top takes the config directory the way unused does -------------------------------------------


def test_top_reads_the_projects_folder_of_a_config_dir(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    result = invoke("top", "--config-dir", str(config))
    assert result.exit_code == 0 and "alpha" in result.stdout


def test_top_prefers_an_explicit_projects_dir_over_the_config_dir(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    other = tmp_path / "other"
    rows = [assistant_skill("zeta", "z", 1), skill_result("z", 2)]
    write_transcript(other / "p", "x.jsonl", _stamped(rows))
    from_config = invoke("top", "--config-dir", str(config)).stdout
    assert "alpha" in from_config and "zeta" not in from_config
    chosen = invoke("top", "--config-dir", str(config), "--projects-dir", str(other)).stdout
    assert "zeta" in chosen and "alpha" not in chosen


def test_top_refuses_a_config_dir_for_the_spool(tmp_path: Path) -> None:
    result = invoke(
        "top", "--source", "spool", "--config-dir", str(tmp_path), "--home", str(tmp_path)
    )
    assert result.exit_code == 2
    assert "--config-dir only applies" in ANSI_CODES.sub("", result.output).replace("\n", " ")


# --- skills that were only attempted --------------------------------------------------------------


def test_unused_names_the_skills_counted_as_used_that_only_ever_started(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    result = _unused(config)
    assert "only attempted" in result.output and "beta" in result.output
    assert _json(_unused(config, "--json"))["attempt_only"] == ["beta"]


def test_a_skill_that_ran_is_not_called_attempt_only(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    assert "alpha" not in _json(_unused(config, "--json"))["attempt_only"]


# --- what the window means ------------------------------------------------------------------------


def test_the_never_used_line_says_which_window_it_is_about(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    lines = _unused(config, "--days", "7").stdout.splitlines()
    never = next(line for line in lines if line.startswith("never used"))
    assert "not seen in the last 7 days" in never


def test_a_one_day_window_is_not_called_one_days(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    out = _unused(config, "--days", "1").stdout
    assert "in the last 1 day" in out and "1 days" not in out


# --- what was left out without being read ---------------------------------------------------------


def test_a_history_behind_symlinks_is_counted_and_said(tmp_path: Path) -> None:
    config, projects = _setup(tmp_path)
    elsewhere = _history(tmp_path / "elsewhere")
    (projects / "folder-link").symlink_to(elsewhere, target_is_directory=True)
    (projects / "file-link.jsonl").symlink_to(elsewhere / "project-a" / "s.jsonl")
    result = _unused(config)
    assert "2 symlink(s)" in result.output and "never followed" in result.output
    assert _json(_unused(config, "--json"))["symlinks_skipped"] == 2


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
def test_a_named_pipe_with_a_session_name_is_counted_and_said(tmp_path: Path) -> None:
    config, projects = _setup(tmp_path)
    os.mkfifo(projects / "pipe.jsonl")
    assert "1 special file(s)" in _unused(config).output
    assert _json(_unused(config, "--json"))["special_skipped"] == 1


def test_without_links_nothing_is_said_about_links(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    assert "symlink" not in _unused(config).output


@needs_non_root
def test_a_file_that_could_not_be_opened_is_named_with_hostile_characters_escaped(
    tmp_path: Path,
) -> None:
    config, projects = _setup(tmp_path)
    locked = write_transcript(
        projects / "project-b", "bad\x1b[31mname.jsonl", _stamped([typed("x", "q", 1)])
    )
    locked.chmod(0)
    try:
        output = _unused(config).output
    finally:
        locked.chmod(0o600)
    assert "1 transcript file(s) could not be opened" in output
    assert "project-b" in output and "\x1b" not in output and "\\x1b" in output
    named = next(line for line in output.splitlines() if "could not open or list" in line)
    assert str(config) not in named  # relative to the sessions folder: no home directory


# --- how far back the history goes ----------------------------------------------------------------


def _set_age(path: Path, days: float) -> None:
    moment = time.time() - days * DAY_SECONDS
    os.utime(path, (moment, moment))


def test_a_window_longer_than_the_history_says_where_the_history_starts(tmp_path: Path) -> None:
    config, projects = _setup(tmp_path)
    _set_age(projects / "project-a" / "s.jsonl", 20)
    result = _unused(config, "--days", "90")
    assert "oldest session file was last written" in result.output
    assert "earlier use may not be recorded" in result.output
    oldest = format_utc_ms(int((time.time() - 20 * DAY_SECONDS) * 1000))[:10]
    assert _json(_unused(config, "--days", "90", "--json"))["oldest_session_file"] == oldest


def test_a_window_inside_the_history_says_nothing_about_where_it_starts(tmp_path: Path) -> None:
    config, projects = _setup(tmp_path)
    _set_age(projects / "project-a" / "s.jsonl", 20)
    assert "oldest session file" not in _unused(config, "--days", "7").output
    assert "oldest session file" not in _unused(config, "--days", "20").output


def test_top_says_where_the_history_starts_too(tmp_path: Path) -> None:
    config, projects = _setup(tmp_path)
    _set_age(projects / "project-a" / "s.jsonl", 20)
    assert (
        "oldest session file" in invoke("top", "--config-dir", str(config), "--days", "90").output
    )


# --- which files were read ------------------------------------------------------------------------


def test_unused_says_which_settings_file_and_how_many_plugins_it_read(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    output = _unused(config).output.replace("\n", " ")
    assert f"{config}/settings.json" in output
    assert "switched off: 1" in output
    assert "plugins read: 2 (1 disabled)" in output
    payload = _json(_unused(config, "--json"))
    assert payload["switched_off_skills"] == ["switched"]
    assert (payload["plugins_read"], payload["plugins_disabled"]) == (2, 1)


def test_unused_says_when_there_is_no_settings_file(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"], write_settings=False)
    _history(config / "projects")
    assert "no settings.json in" in _unused(config).output.replace("\n", " ")


def test_a_project_settings_local_file_is_flagged_as_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, _ = _setup(tmp_path)
    project = tmp_path / "project"
    (project / ".claude").mkdir(parents=True)
    (project / ".claude" / "settings.local.json").write_text("{}")
    monkeypatch.chdir(project)
    output = _unused(config).output.replace("\n", " ")
    assert "settings.local.json" in output and "not read" in output


def test_without_a_project_settings_local_file_nothing_is_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, _ = _setup(tmp_path)
    monkeypatch.chdir(tmp_path)
    assert "settings.local.json" not in _unused(config).output


# --- a cut list says it is cut --------------------------------------------------------------------


def test_json_says_when_the_list_was_cut(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    assert _json(_unused(config, "--limit", "1", "--json"))["truncated"] is True
    assert _json(_unused(config, "--all", "--json"))["truncated"] is False
    cut = _json(invoke("top", "--config-dir", str(config), "--limit", "1", "--json"))
    assert cut["truncated"] is True
    whole = _json(invoke("top", "--config-dir", str(config), "--limit", "50", "--json"))
    assert whole["truncated"] is False


# --- edges ----------------------------------------------------------------------------------------


def test_a_window_reaching_back_before_1970_does_not_break_the_notes(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    result = _unused(config, "--days", "400000")
    assert result.exit_code == 0, result.output
    assert "1970-01-01" in result.output


def test_a_history_that_starts_within_a_day_of_the_window_is_not_flagged(tmp_path: Path) -> None:
    config, projects = _setup(tmp_path)
    _set_age(projects / "project-a" / "s.jsonl", 19.5)
    assert "oldest session file" not in _unused(config, "--days", "20").output


def test_a_history_that_starts_more_than_a_day_after_the_window_is_flagged(tmp_path: Path) -> None:
    config, projects = _setup(tmp_path)
    _set_age(projects / "project-a" / "s.jsonl", 18.5)
    assert "oldest session file" in _unused(config, "--days", "20").output


def test_a_skill_that_ran_once_and_started_once_more_is_not_attempt_only(tmp_path: Path) -> None:
    config, projects = _setup(tmp_path)
    rows = [assistant_skill("alpha", "t10", 6)]  # alpha already has one answered call
    write_transcript(projects / "project-a", "more.jsonl", _stamped(rows))
    assert _json(_unused(config, "--json"))["attempt_only"] == ["beta"]


@needs_non_root
def test_when_every_file_is_unreadable_the_empty_window_note_is_not_said(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    locked = write_transcript(config / "projects" / "p", "s.jsonl", _stamped([typed("x", "q", 1)]))
    locked.chmod(0)
    try:
        output = _unused(config).output
    finally:
        locked.chmod(0o600)
    assert "1 transcript file(s) could not be opened" in output
    assert "no session file" not in output and "nothing can be counted" not in output


# --- edges found in review -------------------------------------------------------------


def test_a_registry_entry_that_cannot_be_used_is_not_counted_as_a_plugin_read(
    tmp_path: Path,
) -> None:
    config, _ = _setup(tmp_path)
    registry = config / "plugins" / "installed_plugins.json"
    loaded = json.loads(registry.read_text())
    loaded["plugins"]["broken@m"] = [{"version": "1"}]  # no installPath
    registry.write_text(json.dumps(loaded))
    assert "plugins read: 2 (1 disabled)" in _unused(config).output
    payload = _json(_unused(config, "--json"))
    assert payload["plugins_read"] == 2 and payload["unreadable"] == 1


def test_a_settings_file_that_cannot_be_parsed_is_not_reported_as_read(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    (config / "settings.json").write_text("{this is not json")
    output = _unused(config).output.replace("\n", " ")
    assert "settings.json could not be read" in output
    assert "read from" not in output and "could not be read" in output


@pytest.mark.parametrize("ms", [253_402_300_800_000, 10**18, 10**30])
def test_a_far_future_file_time_does_not_break_the_date(ms: int) -> None:
    from yakiire.telemetry import usage_read

    assert usage_read.date_of(ms) == "9999-12-31"


def test_a_negative_time_reads_as_the_epoch() -> None:
    from yakiire.telemetry import usage_read

    assert usage_read.date_of(-5_000) == "1970-01-01"


# --- the reviewer's LOW findings ----------------------------------------------------------------


def test_top_refuses_a_config_dir_that_is_not_there_like_unused_does(tmp_path: Path) -> None:
    result = invoke("top", "--config-dir", str(tmp_path / "typo"))
    assert result.exit_code == 2
    assert "No Claude config directory" in result.output and "first session" not in result.output


def test_a_projects_path_that_is_a_file_is_not_called_missing(tmp_path: Path) -> None:
    config, _ = _setup(tmp_path)
    plain = tmp_path / "plain.txt"
    plain.write_text("x")
    result = _unused(config, "--projects-dir", str(plain))
    assert result.exit_code == 2
    assert "is not a directory" in result.output and "does not exist" not in result.output


@needs_non_root
def test_a_config_dir_that_cannot_be_searched_does_not_crash_the_spool_view(
    tmp_path: Path,
) -> None:
    home = tmp_path / "state"
    invoke("init", "--home", str(home))
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    config.chmod(0o600)  # may be listed by name but not entered
    try:
        result = invoke(
            "unused", "--source", "spool", "--home", str(home), "--config-dir", str(config)
        )
    finally:
        config.chmod(0o700)
    assert result.exit_code == 0, result.output
    assert not isinstance(result.exception, OSError)


@needs_non_root
def test_more_than_three_unreadable_files_say_how_many_are_not_named(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha"])
    locked = [
        write_transcript(
            config / "projects" / "p", f"s{n}.jsonl", _stamped([typed("x", f"q{n}", 1)])
        )
        for n in range(5)
    ]
    for path in locked:
        path.chmod(0)
    try:
        output = _unused(config).output
    finally:
        for path in locked:
            path.chmod(0o600)
    assert "5 transcript file(s) could not be opened" in output
    assert "and 2 more" in output


def test_a_removed_working_directory_does_not_stop_the_notes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, _ = _setup(tmp_path)
    gone = tmp_path / "gone"
    gone.mkdir()
    monkeypatch.chdir(gone)
    gone.rmdir()
    result = _unused(config)
    assert result.exit_code == 0, result.output
    assert "settings.local.json" not in result.output

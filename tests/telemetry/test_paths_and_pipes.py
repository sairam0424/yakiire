"""A closed pipe ends the program quietly, and a path printed back is never raw.

Found by a hostile synthetic tester: `yakiire ... | head` ended with a silent exit 1, and a state
directory or `--exe` path with a terminal control sequence in its name reached the terminal as it
was typed, in init, enable, disable, status and hooks verify.
"""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.telemetry.transcript_helpers import assistant_skill, skill_result, write_transcript
from yakiire.cli import app

runner = CliRunner()
HOSTILE = "bad\x1b]0;PWNED\x07dir"
ESCAPED = "bad\\x1b]0;PWNED\\x07dir"
posix_only = pytest.mark.skipif(not hasattr(signal, "SIGPIPE"), reason="no SIGPIPE here")


@pytest.fixture(autouse=True)
def _isolated_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "no-home"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "no-config"))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    for name in ("DO_NOT_TRACK", "YAKIIRE_TELEMETRY", "DISABLE_TELEMETRY"):
        monkeypatch.delenv(name, raising=False)


def invoke(*args: str) -> Any:
    return runner.invoke(app, ["telemetry", *args])


@posix_only
def test_a_closed_pipe_ends_the_program_like_any_unix_tool_not_with_an_error(
    tmp_path: Path,
) -> None:
    projects = tmp_path / "projects"
    write_transcript(
        projects / "p", "s.jsonl", [assistant_skill("alpha", "t1", 1), skill_result("t1", 2)]
    )
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path / "no-home")}
    process = subprocess.Popen(
        [sys.executable, "-m", "yakiire", "telemetry", "top", "--projects-dir", str(projects)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert process.stdout is not None
    process.stdout.close()  # the reader (`head`) has gone away before the first line is written
    _, stderr = process.communicate(timeout=120)
    assert process.returncode == -signal.SIGPIPE
    assert b"Traceback" not in stderr and b"BrokenPipe" not in stderr


def test_init_names_the_state_directory_escaped(tmp_path: Path) -> None:
    home = tmp_path / HOSTILE
    result = invoke("init", "--home", str(home))
    assert result.exit_code == 0, result.output
    assert "\x1b" not in result.stdout and "\x07" not in result.stdout
    assert f"Initialised {tmp_path}/{ESCAPED}." in result.stdout


@pytest.mark.parametrize("command", ["status", "enable"])
def test_a_command_that_needs_the_state_directory_escapes_it(tmp_path: Path, command: str) -> None:
    home = tmp_path / HOSTILE
    invoke("init", "--home", str(home))
    result = invoke(command, "--home", str(home))
    assert result.exit_code == 0, result.output
    assert "\x1b" not in result.output and "\x07" not in result.output
    if command == "status":
        assert f"state directory   {tmp_path}/{ESCAPED}" in result.stdout


def test_an_uninitialised_state_directory_is_escaped_and_the_hint_names_it(tmp_path: Path) -> None:
    result = invoke("status", "--home", str(tmp_path / HOSTILE))
    assert result.exit_code == 2
    assert "\x1b" not in result.stderr and "\x07" not in result.stderr
    assert f"run `yakiire telemetry init --home {tmp_path}/{ESCAPED}`" in result.stderr


def test_the_hint_is_the_plain_init_when_the_state_directory_is_the_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "state"))
    result = invoke("status")
    assert "run `yakiire telemetry init`" in result.stderr and "--home" not in result.stderr


@pytest.mark.parametrize("command", ["top", "unused"])
def test_the_missing_spool_hint_names_a_custom_state_directory(
    tmp_path: Path, command: str
) -> None:
    home = tmp_path / "state"
    config = tmp_path / "cfg"
    config.mkdir()
    extra = ["--config-dir", str(config)] if command == "unused" else []
    result = invoke(command, "--source", "spool", "--home", str(home), *extra)
    assert result.exit_code == 2
    assert f"run `yakiire telemetry init --home {home}`" in result.stderr


def test_the_hook_verifier_escapes_the_path_it_was_given(tmp_path: Path) -> None:
    result = invoke("hooks", "verify", "--exe", str(tmp_path / HOSTILE))
    assert result.exit_code == 1
    assert "\x1b" not in result.stderr and "\x07" not in result.stderr
    assert ESCAPED in result.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
def test_the_reason_the_emitter_would_not_write_escapes_the_spool_path(tmp_path: Path) -> None:
    home = tmp_path / HOSTILE
    invoke("init", "--home", str(home))
    invoke("enable", "--home", str(home))
    spool_dir = home / "telemetry" / "spool"
    spool_dir.chmod(0o500)  # readable and searchable, not writable
    try:
        result = invoke("status", "--home", str(home))
    finally:
        spool_dir.chmod(0o700)
    emitting = next(line for line in result.stdout.splitlines() if line.startswith("emitting"))
    assert "not writable" in emitting and ESCAPED in emitting
    assert "\x1b" not in result.output and "\x07" not in result.output


def test_the_line_about_where_the_hook_looks_escapes_a_hostile_environment_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "state"
    invoke("init", "--home", str(home))
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / HOSTILE))
    result = invoke("status", "--home", str(home))
    line = next(line for line in result.stdout.splitlines() if line.startswith("hook state"))
    assert ESCAPED in line and "\x1b" not in result.output and "\x07" not in result.output


def test_a_working_hook_with_a_hostile_name_is_confirmed_escaped(tmp_path: Path) -> None:
    hook = tmp_path / HOSTILE
    hook.write_text("#!/bin/sh\nexit 0\n")
    hook.chmod(0o755)
    result = invoke("hooks", "verify", "--exe", str(hook))
    assert result.exit_code == 0, result.output
    assert f"ok  {tmp_path}/{ESCAPED} starts" in result.stdout
    assert "\x1b" not in result.output and "\x07" not in result.output


def test_an_operating_system_error_names_the_path_escaped(tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("a file where a directory is needed")
    result = invoke("init", "--home", str(blocker / HOSTILE))
    assert result.exit_code == 1
    assert "\x1b" not in result.stderr and "\x07" not in result.stderr
    assert ESCAPED in result.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read any directory")
def test_a_state_directory_the_hook_cannot_open_is_named_escaped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / HOSTILE
    invoke("init", "--home", str(home))
    invoke("enable", "--home", str(home))
    monkeypatch.setenv("YAKIIRE_HOME", str(home))  # --home itself must be readable
    home.chmod(0o300)  # searchable, not readable
    try:
        result = invoke("status")
    finally:
        home.chmod(0o700)
    emitting = next(line for line in result.stdout.splitlines() if line.startswith("emitting"))
    assert "has no read permission" in emitting and ESCAPED in emitting


def test_a_broken_identity_file_is_named_escaped(tmp_path: Path) -> None:
    home = tmp_path / HOSTILE
    invoke("init", "--home", str(home))
    (home / "telemetry" / "identity.json").write_text("{not json")
    result = invoke("status", "--home", str(home))
    assert result.exit_code == 2
    assert "cannot be read as an identity file" in result.stderr and ESCAPED in result.stderr
    assert "\x1b" not in result.stderr and "\x07" not in result.stderr


# --- found by the review of the first version ----------------------------------------


def test_a_second_init_names_the_identity_file_escaped(tmp_path: Path) -> None:
    home = tmp_path / HOSTILE
    invoke("init", "--home", str(home))
    result = invoke("init", "--home", str(home))
    assert result.exit_code == 0
    assert "\x1b" not in result.output and "\x07" not in result.output
    assert f"Already initialised: {tmp_path}/{ESCAPED}/telemetry/identity.json" in result.stdout


@pytest.mark.parametrize("bad", ["~nosuchuser-zzz/state", "relative/state"])
def test_a_bad_state_directory_variable_does_not_break_the_hint_for_an_explicit_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", bad)
    home = tmp_path / "state"
    result = invoke("status", "--home", str(home))
    assert result.exit_code == 2
    assert not isinstance(result.exception, RuntimeError)
    assert f"run `yakiire telemetry init --home {home}`" in result.stderr


def test_an_explicit_home_that_is_the_default_gets_the_plain_hint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "state"))
    result = invoke("status", "--home", str(tmp_path / "state") + "/")
    assert "run `yakiire telemetry init`" in result.stderr and "--home" not in result.stderr


def test_a_hint_with_a_space_in_the_path_can_be_pasted(tmp_path: Path) -> None:
    home = tmp_path / "with space"
    result = invoke("status", "--home", str(home))
    assert f"run `yakiire telemetry init --home '{home}'`" in result.stderr
    invoke("init", "--home", str(home))
    enabled = invoke("enable", "--home", str(home))
    assert f"--format settings --home '{home}'" in enabled.stdout


def test_a_broken_identity_file_hint_names_a_custom_home(tmp_path: Path) -> None:
    home = tmp_path / "state"
    invoke("init", "--home", str(home))
    (home / "telemetry" / "identity.json").write_text("{not json")
    result = invoke("status", "--home", str(home))
    assert f"run `yakiire telemetry init --home {home}`" in flat(result.stderr)


@pytest.mark.parametrize("command", ["top", "unused"])
def test_an_empty_spool_says_it_tells_nothing_about_use(tmp_path: Path, command: str) -> None:
    home = tmp_path / "state"
    invoke("init", "--home", str(home))
    config = tmp_path / "cfg"
    config.mkdir()
    extra = ["--config-dir", str(config)] if command == "unused" else []
    result = invoke(command, "--source", "spool", "--home", str(home), *extra)
    assert result.exit_code == 0, result.output
    assert "holds no event in this window" in result.stderr
    assert "says nothing about use" in result.stderr


def test_a_spool_with_events_does_not_get_the_empty_note(tmp_path: Path) -> None:
    home = tmp_path / "state"
    invoke("init", "--home", str(home))
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z"
    row = {
        "event": "skill.user_typed",
        "skill": "alpha",
        "emitted_at": stamp,
        "envelope_id": "e1",
        "user_ref": "ur-a",
        "is_eval": False,
    }
    (home / "telemetry" / "spool" / "20261126.jsonl").write_text(json.dumps(row) + "\n")
    result = invoke("top", "--source", "spool", "--home", str(home))
    assert "holds no event" not in result.stderr


def flat(text: str) -> str:
    return " ".join(text.split())

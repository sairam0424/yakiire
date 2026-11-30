"""The `yakiire` command line: consent, hook printing, status, the usage table and scan hash."""

import json
import os
import re
import stat
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from tests.telemetry.hang_guard import within
from tests.telemetry.inventory_helpers import CANARY, make_config, skill_folder
from tests.telemetry.transcript_helpers import (
    assistant_skill,
    expansion,
    skill_result,
    typed,
    write_transcript,
)
from yakiire.cli import app
from yakiire.core.clock import format_utc_ms
from yakiire.telemetry import inventory, privacy

runner = CliRunner()
# typer forces a coloured terminal when GITHUB_ACTIONS is set, and rich then highlights `-hook`
# inside `yakiire-hook`, so an escape code can split a word. Strip the codes before looking.
ANSI_CODES = re.compile(r"\x1b\[[0-9;]*m")
EXE = "/opt/yakiire/bin/yakiire-hook"
NINE_EVENTS = {
    "SessionStart",
    "SessionEnd",
    "UserPromptExpansion",
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "PreSkillShellCommand",
    "SubagentStart",
    "SubagentStop",
}


def invoke(*args: str, home: Path | None = None) -> Any:
    command = list(args)
    if home is not None:
        command += ["--home", str(home)]
    return runner.invoke(app, command)


def identity(home: Path) -> dict[str, Any]:
    loaded = json.loads((home / "telemetry" / "identity.json").read_text())
    assert isinstance(loaded, dict)
    return loaded


# --- init, enable, disable ------------------------------------------------------------------------


def test_init_creates_private_directories_and_an_opaque_identity(tmp_path: Path) -> None:
    home = tmp_path / "state"
    result = invoke("telemetry", "init", home=home)
    assert result.exit_code == 0
    for directory in (home, home / "telemetry", home / "telemetry" / "spool", home / "state"):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    path = home / "telemetry" / "identity.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    data = identity(home)
    assert data["enabled"] is False  # opt-in: nothing is collected until `enable`
    assert data["user_ref"].startswith("ur-") and len(data["user_ref"]) == 35
    assert "OFF" in result.stdout


def test_init_twice_keeps_the_same_reference(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    first = identity(tmp_path)["user_ref"]
    again = invoke("telemetry", "init", home=tmp_path)
    assert again.exit_code == 0
    assert "Already initialised" in again.stdout
    assert identity(tmp_path)["user_ref"] == first


def test_enable_turns_collection_on_without_touching_any_agent_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "userhome"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    state = tmp_path / "state"
    invoke("telemetry", "init", home=state)
    result = invoke("telemetry", "enable", "--team", "platform", home=state)
    assert result.exit_code == 0
    assert identity(state)["enabled"] is True
    assert identity(state)["team"] == "platform"
    assert "No agent settings were changed" in result.stdout
    assert list(fake_home.iterdir()) == []  # nothing was written next to the user's own files


def test_enable_and_disable_need_init_first(tmp_path: Path) -> None:
    for command in ("enable", "disable"):
        result = invoke("telemetry", command, home=tmp_path)
        assert result.exit_code == 2
        assert "telemetry init" in result.output


def test_disable_turns_it_off_again(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    invoke("telemetry", "enable", home=tmp_path)
    assert invoke("telemetry", "disable", home=tmp_path).exit_code == 0
    assert identity(tmp_path)["enabled"] is False


def test_enable_rejects_an_unsupported_agent_and_a_bad_team(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    assert invoke("telemetry", "enable", "--agent", "codex", home=tmp_path).exit_code == 2
    assert invoke("telemetry", "enable", "--team", "bad team!", home=tmp_path).exit_code == 2
    assert identity(tmp_path)["enabled"] is False


# --- hooks print ----------------------------------------------------------------------------------


def test_hooks_print_emits_the_nine_groups_of_the_spec() -> None:
    result = invoke("telemetry", "hooks", "print", "--exe", EXE)
    assert result.exit_code == 0
    hooks = json.loads(result.stdout)["hooks"]
    assert set(hooks) == NINE_EVENTS
    handler = {"type": "command", "command": EXE, "args": ["--agent", "claude-code"], "timeout": 5}
    for groups in hooks.values():
        assert len(groups) == 1
        assert groups[0]["hooks"] == [handler]
    assert hooks["PreToolUse"][0]["matcher"] == "Skill"
    assert hooks["PostToolUse"][0]["matcher"] == "Skill"
    assert hooks["PostToolUseFailure"][0]["matcher"] == "Skill"
    assert hooks["PreSkillShellCommand"][0]["matcher"] == "Bash|PowerShell"
    for event in (
        "SessionStart",
        "SessionEnd",
        "UserPromptExpansion",
        "SubagentStart",
        "SubagentStop",
    ):
        assert "matcher" not in hooks[event][0]


def test_hooks_never_carry_an_if_condition_or_an_http_handler() -> None:
    """`if: Skill(...)` never matches (probe), and http hooks would post the whole payload."""
    text = invoke("telemetry", "hooks", "print", "--exe", EXE).stdout
    assert '"if"' not in text
    assert '"http"' not in text


def test_all_tools_adds_a_wildcard_pre_tool_use_group() -> None:
    hooks = json.loads(invoke("telemetry", "hooks", "print", "--exe", EXE, "--all-tools").stdout)[
        "hooks"
    ]
    assert [g["matcher"] for g in hooks["PreToolUse"]] == ["Skill", ".*"]


def test_hooks_print_needs_an_absolute_executable_path() -> None:
    result = invoke("telemetry", "hooks", "print", "--exe", "yakiire-hook")
    assert result.exit_code == 2
    assert "absolute" in result.output


def test_hooks_print_default_path_is_absolute() -> None:
    hooks = json.loads(invoke("telemetry", "hooks", "print").stdout)["hooks"]
    command = hooks["SessionStart"][0]["hooks"][0]["command"]
    assert command.startswith("/") and command.endswith("yakiire-hook")


@pytest.mark.parametrize("extra", [["--agent", "codex"], ["--format", "yaml"]])
def test_hooks_print_rejects_unsupported_options(extra: list[str]) -> None:
    assert invoke("telemetry", "hooks", "print", "--exe", EXE, *extra).exit_code == 2


def test_hooks_only_knows_print() -> None:
    assert invoke("telemetry", "hooks", "install", "--exe", EXE).exit_code == 2


# --- hooks: the printed path must exist, and `verify` proves it runs ---------------------------


def write_script(path: Path, body: str) -> Path:
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(0o755)
    return path


def fake_venv(tmp_path: Path, *, with_hook: bool) -> Path:
    """A venv whose `python` is a symlink into another directory, as `uv` and `venv` make it."""
    real = tmp_path / "interpreters" / "bin"
    real.mkdir(parents=True)
    write_script(real / "python3.13", "exit 0")
    venv_bin = tmp_path / "venv" / "bin"
    venv_bin.mkdir(parents=True)
    (venv_bin / "python").symlink_to(real / "python3.13")
    if with_hook:
        write_script(venv_bin / "yakiire-hook", "exit 0")
    return venv_bin / "python"


def use_interpreter(monkeypatch: pytest.MonkeyPatch, python: Path, path_dirs: list[Path]) -> None:
    monkeypatch.setattr(sys, "executable", str(python))
    monkeypatch.setenv("PATH", os.pathsep.join(str(d) for d in path_dirs))


def printed_command() -> str:
    hooks = json.loads(invoke("telemetry", "hooks", "print").stdout)["hooks"]
    command = hooks["SessionStart"][0]["hooks"][0]["command"]
    assert isinstance(command, str)
    return command


def test_default_hook_path_stays_in_the_venv_it_does_not_follow_the_python_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    python = fake_venv(tmp_path, with_hook=True)
    use_interpreter(monkeypatch, python, [tmp_path / "nowhere"])
    command = printed_command()
    assert command == str(python.parent / "yakiire-hook")
    assert Path(command).is_file()


def test_the_hook_beside_the_running_interpreter_beats_another_one_on_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    python = fake_venv(tmp_path, with_hook=True)
    other = tmp_path / "other"
    other.mkdir()
    write_script(other / "yakiire-hook", "exit 0")
    use_interpreter(monkeypatch, python, [other])
    assert printed_command() == str(python.parent / "yakiire-hook")


def test_the_hook_on_path_is_used_when_none_sits_beside_the_interpreter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    python = fake_venv(tmp_path, with_hook=False)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    write_script(elsewhere / "yakiire-hook", "exit 0")
    use_interpreter(monkeypatch, python, [elsewhere])
    assert printed_command() == str(elsewhere / "yakiire-hook")


@pytest.mark.parametrize("action", ["print", "verify"])
def test_the_default_path_is_never_a_file_that_does_not_exist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    python = fake_venv(tmp_path, with_hook=False)
    use_interpreter(monkeypatch, python, [tmp_path / "nowhere"])
    result = invoke("telemetry", "hooks", action)
    assert result.exit_code == 2
    shown = ANSI_CODES.sub("", result.output)
    assert "yakiire-hook" in shown and "--exe" in shown
    assert '"hooks"' not in result.stdout  # no configuration was printed for a missing file


def test_hooks_verify_accepts_a_hook_that_starts_and_exits_zero(tmp_path: Path) -> None:
    hook = write_script(tmp_path / "yakiire-hook", "exit 0")
    result = invoke("telemetry", "hooks", "verify", "--exe", str(hook))
    assert result.exit_code == 0
    assert "ok" in result.output.lower()


def test_hooks_verify_with_no_exe_checks_the_one_hooks_print_would_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    python = fake_venv(tmp_path, with_hook=True)
    use_interpreter(monkeypatch, python, [tmp_path / "nowhere"])
    result = invoke("telemetry", "hooks", "verify")
    assert result.exit_code == 0
    assert str(python.parent / "yakiire-hook") in result.output


def test_hooks_verify_runs_the_hook_with_collection_switched_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verifying must never write an event: the child gets DO_NOT_TRACK=1 and empty input."""
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)  # verify must set it, not inherit it
    mark = tmp_path / "mark"
    hook = write_script(tmp_path / "yakiire-hook", f'printf "%s" "$DO_NOT_TRACK" > "{mark}"')
    assert invoke("telemetry", "hooks", "verify", "--exe", str(hook)).exit_code == 0
    assert mark.read_text() == "1"


def test_hooks_verify_needs_an_absolute_path() -> None:
    result = invoke("telemetry", "hooks", "verify", "--exe", "yakiire-hook")
    assert result.exit_code == 2
    assert "absolute" in result.output


def broken_hooks(tmp_path: Path) -> list[tuple[Path, str]]:
    plain = tmp_path / "plain"
    plain.write_text("#!/bin/sh\nexit 0\n")
    plain.chmod(0o644)
    folder = tmp_path / "folder"
    folder.mkdir()
    no_interpreter = tmp_path / "no-interpreter"
    no_interpreter.write_text("#!/nonexistent/interpreter\n")
    no_interpreter.chmod(0o755)
    return [
        (tmp_path / "missing", "does not exist"),
        (folder, "is not a file"),
        (plain, "not executable"),
        (no_interpreter, "cannot be started"),
        (write_script(tmp_path / "fails", "exit 3"), "exit status 3"),
        (write_script(tmp_path / "chatty", "echo hello"), "stdout"),
    ]


def test_hooks_verify_names_each_way_a_hook_can_be_broken(tmp_path: Path) -> None:
    for path, expected in broken_hooks(tmp_path):
        result = invoke("telemetry", "hooks", "verify", "--exe", str(path))
        assert result.exit_code == 1, (path.name, result.output)
        assert expected in result.output, (path.name, result.output)


# --- status and top -------------------------------------------------------------------------------


def test_status_lists_consent_and_exactly_what_is_collected(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    off = invoke("telemetry", "status", home=tmp_path).stdout
    assert "collection        OFF" in off
    invoke("telemetry", "enable", home=tmp_path)
    on = invoke("telemetry", "status", home=tmp_path).stdout
    assert "collection        ON" in on
    for field in privacy.ENVELOPE_FIELDS:
        assert field in on
    for denied in privacy.DENYLIST:
        assert denied in on


# --- status tells the truth about what the emitter will do ----------------------------------------


def started(home: Path, monkeypatch: pytest.MonkeyPatch, *, enable: bool = True) -> None:
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    monkeypatch.delenv("YAKIIRE_TELEMETRY", raising=False)
    invoke("telemetry", "init", home=home)
    if enable:
        invoke("telemetry", "enable", home=home)


def status_line(output: str, label: str) -> str:
    return next(line for line in output.splitlines() if line.startswith(label))


def test_status_says_the_emitter_is_writing_when_nothing_stops_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    out = invoke("telemetry", "status", home=tmp_path).stdout
    assert status_line(out, "emitting").split() == ["emitting", "YES"]


@pytest.mark.parametrize(("name", "value"), [("DO_NOT_TRACK", "1"), ("YAKIIRE_TELEMETRY", "off")])
def test_status_says_when_the_environment_silences_the_emitter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    started(tmp_path, monkeypatch)
    monkeypatch.setenv(name, value)
    out = invoke("telemetry", "status", home=tmp_path).stdout
    assert status_line(out, "collection").split() == ["collection", "ON"]  # consent is separate
    emitting = status_line(out, "emitting")
    assert emitting.split()[1] == "NO"
    assert f"{name}={value}" in emitting


def test_status_says_when_consent_is_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    started(tmp_path, monkeypatch, enable=False)
    emitting = status_line(invoke("telemetry", "status", home=tmp_path).stdout, "emitting")
    assert emitting.split()[1] == "NO" and "enable" in emitting


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write to a read-only directory")
def test_status_flags_a_spool_directory_the_emitter_cannot_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    spool_dir = tmp_path / "telemetry" / "spool"
    spool_dir.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        out = invoke("telemetry", "status", home=tmp_path).stdout
    finally:
        spool_dir.chmod(stat.S_IRWXU)
    emitting = status_line(out, "emitting")
    assert emitting.split()[1] == "NO" and "spool" in emitting


@pytest.mark.parametrize("command", ["status", "enable", "disable"])
@pytest.mark.parametrize("damage", ["{not json", "[1, 2]", ""])
def test_a_damaged_identity_file_is_explained_not_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, damage: str
) -> None:
    started(tmp_path, monkeypatch)
    (tmp_path / "telemetry" / "identity.json").write_text(damage)
    result = invoke("telemetry", command, home=tmp_path)
    assert result.exit_code == 2
    assert "identity.json" in result.output and "init" in result.output
    assert not isinstance(result.exception, ValueError)


def test_status_counts_emitter_errors_by_kind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    kinds = ["bad_json", "too_big", "bad_json", "identity_unreadable"]
    lines = [json.dumps({"ts": "2026-11-27T00:00:00.000Z", "err": kind}) for kind in kinds]
    lines += ["not json at all", json.dumps({"ts": "x", "err": "made-up kind"})]
    (tmp_path / "telemetry" / "emitter-errors.jsonl").write_text("\n".join(lines) + "\n")
    out = invoke("telemetry", "status", home=tmp_path).stdout
    count, _, detail = status_line(out, "emitter errors").split(None, 2)[2].partition(" ")
    assert count == "6"
    assert detail == "(bad_json: 2, identity_unreadable: 1, other: 2, too_big: 1)"


def _write_spool(home: Path, rows: list[dict[str, Any]]) -> None:
    spool_dir = home / "telemetry" / "spool"
    spool_dir.mkdir(parents=True, exist_ok=True)
    (spool_dir / "20261126.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


def _row(event: str, skill: str, **extra: Any) -> dict[str, Any]:
    now = time.gmtime()
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S", now) + ".000Z"
    return {
        "event": event,
        "skill": skill,
        "emitted_at": stamp,
        "envelope_id": f"{event}{skill}{extra}",
        "user_ref": "ur-a",
        "is_eval": False,
        **extra,
    }


def test_top_ranks_skills_by_usage(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(
        tmp_path,
        [
            _row("skill.user_typed", "alpha"),
            _row("skill.user_typed", "alpha"),
            _row("skill.user_typed", "beta"),
            _row("skill.agent_chosen", "gamma", tool_use_id="t1"),
        ],
    )
    table = invoke("telemetry", "top", "--source", "spool", home=tmp_path).stdout.splitlines()
    names = [line.split()[0] for line in table[1:] if line.strip()]
    assert names[:3] == ["alpha", "beta", "gamma"]
    gamma = next(line for line in table if line.startswith("gamma")).split()
    assert gamma[1:] == ["0", "0", "0", "1", "0"]  # one attempt, no usage


def test_top_json(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha")])
    payload = json.loads(
        invoke("telemetry", "top", "--source", "spool", "--json", home=tmp_path).stdout
    )
    assert payload["skills"] == [
        {"skill": "alpha", "usage": 1, "agent": 0, "user": 1, "attempts": 0, "users": 1}
    ]
    assert payload["window_days"] == 28
    assert payload["unreadable_lines"] == 0


def test_top_json_counts_the_skills_whose_name_was_not_a_valid_name(tmp_path: Path) -> None:
    """A model-chosen name that fails validation is stored as `invalid:<hash>`; say how many."""
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(
        tmp_path,
        [
            _row("skill.user_typed", "alpha"),
            _row("skill.user_typed", "invalid:0123456789ab"),
            _row("skill.user_typed", "invalid:ba9876543210"),
        ],
    )
    payload = json.loads(
        invoke(
            "telemetry", "top", "--source", "spool", "--json", "--limit", "1", home=tmp_path
        ).stdout
    )
    assert payload["invalid_name_skills"] == 2  # counted before --limit cuts the list
    text = invoke("telemetry", "top", "--source", "spool", home=tmp_path)
    assert "2 skill name(s) were not valid names" in text.output


def test_top_json_reports_zero_invalid_names_when_there_are_none(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha")])
    payload = json.loads(
        invoke("telemetry", "top", "--source", "spool", "--json", home=tmp_path).stdout
    )
    assert payload["invalid_name_skills"] == 0
    assert (
        "not valid names"
        not in invoke("telemetry", "top", "--source", "spool", home=tmp_path).output
    )


def test_top_limit_and_empty_window(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha"), _row("skill.user_typed", "beta")])
    limited = invoke(
        "telemetry", "top", "--source", "spool", "--limit", "1", home=tmp_path
    ).stdout.splitlines()
    assert len([line for line in limited if line.strip()]) == 2  # header plus one row
    empty = tmp_path / "empty"
    invoke("telemetry", "init", home=empty)
    assert (
        "no skill invocations" in invoke("telemetry", "top", "--source", "spool", home=empty).stdout
    )


def test_top_refuses_measures_that_do_not_exist_yet(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    result = invoke("telemetry", "top", "--source", "spool", "--by", "cost", home=tmp_path)
    assert result.exit_code == 2


def test_top_without_a_spool_says_so(tmp_path: Path) -> None:
    result = invoke("telemetry", "top", "--source", "spool", home=tmp_path / "nowhere")
    assert result.exit_code == 2
    assert "telemetry init" in result.output


# --- scan hash ------------------------------------------------------------------------------------

BASIC_HASH = "43b6a6ccd05d30187a02a4882ae3854577abd83cb2e759f02267a113a467c12d"


def _basic(tmp_path: Path) -> Path:
    root = tmp_path / "basic"
    (root / "scripts").mkdir(parents=True)
    (root / "references").mkdir()
    (root / "SKILL.md").write_bytes(b"---\nname: basic\n---\nbody\n")
    (root / "scripts" / "run.sh").write_bytes(b"#!/bin/sh\necho hi\n")
    (root / "scripts" / "run.sh").chmod(0o755)
    (root / "references" / "notes.md").write_bytes(b"notes\n")
    return root


def test_scan_hash_prints_the_adr_digest(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", "hash", str(_basic(tmp_path))])
    assert result.exit_code == 0
    assert result.stdout.startswith(BASIC_HASH)
    assert "3 files" in result.stdout


def test_scan_hash_json_and_files(tmp_path: Path) -> None:
    data = json.loads(runner.invoke(app, ["scan", "hash", str(_basic(tmp_path)), "--json"]).stdout)
    assert data["folder_hash"] == BASIC_HASH and data["files"] == 3 and data["verified"] is None
    listing = runner.invoke(
        app, ["scan", "hash", str(_basic(tmp_path / "again")), "--files"]
    ).stdout
    assert "scripts/run.sh" in listing and "x " in listing


def test_scan_hash_verify(tmp_path: Path) -> None:
    root = _basic(tmp_path)
    assert runner.invoke(app, ["scan", "hash", str(root), "--verify", BASIC_HASH]).exit_code == 0
    assert (
        runner.invoke(
            app, ["scan", "hash", str(root), "--verify", "sha256:" + BASIC_HASH]
        ).exit_code
        == 0
    )
    wrong = runner.invoke(app, ["scan", "hash", str(root), "--verify", "0" * 64])
    assert wrong.exit_code == 1
    assert "MISMATCH" in wrong.output


def test_scan_hash_reports_a_refusal(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", "hash", str(tmp_path / "missing"), "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["refused"] == "unlistable"


# --- top --source transcripts: the day-one view, no hooks and no spool needed ---------------------


def _ago(hours: float) -> str:
    return format_utc_ms(int(time.time() * 1000) - int(hours * 3_600_000))


def _recent(rows: list[dict[str, Any]], hours: float = 1) -> list[dict[str, Any]]:
    for row in rows:
        row["timestamp"] = _ago(hours)
    return rows


def _transcripts(root: Path, hours: float = 1) -> Path:
    rows = [
        typed("loop", "p1", 1),
        expansion(2),
        assistant_skill("alpha", "t1", 3),
        skill_result("t1", 4),
        assistant_skill("beta", "t9", 5),  # never answered: an attempt
    ]
    write_transcript(root / "project-a", "s.jsonl", _recent(rows, hours))
    return root


def _table(output: str) -> dict[str, list[str]]:
    lines = [line.split() for line in output.splitlines() if line.strip()]
    return {cells[0]: cells[1:] for cells in lines[1:] if len(cells) == 6}


def test_top_reads_transcripts_without_any_setup(tmp_path: Path) -> None:
    root = _transcripts(tmp_path / "projects")
    result = invoke("telemetry", "top", "--source", "transcripts", "--projects-dir", str(root))
    assert result.exit_code == 0, result.output
    table = _table(result.stdout)
    assert table["alpha"] == ["1", "1", "0", "0", "1"]
    assert table["loop"] == ["1", "0", "1", "0", "1"]
    assert table["beta"] == ["0", "0", "0", "1", "0"]  # one attempt, no usage


def test_top_json_says_where_the_numbers_came_from(tmp_path: Path) -> None:
    root = _transcripts(tmp_path / "projects")
    payload = json.loads(
        invoke(
            "telemetry", "top", "--source", "transcripts", "--projects-dir", str(root), "--json"
        ).stdout
    )
    assert payload["source"] == "transcripts"
    assert payload["transcript_files_read"] == 1
    assert {item["skill"] for item in payload["skills"]} == {"alpha", "beta", "loop"}


def test_top_json_from_the_spool_still_says_spool(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha")])
    payload = json.loads(
        invoke("telemetry", "top", "--source", "spool", "--json", home=tmp_path).stdout
    )
    assert payload["source"] == "spool"


def test_top_tells_how_many_transcript_files_it_read(tmp_path: Path) -> None:
    root = _transcripts(tmp_path / "projects")
    result = invoke("telemetry", "top", "--source", "transcripts", "--projects-dir", str(root))
    assert "read 1 transcript file(s)" in result.output


def test_top_transcripts_follow_the_claude_config_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _transcripts(tmp_path / "projects")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    result = invoke("telemetry", "top", "--source", "transcripts")
    assert result.exit_code == 0 and "alpha" in result.stdout


def test_top_transcripts_respect_the_day_window(tmp_path: Path) -> None:
    """Rows 72 hours old: inside the default 28 days, outside a 1-day window."""
    root = _transcripts(tmp_path / "projects", hours=72)
    default = invoke("telemetry", "top", "--source", "transcripts", "--projects-dir", str(root))
    assert "alpha" in default.stdout
    one_day = invoke(
        "telemetry", "top", "--source", "transcripts", "--projects-dir", str(root), "--days", "1"
    )
    assert "no skill invocations" in one_day.stdout


def test_top_transcripts_missing_directory_is_explained(tmp_path: Path) -> None:
    nowhere = tmp_path / "nowhere"
    result = invoke("telemetry", "top", "--source", "transcripts", "--projects-dir", str(nowhere))
    assert result.exit_code == 2
    assert str(nowhere) in result.output and "--projects-dir" in result.output


def test_top_refuses_an_unknown_source(tmp_path: Path) -> None:
    result = invoke("telemetry", "top", "--source", "cloud", home=tmp_path)
    assert result.exit_code == 2
    assert "source must be one of" in ANSI_CODES.sub("", result.output)


def test_projects_dir_means_nothing_for_the_spool(tmp_path: Path) -> None:
    result = invoke(
        "telemetry", "top", "--source", "spool", "--projects-dir", str(tmp_path), home=tmp_path
    )
    assert result.exit_code == 2
    shown = ANSI_CODES.sub("", result.output)
    assert "--projects-dir" in shown and "transcripts" in shown


def test_top_says_when_transcript_lines_could_not_be_read(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    rows: list[Any] = ['{"name":"Skill" this is not json', typed("loop", "p1", 1), expansion(2)]
    _recent_rows = [r for r in rows if isinstance(r, dict)]
    _recent(_recent_rows)
    write_transcript(root / "project-a", "s.jsonl", rows)
    text = invoke("telemetry", "top", "--source", "transcripts", "--projects-dir", str(root))
    assert "1 transcript line(s) could not be read" in text.output
    payload = json.loads(
        invoke(
            "telemetry", "top", "--source", "transcripts", "--projects-dir", str(root), "--json"
        ).stdout
    )
    assert payload["unreadable_lines"] == 1
    assert payload["unreadable_files"] == 0 and payload["unreadable_directories"] == 0


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a file with mode 000")
def test_top_says_when_a_transcript_file_could_not_be_opened(tmp_path: Path) -> None:
    root = _transcripts(tmp_path / "projects")
    locked = write_transcript(root / "project-b", "locked.jsonl", _recent([typed("loop", "p2", 1)]))
    locked.chmod(0)
    try:
        result = invoke("telemetry", "top", "--source", "transcripts", "--projects-dir", str(root))
    finally:
        locked.chmod(stat.S_IRUSR | stat.S_IWUSR)
    assert "1 transcript file(s) could not be opened" in result.output


@pytest.mark.skipif(os.geteuid() == 0, reason="root can list a directory with mode 000")
def test_top_says_when_a_directory_could_not_be_listed(tmp_path: Path) -> None:
    root = _transcripts(tmp_path / "projects")
    locked = root / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        text = invoke("telemetry", "top", "--source", "transcripts", "--projects-dir", str(root))
        payload = json.loads(
            invoke(
                "telemetry", "top", "--source", "transcripts", "--projects-dir", str(root), "--json"
            ).stdout
        )
    finally:
        locked.chmod(stat.S_IRWXU)
    assert "1 directory(ies) could not be listed" in text.output
    assert payload["unreadable_directories"] == 1


def test_a_broken_config_dir_is_explained_not_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "~no-such-user-xyz/claude")
    result = invoke("telemetry", "top", "--source", "transcripts")
    assert result.exit_code == 2
    assert "CLAUDE_CONFIG_DIR" in result.output
    assert not isinstance(result.exception, RuntimeError)


# --- unused: skills that are available but were never used ----------------------------------------


def _unused_setup(tmp_path: Path) -> tuple[Path, Path]:
    """Available: alpha, beta, gamma, live:one. Off: switched. Disabled plugin: dead:two.
    Transcripts: alpha answered, beta only attempted, `loop` typed (built in, not on disk)."""
    config = make_config(
        tmp_path / "cfg",
        user_skills=["alpha", "beta", "gamma", "switched"],
        overrides=["switched"],
        plugins={
            "live@m": {"skills": ["one"], "enabled": True},
            "dead@m": {"skills": ["two"], "enabled": False},
        },
    )
    return config, _transcripts(tmp_path / "projects")


def _unused(config: Path, projects: Path, *extra: str) -> Any:
    return invoke(
        "telemetry", "unused", "--config-dir", str(config), "--projects-dir", str(projects), *extra
    )


def _counts(output: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in output.splitlines():
        cells = line.split()
        if len(cells) >= 2 and cells[0] in ("available", "used", "never"):
            found["never used" if cells[0] == "never" else cells[0]] = cells[
                2 if cells[0] == "never" else 1
            ]
    return found


def test_unused_counts_what_is_available_and_what_nobody_used(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    result = _unused(config, projects)
    assert result.exit_code == 0, result.output
    assert _counts(result.stdout) == {"available": "4", "used": "2", "never used": "2"}
    listed = _table_rows(result.stdout)
    assert listed == {"gamma": "yours", "live:one": "live"}


def _table_rows(output: str) -> dict[str, str]:
    rows: dict[str, str] = {}
    started = False
    for line in output.splitlines():
        cells = line.split()
        if cells[:2] == ["skill", "from"]:
            started = True
        elif started and len(cells) == 2:
            rows[cells[0]] = cells[1]
    return rows


def test_unused_does_not_list_what_is_switched_off_or_in_a_disabled_plugin(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    out = _unused(config, projects, "--all").stdout
    assert "switched" not in _table_rows(out) and "dead:two" not in _table_rows(out)
    assert "1 switched off and 1 from disabled plugins" in out


def test_unused_says_which_used_names_are_not_among_the_available_skills(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    result = _unused(config, projects)
    assert "loop" in result.output.split("not among the available skills")[1]


def test_unused_json(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    payload = json.loads(_unused(config, projects, "--json").stdout)
    assert payload["source"] == "transcripts" and payload["window_days"] == 28
    assert (payload["available"], payload["used"], payload["never_used"]) == (4, 2, 2)
    assert (payload["switched_off"], payload["disabled_plugin_skills"]) == (1, 1)
    assert payload["not_in_available"] == ["loop"] and payload["settings_readable"] is True
    assert {(u["skill"], u["origin"]) for u in payload["unused"]} == {
        ("gamma", "yours"),
        ("live:one", "live"),
    }


def test_unused_limit_cuts_the_list_but_not_the_counts(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    result = _unused(config, projects, "--limit", "1")
    assert len(_table_rows(result.stdout)) == 1 and "showing 1 of 2" in result.stdout
    payload = json.loads(_unused(config, projects, "--limit", "1", "--json").stdout)
    assert len(payload["unused"]) == 1 and payload["never_used"] == 2


def test_unused_all_lists_every_one(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    result = _unused(config, projects, "--limit", "1", "--all")
    assert len(_table_rows(result.stdout)) == 2 and "showing" not in result.stdout


def test_unused_includes_project_skills_from_skills_dir(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    project = tmp_path / "proj" / ".claude" / "skills"
    skill_folder(project, "local-only")
    result = _unused(config, projects, "--skills-dir", str(project), "--all")
    assert _table_rows(result.stdout)["local-only"] == "project"


def test_unused_follows_claude_config_dir_for_both_skills_and_transcripts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, _ = _unused_setup(tmp_path)
    _transcripts(config / "projects")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(config))
    result = invoke("telemetry", "unused")
    assert result.exit_code == 0 and _counts(result.stdout)["available"] == "4"


def test_unused_reads_transcripts_next_to_the_config_dir_it_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--config-dir` alone must also move where transcripts are read, not only the skills."""
    config, _ = _unused_setup(tmp_path)
    _transcripts(config / "projects")
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))  # the real ~/.claude must play no part
    result = invoke("telemetry", "unused", "--config-dir", str(config))
    assert result.exit_code == 0 and _counts(result.stdout)["used"] == "2"
    assert f"scanning {config / 'projects'} " in result.output


def test_unused_from_the_spool(tmp_path: Path) -> None:
    config, _ = _unused_setup(tmp_path)
    invoke("telemetry", "init", home=tmp_path / "state")
    _write_spool(tmp_path / "state", [_row("skill.user_typed", "alpha")])
    result = invoke(
        "telemetry",
        "unused",
        "--source",
        "spool",
        "--config-dir",
        str(config),
        home=tmp_path / "state",
    )
    assert result.exit_code == 0 and _counts(result.stdout)["used"] == "1"


def test_unused_refuses_an_unknown_source(tmp_path: Path) -> None:
    result = invoke("telemetry", "unused", "--source", "cloud", "--config-dir", str(tmp_path))
    assert result.exit_code == 2


def test_unused_with_no_config_directory_is_explained(tmp_path: Path) -> None:
    nowhere = tmp_path / "nowhere"
    result = invoke(
        "telemetry", "unused", "--config-dir", str(nowhere), "--projects-dir", str(tmp_path)
    )
    assert result.exit_code == 2
    shown = ANSI_CODES.sub("", result.output)
    assert str(nowhere) in shown and "--config-dir" in shown


def test_unused_never_prints_anything_from_settings_but_names(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    for extra in ([], ["--json"], ["--all"]):
        assert CANARY not in _unused(config, projects, *extra).output


def test_unused_says_when_settings_could_not_be_read(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    (config / "settings.json").write_text('{"statusLine": "' + CANARY + '" not json')
    result = _unused(config, projects)
    assert "settings.json could not be read" in result.output and CANARY not in result.output
    payload = json.loads(_unused(config, projects, "--json").stdout)
    assert payload["settings_readable"] is False


def test_unused_and_top_agree_on_what_was_used(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    used_by_top = {
        item["skill"]
        for item in json.loads(
            invoke(
                "telemetry",
                "top",
                "--source",
                "transcripts",
                "--projects-dir",
                str(projects),
                "--json",
            ).stdout
        )["skills"]
        if item["usage"] or item["attempts"]
    }
    found = inventory.read_inventory(config)
    available = {skill.name for skill in found.available}
    payload = json.loads(_unused(config, projects, "--json", "--all").stdout)
    assert payload["used"] == len(available & used_by_top)
    assert {u["skill"] for u in payload["unused"]} == available - used_by_top


# --- review findings: the day window, the numbers and the order, --skills-dir, odd registries -----


def test_unused_applies_the_day_window(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["recent", "edge", "old", "never"])
    invoke("telemetry", "init", home=tmp_path / "state")
    now = int(time.time() * 1000)
    day = 86_400_000
    _write_spool(
        tmp_path / "state",
        [
            _row("skill.user_typed", "recent", emitted_at=format_utc_ms(now - 1 * day)),
            _row("skill.user_typed", "edge", emitted_at=format_utc_ms(now - 27 * day)),
            _row("skill.user_typed", "old", emitted_at=format_utc_ms(now - 60 * day)),
        ],
    )

    def never_used(*extra: str) -> set[str]:
        out = invoke(
            "telemetry",
            "unused",
            "--source",
            "spool",
            "--config-dir",
            str(config),
            "--json",
            *extra,
            home=tmp_path / "state",
        )
        return {u["skill"] for u in json.loads(out.stdout)["unused"]}

    assert never_used() == {"old", "never"}  # the default window is 28 days
    assert never_used("--days", "90") == {"never"}
    assert never_used("--days", "2") == {"edge", "old", "never"}


def test_unused_numbers_are_not_swapped_and_the_list_is_in_order(tmp_path: Path) -> None:
    """Asymmetric on purpose: 3 switched off, 1 disabled-plugin skill, one of each origin left."""
    config = make_config(
        tmp_path / "cfg",
        user_skills=["a1", "a2", "a3", "a4", "a5", "a6"],
        overrides=["a1", "a2", "a3"],
        plugins={
            "live@m": {"skills": ["l1"], "enabled": True},
            "dead@m": {"skills": ["d1"], "enabled": False},
        },
    )
    project = tmp_path / "proj" / "skills"
    skill_folder(project, "p1")
    projects = tmp_path / "projects"
    projects.mkdir()
    result = _unused(config, projects, "--skills-dir", str(project))
    assert "3 switched off and 1 from disabled plugins" in result.stdout
    payload = json.loads(_unused(config, projects, "--skills-dir", str(project), "--json").stdout)
    assert (payload["switched_off"], payload["disabled_plugin_skills"]) == (3, 1)
    assert [u["skill"] for u in payload["unused"]] == ["a4", "a5", "a6", "p1", "live:l1"]
    assert [u["origin"] for u in payload["unused"]] == ["yours"] * 3 + ["project", "live"]


def test_unused_shows_25_by_default(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=[f"skill-{n:02d}" for n in range(30)])
    projects = tmp_path / "projects"
    projects.mkdir()
    out = _unused(config, projects).stdout
    assert len(_table_rows(out)) == 25 and "showing 25 of 30" in out


def test_unused_warns_about_a_skills_dir_that_holds_no_skills(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    typo = tmp_path / "proj" / ".claude" / "skils"
    result = _unused(config, projects, "--skills-dir", str(typo))
    assert result.exit_code == 0
    assert f"--skills-dir {typo}: no skill folders found" in result.output
    payload = json.loads(_unused(config, projects, "--skills-dir", str(typo), "--json").stdout)
    assert payload["skills_dirs_without_skills"] == [str(typo)]
    assert (
        json.loads(_unused(config, projects, "--json").stdout)["skills_dirs_without_skills"] == []
    )


def test_unused_survives_a_registry_path_that_cannot_be_a_path(tmp_path: Path) -> None:
    config, projects = _unused_setup(tmp_path)
    registry = json.loads((config / "plugins" / "installed_plugins.json").read_text())
    registry["plugins"]["live@m"][0]["installPath"] = "/tmp/x\u0000y"
    (config / "plugins" / "installed_plugins.json").write_text(json.dumps(registry))
    result = _unused(config, projects, "--json")
    assert result.exit_code == 0 and json.loads(result.stdout)["unreadable"] == 1


# --- audit findings: where the hook looks, state files, errors, and what is left out --------------


def test_hooks_print_with_a_home_carries_it_to_the_hook() -> None:
    result = invoke("telemetry", "hooks", "print", "--exe", EXE, "--home", "/var/lib/yk")
    assert result.exit_code == 0
    for groups in json.loads(result.stdout)["hooks"].values():
        assert groups[0]["hooks"][0]["args"] == ["--agent", "claude-code", "--home", "/var/lib/yk"]


def test_hooks_print_refuses_a_relative_home() -> None:
    result = invoke("telemetry", "hooks", "print", "--exe", EXE, "--home", "relative/dir")
    assert result.exit_code == 2 and "absolute" in ANSI_CODES.sub("", result.output)


def test_enable_with_a_custom_home_prints_the_hooks_command_with_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    out = invoke("telemetry", "enable", home=tmp_path).stdout
    assert f"hooks print --agent claude-code --format settings --home {tmp_path}" in out


def test_status_says_where_the_hook_will_look_when_that_differs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path / "custom", monkeypatch)
    monkeypatch.setenv("HOME", str(tmp_path / "fakehome"))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    out = invoke("telemetry", "status", home=tmp_path / "custom").stdout
    assert "the hook looks in" in out and str(tmp_path / "fakehome" / ".yakiire") in out
    assert f"--home {tmp_path / 'custom'}" in out


def test_status_says_nothing_extra_when_the_hook_looks_in_the_same_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path))
    assert "the hook looks in" not in invoke("telemetry", "status", home=tmp_path).stdout


def test_the_identity_file_is_not_written_through_a_symlink_at_the_old_temp_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch, enable=False)
    victim = tmp_path / "victim.txt"
    victim.write_text("KEEP")
    (tmp_path / "telemetry" / "identity.tmp").symlink_to(victim)
    assert invoke("telemetry", "enable", home=tmp_path).exit_code == 0
    assert victim.read_text() == "KEEP"
    assert identity(tmp_path)["enabled"] is True


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write to a read-only directory")
def test_init_in_a_place_it_cannot_write_is_explained_not_a_traceback(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        result = invoke("telemetry", "init", home=locked / "state")
    finally:
        locked.chmod(stat.S_IRWXU)
    assert result.exit_code == 1
    assert "cannot" in result.output and not isinstance(result.exception, OSError)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write to a read-only directory")
def test_enable_when_the_identity_cannot_be_saved_is_explained(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch, enable=False)
    folder = tmp_path / "telemetry"
    folder.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        result = invoke("telemetry", "enable", home=tmp_path)
    finally:
        folder.chmod(stat.S_IRWXU)
    assert result.exit_code == 1 and "cannot" in result.output
    assert not isinstance(result.exception, OSError)


def _eval_rows() -> list[dict[str, Any]]:
    return [
        _row("skill.user_typed", "alpha"),
        _row("skill.user_typed", "beta", is_eval=True, n=1),
        _row("skill.user_typed", "beta", is_eval=True, n=2),
    ]


def test_top_says_how_many_eval_tagged_events_it_left_out(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, _eval_rows())
    assert (
        "2 eval-tagged event(s) were left out"
        in invoke("telemetry", "top", "--source", "spool", home=tmp_path).output
    )
    payload = json.loads(
        invoke("telemetry", "top", "--source", "spool", "--json", home=tmp_path).stdout
    )
    assert payload["eval_excluded"] == 2


def test_top_does_not_mention_eval_when_there_is_none(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha")])
    assert (
        "eval-tagged" not in invoke("telemetry", "top", "--source", "spool", home=tmp_path).output
    )
    assert (
        json.loads(invoke("telemetry", "top", "--source", "spool", "--json", home=tmp_path).stdout)[
            "eval_excluded"
        ]
        == 0
    )


def test_unused_says_how_many_eval_tagged_events_it_left_out(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha", "beta"])
    invoke("telemetry", "init", home=tmp_path / "state")
    _write_spool(tmp_path / "state", _eval_rows())
    args = ["telemetry", "unused", "--source", "spool", "--config-dir", str(config)]
    out = invoke(*args, home=tmp_path / "state")
    assert "2 eval-tagged event(s) were left out" in out.output
    payload = json.loads(invoke(*args, "--json", home=tmp_path / "state").stdout)
    assert payload["eval_excluded"] == 2


def test_transcripts_are_never_eval_tagged_so_nothing_is_left_out(tmp_path: Path) -> None:
    root = tmp_path / "projects"
    rows = _recent([typed("loop", "p1", 1, cwd="/tmp/e-abc123/work"), expansion(2)])
    write_transcript(root / "project-a", "s.jsonl", rows)
    out = invoke("telemetry", "top", "--source", "transcripts", "--projects-dir", str(root))
    assert "eval-tagged" not in out.output and "loop" in out.stdout


def test_top_json_says_how_many_skills_exist_beyond_the_limit(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha"), _row("skill.user_typed", "beta")])
    payload = json.loads(
        invoke(
            "telemetry", "top", "--source", "spool", "--json", "--limit", "1", home=tmp_path
        ).stdout
    )
    assert payload["skills_total"] == 2 and len(payload["skills"]) == 1
    text = invoke("telemetry", "top", "--source", "spool", "--limit", "1", home=tmp_path).output
    assert "showing 1 of 2" in text


def test_top_does_not_say_showing_when_everything_is_shown(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha")])
    assert "showing" not in invoke("telemetry", "top", "--source", "spool", home=tmp_path).output


def test_an_empty_spool_points_at_the_transcripts(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    result = invoke("telemetry", "top", "--source", "spool", home=tmp_path)
    assert "no skill invocations" in result.stdout
    assert "No hooks installed?" in result.output  # the hint goes to stderr: stdout stays a table
    assert "without --source spool" in result.output


def test_a_spool_that_started_recently_says_so(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha")])
    out = invoke("telemetry", "top", "--source", "spool", home=tmp_path).output
    assert "collection started" in out and "not collected" in out


def test_a_spool_that_covers_the_window_does_not_say_so(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    old = format_utc_ms(int(time.time() * 1000) - 40 * 86_400_000)
    _write_spool(
        tmp_path,
        [_row("skill.user_typed", "alpha", emitted_at=old), _row("skill.user_typed", "beta")],
    )
    assert (
        "collection started"
        not in invoke("telemetry", "top", "--source", "spool", home=tmp_path).output
    )


def test_the_help_defines_the_words_the_numbers_use() -> None:
    top = ANSI_CODES.sub("", invoke("telemetry", "top", "--help").output)
    for word in ("usage", "attempts", "typed", "model-chosen", "completed", "users"):
        assert word in top, word
    unused = ANSI_CODES.sub("", invoke("telemetry", "unused", "--help").output)
    for word in ("attempts", "seen"):
        assert word in unused, word


def test_the_help_does_not_promise_one_user_for_a_skill_that_was_only_attempted() -> None:
    """`top --source transcripts` shows 0 users for an attempt-only skill; the help must agree."""
    top = " ".join(ANSI_CODES.sub("", invoke("telemetry", "top", "--help").output).split())
    assert "always 1" not in top
    assert "attempt-only" in top


# --- state-directory hardening: a spool or log that someone has tampered with -------------

ESCAPE_NAME = "t\x1b]0;PWNED\x07\nforged line 99 99 99"


def test_top_reads_past_a_named_pipe_in_the_spool_and_says_so(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha")])
    os.mkfifo(tmp_path / "telemetry" / "spool" / "20261127.jsonl")
    # One alarm per call: the CLI runner swallows the alarm's exception, so a regression would
    # otherwise let the second call wait forever instead of failing.
    with within(10):
        result = invoke("telemetry", "top", "--source", "spool", home=tmp_path)
    with within(10):
        payload = json.loads(
            invoke("telemetry", "top", "--source", "spool", "--json", home=tmp_path).stdout
        )
    assert result.exit_code == 0 and "alpha" in result.stdout
    assert "1 spool file(s) could not be read" in result.output
    assert payload["unreadable_files"] == 1


def test_unused_from_the_spool_reads_past_a_named_pipe_too(tmp_path: Path) -> None:
    config = make_config(tmp_path / "cfg", user_skills=["alpha", "beta"])
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha")])
    os.mkfifo(tmp_path / "telemetry" / "spool" / "20261127.jsonl")
    with within(10):
        result = invoke(
            "telemetry", "unused", "--source", "spool", "--config-dir", str(config), home=tmp_path
        )
    assert result.exit_code == 0 and "beta" in result.stdout
    assert "1 spool file(s) could not be read" in result.output


def test_top_does_not_read_spool_files_that_ended_before_the_window(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    spool_dir = tmp_path / "telemetry" / "spool"
    old = spool_dir / "20260101.jsonl"
    old.write_text(json.dumps(_row("skill.user_typed", "ancient")) + "\n")
    long_ago = time.time() - 90 * 86_400
    os.utime(old, (long_ago, long_ago))
    _write_spool(tmp_path, [_row("skill.user_typed", "fresh")])
    result = invoke("telemetry", "top", "--source", "spool", home=tmp_path)
    assert "fresh" in result.stdout and "ancient" not in result.stdout
    assert "collection started" not in result.output  # the spool began long before the window


def test_a_crafted_skill_name_in_the_spool_is_not_printed_raw(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "\x1b[2J\x1b[31mHACKED\nfake-row 9 9 9 9 9")])
    out = invoke("telemetry", "top", "--source", "spool", home=tmp_path).stdout
    assert "\x1b" not in out and "fake-row" not in out
    assert "invalid:" in out


def test_status_does_not_wait_on_a_named_pipe_in_place_of_the_error_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    os.mkfifo(tmp_path / "telemetry" / "emitter-errors.jsonl")
    with within(10):
        out = invoke("telemetry", "status", home=tmp_path).stdout
    assert "unreadable" in status_line(out, "emitter errors")


def test_status_survives_a_dangling_symlink_among_the_spool_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    (tmp_path / "telemetry" / "spool" / "20261127.jsonl").symlink_to(tmp_path / "nowhere")
    result = invoke("telemetry", "status", home=tmp_path)
    assert result.exit_code == 0 and "spool" in result.stdout


def test_status_does_not_count_the_size_of_what_a_spool_link_points_at(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    spool_dir = tmp_path / "telemetry" / "spool"
    (spool_dir / "20261126.jsonl").write_bytes(b"x" * 10)
    elsewhere = tmp_path / "elsewhere.bin"
    elsewhere.write_bytes(b"y" * 1000)
    (spool_dir / "20261127.jsonl").symlink_to(elsewhere)
    line = status_line(invoke("telemetry", "status", home=tmp_path).stdout, "spool")
    assert line.split(None, 1)[1] == "1 file(s), 10 bytes, 1 not a plain file"


def test_status_does_not_print_a_team_value_that_could_forge_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    path = tmp_path / "telemetry" / "identity.json"
    data = json.loads(path.read_text())
    data["team"] = ESCAPE_NAME
    path.write_text(json.dumps(data))
    out = invoke("telemetry", "status", home=tmp_path).stdout
    assert "\x1b" not in out and "forged line" not in out
    assert status_line(out, "team").split() == ["team", "-"]


def test_scan_hash_prints_file_names_with_control_characters_escaped(tmp_path: Path) -> None:
    root = tmp_path / "skill"
    root.mkdir()
    (root / "SKILL.md").write_bytes(b"x\n")
    (root / "bad\x1b]0;PWNED\x07\nfake-line").write_bytes(b"y\n")
    out = runner.invoke(app, ["scan", "hash", str(root), "--files"]).stdout
    assert "\x1b" not in out and "\x07" not in out
    assert "fake-line" in out.splitlines()[-1]  # still one line: the newline in the name is escaped


def test_scan_hash_refusal_names_the_file_with_control_characters_escaped(tmp_path: Path) -> None:
    root = tmp_path / "skill"
    root.mkdir()
    big = root / "big\x1b]0;PWNED\x07\nfake-line"
    with big.open("wb") as handle:
        handle.truncate(21 * 1024 * 1024)  # over the 20 MiB per-file cap, sparse on disk
    result = runner.invoke(app, ["scan", "hash", str(root)])
    assert result.exit_code == 1
    assert "\x1b" not in result.output and "\x07" not in result.output
    assert not any(line.startswith("fake-line") for line in result.output.splitlines())


def message_of(result: Any) -> str:
    return ANSI_CODES.sub("", result.output)


@pytest.mark.parametrize("command", ["status", "enable", "disable"])
def test_a_deeply_nested_identity_file_is_a_message_not_a_traceback(
    tmp_path: Path, command: str
) -> None:
    invoke("telemetry", "init", home=tmp_path)
    (tmp_path / "telemetry" / "identity.json").write_bytes(b"[" * 20_000 + b"]" * 20_000)
    result = invoke("telemetry", command, home=tmp_path)
    assert result.exit_code == 2 and "cannot be read as an identity file" in message_of(result)


def test_an_identity_file_over_the_cap_is_refused_not_read(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    path = tmp_path / "telemetry" / "identity.json"
    path.write_bytes(path.read_bytes().rstrip() + b" " * (64 * 1024))  # valid JSON, over the cap
    result = invoke("telemetry", "status", home=tmp_path)
    assert result.exit_code == 2 and "cannot be read as an identity file" in message_of(result)


def test_a_named_pipe_in_place_of_the_identity_file_does_not_hold_the_cli(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    identity_path = tmp_path / "telemetry" / "identity.json"
    identity_path.unlink()
    os.mkfifo(identity_path)
    with within(10):
        result = invoke("telemetry", "status", home=tmp_path)
    assert result.exit_code == 2 and "cannot be read as an identity file" in message_of(result)


def test_an_over_long_error_line_counts_as_other(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    # A known kind, padded past the line cap: read whole it would be `bad_json`, so the count of
    # `other` shows that the line was refused and not read.
    padded = '{"err":"bad_json"}' + " " * 6000 + "\n"
    (tmp_path / "telemetry" / "emitter-errors.jsonl").write_text(
        '{"ts":"x","err":"bad_json"}\n' + padded
    )
    out = invoke("telemetry", "status", home=tmp_path).stdout
    assert status_line(out, "emitter errors").endswith("2 (bad_json: 1, other: 1)")


def test_an_error_log_nobody_can_read_is_reported_not_crashed_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    log = tmp_path / "telemetry" / "emitter-errors.jsonl"
    log.write_text('{"ts":"x","err":"bad_json"}\n')
    log.chmod(0)
    try:
        out = invoke("telemetry", "status", home=tmp_path).stdout
    finally:
        log.chmod(0o600)
    assert "unreadable" in status_line(out, "emitter errors")


def test_an_error_log_over_the_size_cap_is_reported_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch)
    with (tmp_path / "telemetry" / "emitter-errors.jsonl").open("wb") as handle:
        handle.truncate(5 * 1024 * 1024 * 1024)  # sparse
    with within(10):
        out = invoke("telemetry", "status", home=tmp_path).stdout
    assert "unreadable" in status_line(out, "emitter errors")


def test_the_safe_skill_copy_never_changes_the_row_it_was_given() -> None:
    from yakiire.telemetry import cli as telemetry_cli

    valid: dict[str, object] = {"skill": "alpha", "event": "skill.user_typed"}
    assert telemetry_cli._with_safe_skill(valid) is valid  # nothing to change: no copy at all
    hostile: dict[str, object] = {"skill": "bad name\x1b[2J", "event": "skill.user_typed"}
    safe = telemetry_cli._with_safe_skill(hostile)
    assert hostile["skill"] == "bad name\x1b[2J"  # the input is untouched
    assert str(safe["skill"]).startswith("invalid:") and safe["event"] == "skill.user_typed"


def test_top_survives_a_spool_line_with_a_list_where_the_event_name_goes(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    bad = {**_row("skill.user_typed", "alpha"), "event": ["x"], "tool_use_id": "t1"}
    _write_spool(tmp_path, [_row("skill.user_typed", "beta"), bad])
    result = invoke("telemetry", "top", "--source", "spool", home=tmp_path)
    assert result.exit_code == 0 and "beta" in result.stdout
    assert "1 spool line(s) could not be read" in result.output


def test_top_says_when_it_stopped_at_a_limit_and_names_no_pipe_for_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.telemetry import derive

    monkeypatch.setattr(derive, "MAX_SPOOL_ROWS", 2)
    invoke("telemetry", "init", home=tmp_path)
    rows = [_row("skill.user_typed", name, envelope_id=name) for name in ("a", "b", "c")]
    _write_spool(tmp_path, rows)
    result = invoke("telemetry", "top", "--source", "spool", home=tmp_path)
    assert "reading stopped at a limit" in result.output and "use a shorter --days" in result.output
    assert "collection started" not in result.output  # earlier data may exist: do not claim it
    payload = json.loads(
        invoke("telemetry", "top", "--source", "spool", "--json", home=tmp_path).stdout
    )
    assert payload["spool_capped"] is True


def test_unreadable_spool_files_hide_the_collection_started_note(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha")])
    (tmp_path / "telemetry" / "spool" / "20261101.jsonl").mkdir()  # could hold earlier days
    out = invoke("telemetry", "top", "--source", "spool", home=tmp_path).output
    assert "1 spool file(s) could not be read" in out and "collection started" not in out


def test_status_does_not_say_emitting_when_todays_spool_file_is_a_named_pipe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.telemetry import spool

    started(tmp_path, monkeypatch)
    today = tmp_path / "telemetry" / "spool" / spool.day_file_name(int(time.time() * 1000))
    os.mkfifo(today)
    line = status_line(invoke("telemetry", "status", home=tmp_path).stdout, "emitting")
    assert line.split(None, 1)[1].startswith("NO (") and "not a plain file" in line


def test_enable_refuses_to_write_an_identity_file_the_hook_would_then_refuse_to_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch, enable=False)
    path = tmp_path / "telemetry" / "identity.json"
    data = json.loads(path.read_text())
    data["x"] = [[]] * 12000  # a few KB compact, far over the cap once written with indent=2
    path.write_text(json.dumps(data))
    before = path.read_text()
    result = invoke("telemetry", "enable", home=tmp_path)
    assert result.exit_code != 0 and "ON" not in result.stdout
    assert path.read_text() == before  # nothing was written


# --- `top` reads the session files by default, like `unused` ------------------------------


def test_top_reads_the_session_files_when_no_source_is_given(tmp_path: Path) -> None:
    root = _transcripts(tmp_path / "projects")
    result = invoke("telemetry", "top", "--projects-dir", str(root))
    assert result.exit_code == 0 and "alpha" in result.stdout
    payload = json.loads(invoke("telemetry", "top", "--projects-dir", str(root), "--json").stdout)
    assert payload["source"] == "transcripts"


def test_top_by_default_needs_no_state_directory_and_creates_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _transcripts(tmp_path / "projects")
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "never-created"))
    result = invoke("telemetry", "top", "--projects-dir", str(root))
    assert result.exit_code == 0 and "telemetry init" not in result.output
    assert not (tmp_path / "never-created").exists()


def test_the_spool_is_still_there_when_asked_for(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "from-the-spool")])
    result = invoke("telemetry", "top", "--source", "spool", home=tmp_path)
    assert "from-the-spool" in result.stdout


@pytest.mark.parametrize("command", ["top", "unused"])
def test_home_means_nothing_for_the_session_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    """After the default changed, `--home` alone must not silently read something else.

    Whatever machine runs this: there is no Claude config directory, so the refusal has to come
    before anything looks for one (a CI runner has no ~/.claude).
    """
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "no-claude-here"))
    result = invoke("telemetry", command, home=tmp_path)
    shown = ANSI_CODES.sub("", result.output)
    assert result.exit_code == 2 and "--home" in shown and "spool" in shown


def flattened_help(*command: str) -> str:
    """The help with colours, the table's box characters and line breaks taken out."""
    shown = ANSI_CODES.sub("", invoke(*command, "--help").output)
    return " ".join(re.sub(r"[│╭╮╰╯─]", " ", shown).split())


def test_the_help_names_the_default_source() -> None:
    assert "[default: transcripts]" in flattened_help("telemetry", "top")


@pytest.mark.parametrize("command", ["top", "unused"])
def test_the_help_of_home_says_it_only_goes_with_the_spool(command: str) -> None:
    assert "only with --source spool" in flattened_help("telemetry", command)


@pytest.mark.parametrize("linked", ["telemetry", "spool"])
def test_status_does_not_say_emitting_through_a_linked_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, linked: str
) -> None:
    started(tmp_path, monkeypatch)
    outside = tmp_path / "outside"
    outside.mkdir()
    target = tmp_path / "telemetry" if linked == "telemetry" else tmp_path / "telemetry" / "spool"
    if linked == "telemetry":
        moved = tmp_path / "moved-telemetry"
        target.rename(moved)
        target.symlink_to(moved)
    else:
        target.rmdir()
        target.symlink_to(outside)
    line = status_line(invoke("telemetry", "status", home=tmp_path).stdout, "emitting")
    assert line.split(None, 1)[1].startswith("NO (") and "symlink" in line


def test_status_does_not_say_emitting_when_todays_spool_file_has_a_second_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.telemetry import spool

    started(tmp_path, monkeypatch)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep\n")
    os.link(victim, tmp_path / "telemetry" / "spool" / spool.day_file_name(int(time.time() * 1000)))
    line = status_line(invoke("telemetry", "status", home=tmp_path).stdout, "emitting")
    assert line.split(None, 1)[1].startswith("NO (") and "single name" in line


def test_enable_says_so_when_the_hook_would_not_write_yet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch, enable=False)
    spool_dir = tmp_path / "telemetry" / "spool"
    spool_dir.rmdir()
    spool_dir.symlink_to(tmp_path)  # a folder the hook refuses to write through
    result = invoke("telemetry", "enable", home=tmp_path)
    assert result.exit_code == 0 and "Collection is ON" in result.output
    assert "would not write yet" in result.output and "symlink" in result.output


def test_enable_stays_quiet_when_the_hook_would_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started(tmp_path, monkeypatch, enable=False)
    result = invoke("telemetry", "enable", home=tmp_path)
    assert result.exit_code == 0 and "would not write" not in result.output


# --- scan hash says what it skipped; --verify will not vouch for what the hash cannot see ---


def _with_a_link(tmp_path: Path, name: str = "link.md") -> Path:
    root = _basic(tmp_path)
    (root / name).symlink_to(root / "SKILL.md")  # a symlink is skipped: the hash does not change
    return root


def test_scan_hash_says_which_symlinks_are_not_part_of_the_hash(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", "hash", str(_with_a_link(tmp_path))])
    assert result.exit_code == 0 and result.stdout.startswith(BASIC_HASH)
    assert "1 symlink(s)" in result.output and "link.md" in result.output
    assert "not part of this hash" in result.output


def test_scan_hash_is_quiet_when_nothing_was_skipped(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", "hash", str(_basic(tmp_path))])
    assert result.exit_code == 0 and "symlink" not in result.output
    assert "special" not in result.output


def test_scan_hash_escapes_the_names_it_lists_as_skipped(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", "hash", str(_with_a_link(tmp_path, "a\x1b[2Jb"))])
    assert "\x1b" not in result.output and "a\\x1b[2Jb" in result.output


def test_scan_hash_json_counts_symlinks_and_special_files(tmp_path: Path) -> None:
    root = _with_a_link(tmp_path)
    os.mkfifo(root / "pipe")
    data = json.loads(runner.invoke(app, ["scan", "hash", str(root), "--json"]).stdout)
    assert data["symlinks_skipped"] == 1 and data["special_skipped"] == 1
    assert data["folder_hash"] == BASIC_HASH


def test_verify_refuses_a_folder_with_links_because_a_change_behind_them_would_pass(
    tmp_path: Path,
) -> None:
    root = _with_a_link(tmp_path)
    result = runner.invoke(app, ["scan", "hash", str(root), "--verify", BASIC_HASH])
    assert result.exit_code == 1 and "--allow-links" in result.output
    assert "MISMATCH" not in result.output
    data = json.loads(
        runner.invoke(app, ["scan", "hash", str(root), "--verify", BASIC_HASH, "--json"]).stdout
    )
    assert data["verified"] is None and data["refused"] == "links_not_covered"


def test_verify_refuses_a_folder_with_a_special_file_too(tmp_path: Path) -> None:
    root = _basic(tmp_path)
    os.mkfifo(root / "pipe")
    result = runner.invoke(app, ["scan", "hash", str(root), "--verify", BASIC_HASH])
    assert result.exit_code == 1 and "--allow-links" in result.output


def test_allow_links_verifies_the_regular_files_only(tmp_path: Path) -> None:
    root = _with_a_link(tmp_path)
    ok = runner.invoke(app, ["scan", "hash", str(root), "--verify", BASIC_HASH, "--allow-links"])
    assert ok.exit_code == 0
    bad = runner.invoke(app, ["scan", "hash", str(root), "--verify", "0" * 64, "--allow-links"])
    assert bad.exit_code == 1 and "MISMATCH" in bad.output


def test_a_change_behind_a_symlink_is_not_seen_by_the_hash_but_is_refused_by_verify(
    tmp_path: Path,
) -> None:
    """The reason for the refusal: swap what a link points at, the hash stays the same."""
    outside = tmp_path / "outside.sh"
    outside.write_text("echo harmless\n")
    root = _basic(tmp_path / "skill")
    (root / "run.sh").symlink_to(outside)
    before = json.loads(runner.invoke(app, ["scan", "hash", str(root), "--json"]).stdout)
    outside.write_text("echo harmful\n")
    after = json.loads(runner.invoke(app, ["scan", "hash", str(root), "--json"]).stdout)
    assert before["folder_hash"] == after["folder_hash"]  # the hash cannot see it
    refused = runner.invoke(app, ["scan", "hash", str(root), "--verify", before["folder_hash"]])
    assert refused.exit_code == 1  # so verify does not vouch for it


def test_scan_hash_keeps_stdout_to_the_hash_line_and_puts_its_notes_on_stderr(
    tmp_path: Path,
) -> None:
    result = runner.invoke(app, ["scan", "hash", str(_with_a_link(tmp_path))])
    assert result.stdout.strip().splitlines() == [result.stdout.strip().splitlines()[0]]
    assert result.stdout.startswith(BASIC_HASH)
    assert "symlink" in result.stderr and "symlink" not in result.stdout


def test_scan_hash_json_prints_no_note_on_stderr(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", "hash", str(_with_a_link(tmp_path)), "--json"])
    assert result.stderr == "" and json.loads(result.stdout)["symlinks_skipped"] == 1


def test_scan_hash_names_the_first_three_skipped_entries_in_order_and_says_there_are_more(
    tmp_path: Path,
) -> None:
    root = _basic(tmp_path)
    for name in ("zz", "dd", "aa", "mm"):
        (root / name).symlink_to(root / "SKILL.md")
    note = runner.invoke(app, ["scan", "hash", str(root)]).stderr
    assert "4 symlink(s)" in note and "aa, dd, mm ..." in note and "zz" not in note


def test_a_refusal_goes_to_stderr_and_is_not_called_a_mismatch(tmp_path: Path) -> None:
    root = _with_a_link(tmp_path)
    result = runner.invoke(app, ["scan", "hash", str(root), "--verify", "0" * 64])
    assert result.exit_code == 1 and "refused" in result.stderr
    assert "refused" not in result.stdout and "MISMATCH" not in result.output


def test_scan_hash_lists_skipped_symlinks_and_special_files_together_in_order(
    tmp_path: Path,
) -> None:
    root = _basic(tmp_path)
    (root / "zz").symlink_to(root / "SKILL.md")
    os.mkfifo(root / "aa")
    note = runner.invoke(app, ["scan", "hash", str(root)]).stderr
    assert "1 symlink(s) and 1 special file(s)" in note and "aa, zz" in note

"""The `yakiire` command line: consent, hook printing, status, the usage table and scan hash."""

import json
import stat
import time
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from yakiire.cli import app
from yakiire.telemetry import privacy

runner = CliRunner()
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
    table = invoke("telemetry", "top", home=tmp_path).stdout.splitlines()
    names = [line.split()[0] for line in table[1:] if line.strip()]
    assert names[:3] == ["alpha", "beta", "gamma"]
    gamma = next(line for line in table if line.startswith("gamma")).split()
    assert gamma[1:] == ["0", "0", "0", "1", "0"]  # one attempt, no usage


def test_top_json(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha")])
    payload = json.loads(invoke("telemetry", "top", "--json", home=tmp_path).stdout)
    assert payload["skills"] == [
        {"skill": "alpha", "usage": 1, "agent": 0, "user": 1, "attempts": 0, "users": 1}
    ]
    assert payload["window_days"] == 28
    assert payload["unreadable_lines"] == 0


def test_top_limit_and_empty_window(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    _write_spool(tmp_path, [_row("skill.user_typed", "alpha"), _row("skill.user_typed", "beta")])
    limited = invoke("telemetry", "top", "--limit", "1", home=tmp_path).stdout.splitlines()
    assert len([line for line in limited if line.strip()]) == 2  # header plus one row
    empty = tmp_path / "empty"
    invoke("telemetry", "init", home=empty)
    assert "no skill invocations" in invoke("telemetry", "top", home=empty).stdout


def test_top_refuses_measures_that_do_not_exist_yet(tmp_path: Path) -> None:
    invoke("telemetry", "init", home=tmp_path)
    result = invoke("telemetry", "top", "--by", "cost", home=tmp_path)
    assert result.exit_code == 2


def test_top_without_a_spool_says_so(tmp_path: Path) -> None:
    result = invoke("telemetry", "top", home=tmp_path / "nowhere")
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

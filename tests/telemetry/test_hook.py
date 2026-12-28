"""The emitter's projection and its failure behaviour (S05 T1 golden and failure injection)."""

import io
import json
import os
import re
import stat
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from tests.core.redact_helpers import github_token, survivors
from tests.telemetry.hang_guard import within
from yakiire.telemetry import hook, privacy

NOW_MS = 1_795_687_203_600  # 2026-11-26T10:00:03.600Z
ENVELOPE_ID = "01JD0000000000000000000001"
SHA = "a" * 64
SESSION = "391f3fdd-ec91-41a6-9d59-be5834a03a5c"
PROMPT = "297d0420-186a-4a8c-b1ad-9c1a72006e91"
TOOL_USE = "toolu_bdrk_01YWvH4NCejbEBkLmBAgHesf"


def context(**overrides: Any) -> hook.EmitterContext:
    values: dict[str, Any] = {
        "agent": "claude-code",
        "user_ref": "ur-1",
        "now_ms": NOW_MS,
        "envelope_id": ENVELOPE_ID,
        "installed": {"probe-skill": {"version": "1.2.0", "sha256": SHA}},
    }
    values.update(overrides)
    return hook.EmitterContext(**values)


PRE_TOOL_USE: dict[str, Any] = {
    "session_id": SESSION,
    "prompt_id": PROMPT,
    "hook_event_name": "PreToolUse",
    "tool_name": "Skill",
    "tool_input": {"skill": "probe-skill"},
    "tool_use_id": TOOL_USE,
    "cwd": "/Users/someone/project",
    "transcript_path": "/Users/someone/.claude/projects/p/s.jsonl",
    "permission_mode": "default",
    "effort": "high",
}

# S05 section 6, T1: the exact line the spec expects for the payload above.
T1_LINE = (
    '{"schema":1,"envelope_id":"01JD0000000000000000000001",'
    '"emitted_at":"2026-11-26T10:00:03.600Z","agent":"claude-code","event":"skill.agent_chosen",'
    f'"session_id":"{SESSION}","prompt_id":"{PROMPT}","tool_use_id":"{TOOL_USE}",'
    f'"skill":"probe-skill","skill_version":"1.2.0","skill_sha256":"{SHA}",'
    '"has_args":false,"args_len":0,"user_ref":"ur-1","is_eval":false}\n'
)


def project(payload: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    envelope = hook.build_envelope(payload, context(**overrides))
    assert envelope is not None
    return dict(envelope)


# --- the golden ---------------------------------------------------------------------------------


def test_t1_golden_projection_is_byte_exact() -> None:
    envelope = hook.build_envelope(PRE_TOOL_USE, context())
    assert envelope is not None
    assert hook.serialize(envelope) == T1_LINE.encode()


def test_a_leading_slash_on_a_model_chosen_skill_name_is_dropped() -> None:
    """The same normalisation the transcript reader uses, so both measures name a skill alike."""
    payload = {**PRE_TOOL_USE, "tool_input": {"skill": "/probe-skill"}}
    assert project(payload)["skill"] == "probe-skill"


def test_t1_typed_variant_never_carries_the_text() -> None:
    typed = {
        "session_id": SESSION,
        "prompt_id": PROMPT,
        "hook_event_name": "UserPromptExpansion",
        "expansion_type": "slash_command",
        "command_name": "probe-skill",
        "command_args": "my secret CANARY-1",
        "command_source": "projectSettings",
        "prompt": "/probe-skill my secret CANARY-1",
    }
    envelope = project(typed)
    assert envelope["event"] == "skill.user_typed"
    assert envelope["has_args"] is True
    assert envelope["args_len"] == 18
    assert envelope["command_source"] == "projectSettings"
    assert envelope["expansion_type"] == "slash_command"
    line = hook.serialize(envelope)
    assert line is not None
    assert b"CANARY-1" not in line


# --- the event mapping --------------------------------------------------------------------------


def test_post_tool_use_is_skill_loaded_with_success_and_duration() -> None:
    payload = {
        **PRE_TOOL_USE,
        "hook_event_name": "PostToolUse",
        "tool_response": {"success": True, "commandName": "probe-skill"},
        "duration_ms": 5,
    }
    envelope = project(payload)
    assert envelope["event"] == "skill.loaded"
    assert envelope["success"] is True
    assert envelope["duration_ms"] == 5
    assert "commandName" not in json.dumps(envelope)


def test_post_tool_use_failure_is_skill_load_failed() -> None:
    envelope = project({**PRE_TOOL_USE, "hook_event_name": "PostToolUseFailure"})
    assert envelope["event"] == "skill.load_failed"


def test_other_tools_only_become_tool_called_before_use() -> None:
    bash = {**PRE_TOOL_USE, "tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}
    envelope = project(bash)
    assert envelope["event"] == "tool.called"
    assert envelope["tool_name"] == "Bash"
    assert "skill" not in envelope
    assert "rm -rf" not in json.dumps(envelope)
    assert hook.build_envelope({**bash, "hook_event_name": "PostToolUse"}, context()) is None
    assert hook.build_envelope({**bash, "hook_event_name": "PostToolUseFailure"}, context()) is None


def test_a_skill_call_never_becomes_tool_called_even_with_all_tools_installed() -> None:
    """With --all-tools both PreToolUse groups match; the mapping must not depend on that."""
    assert project(PRE_TOOL_USE)["event"] == "skill.agent_chosen"


def test_mcp_server_name_is_kept_as_a_safe_name() -> None:
    mcp = {**PRE_TOOL_USE, "tool_name": "mcp__x__y", "mcp_server": {"name": "my-server"}}
    assert project(mcp)["mcp_server"] == "my-server"
    odd = {**mcp, "mcp_server": {"name": "bad name; drop"}}
    assert str(project(odd)["mcp_server"]).startswith("invalid:")


def test_mcp_prompt_expansions_are_dropped() -> None:
    payload = {
        "session_id": SESSION,
        "hook_event_name": "UserPromptExpansion",
        "expansion_type": "mcp_prompt",
    }
    assert hook.build_envelope(payload, context()) is None


@pytest.mark.parametrize(
    ("payload", "event", "extra"),
    [
        (
            {"hook_event_name": "SessionStart", "source": "resume", "model": "claude-sonnet-5-5"},
            "session.started",
            {"source": "resume", "model": "claude-sonnet-5-5"},
        ),
        (
            {"hook_event_name": "SessionEnd", "reason": "clear"},
            "session.ended",
            {"reason": "clear"},
        ),
        (
            {"hook_event_name": "SubagentStart", "agent_id": "agent-1", "agent_type": "Explore"},
            "subagent.started",
            {"agent_id": "agent-1", "agent_type": "Explore"},
        ),
        (
            {"hook_event_name": "SubagentStop", "agent_id": "agent-1", "agent_type": "Explore"},
            "subagent.stopped",
            {"agent_id": "agent-1", "agent_type": "Explore"},
        ),
        (
            {
                "hook_event_name": "PreSkillShellCommand",
                "command_name": "probe-skill",
                "command_source": "plugin",
                "invoked_by": "user",
                "tool_use_id": "toolu_1",
            },
            "skill.shell_injected",
            {
                "skill": "probe-skill",
                "command_source": "plugin",
                "invoked_by": "user",
                "tool_use_id": "toolu_1",
            },
        ),
    ],
)
def test_session_subagent_and_shell_events(
    payload: dict[str, Any], event: str, extra: dict[str, Any]
) -> None:
    envelope = project({"session_id": SESSION, **payload})
    assert envelope["event"] == event
    for key, value in extra.items():
        assert envelope[key] == value


def test_unknown_events_and_missing_sessions_are_skipped() -> None:
    assert (
        hook.build_envelope({"session_id": SESSION, "hook_event_name": "Notification"}, context())
        is None
    )
    assert hook.build_envelope({"hook_event_name": "SessionStart"}, context()) is None
    assert (
        hook.build_envelope(
            {"session_id": "has space", "hook_event_name": "SessionStart"}, context()
        )
        is None
    )
    assert hook.build_envelope({}, context()) is None


def test_an_unlisted_invoker_is_dropped() -> None:
    payload = {
        "session_id": SESSION,
        "hook_event_name": "PreSkillShellCommand",
        "command_name": "s",
        "invoked_by": "some free text",
    }
    assert "invoked_by" not in project(payload)


# --- names, versions, flags -----------------------------------------------------------------------


def test_a_hostile_skill_name_is_hashed() -> None:
    bad = {**PRE_TOOL_USE, "tool_input": {"skill": "x y; rm"}}
    assert str(project(bad)["skill"]).startswith("invalid:")


def test_installed_stamp_adds_version_and_hash_only_when_known_and_valid() -> None:
    unknown = {**PRE_TOOL_USE, "tool_input": {"skill": "other-skill"}}
    assert "skill_version" not in project(unknown)
    bad_sha = {"probe-skill": {"version": "1.2.0", "sha256": "not-a-hash"}}
    envelope = project(PRE_TOOL_USE, installed=bad_sha)
    assert envelope["skill_version"] == "1.2.0"
    assert "skill_sha256" not in envelope


def test_team_is_included_when_set() -> None:
    assert project(PRE_TOOL_USE, team="platform")["team"] == "platform"


def test_args_are_measured_never_stored() -> None:
    with_args = {
        **PRE_TOOL_USE,
        "tool_input": {"skill": "probe-skill", "args": "ssh key pass phrase"},
    }
    envelope = project(with_args)
    assert envelope["has_args"] is True
    assert envelope["args_len"] == len("ssh key pass phrase")
    line = hook.serialize(envelope)
    assert line is not None
    assert b"pass phrase" not in line


def test_empty_args_do_not_count() -> None:
    empty = {**PRE_TOOL_USE, "tool_input": {"skill": "probe-skill", "args": ""}}
    envelope = project(empty)
    assert envelope["has_args"] is True  # the key is present, as the spec says
    assert envelope["args_len"] == 0


def test_envelope_keys_follow_the_allowlist_order() -> None:
    keys = list(project(PRE_TOOL_USE))
    assert keys == [k for k in privacy.ENVELOPE_FIELDS if k in keys]


def test_the_largest_envelope_stays_under_the_cap() -> None:
    name = "p" * 64 + ":" + "s" * 64
    payload = {
        **PRE_TOOL_USE,
        "tool_input": {"skill": name},
        "session_id": "s" * 64,
        "prompt_id": "p" * 64,
        "agent_id": "a" * 64,
        "tool_use_id": "t" * 96,
        "tool_response": {"success": True},
        "duration_ms": 10**9,
        "hook_event_name": "PostToolUse",
    }
    line = hook.serialize(project(payload, team="t" * 64, user_ref="u" * 64))
    assert line is not None
    assert len(line) <= privacy.MAX_ENVELOPE_BYTES


def test_an_oversized_envelope_is_refused() -> None:
    assert hook.serialize({"x": "y" * 5000}) is None


# --- eval traffic ------------------------------------------------------------


@pytest.mark.parametrize(
    ("environ", "expected"),
    [
        ({"YAKIIRE_EVAL": "1"}, True),
        ({"YAKIIRE_EVAL": "0", "PATH": "/bin"}, False),
        ({"YAKIIRE_EVAL": "true"}, False),
        ({}, False),
        ({"EVAL_YAKIIRE": "1"}, True),
        ({"EVAL_YAKIIRE": "0"}, False),
        ({"EVAL_YAKIIRE": "true"}, False),
        # Someone else's convention is not ours to act on: these used to drop real usage silently.
        ({"EVAL_DATASET": "foo"}, False),
    ],
)
def test_eval_traffic_is_only_the_explicit_switch(environ: dict[str, str], expected: bool) -> None:
    assert hook.is_eval_traffic(environ) is expected


def test_a_working_directory_under_tmp_e_is_ordinary_usage(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    emit(home, {**PRE_TOOL_USE, "cwd": "/tmp/e-abc123/work"})
    assert spooled(home)[0]["is_eval"] is False


def test_an_eval_variable_in_the_environment_is_ordinary_usage(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    emit(home, PRE_TOOL_USE, {"EVAL_DATASET": "foo"})
    assert spooled(home)[0]["is_eval"] is False


def test_the_explicit_switch_tags_the_event(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    emit(home, PRE_TOOL_USE, {"YAKIIRE_EVAL": "1"})
    assert spooled(home)[0]["is_eval"] is True


# --- ids and time ------------------------------------------------------------


def test_time_format_matches_the_core_clock() -> None:
    assert hook.format_utc_ms(NOW_MS) == "2026-11-26T10:00:03.600Z"
    assert hook.format_utc_ms(7) == "1970-01-01T00:00:00.007Z"


def test_envelope_ids_are_valid_distinct_ulids() -> None:
    from yakiire.core.ids import is_ulid, ulid_timestamp_ms

    made = {hook.new_envelope_id(NOW_MS) for _ in range(200)}
    assert len(made) == 200
    assert all(is_ulid(v) and ulid_timestamp_ms(v) == NOW_MS for v in made)


# --- run(): the whole path and its failure behaviour ----------------------------------------


def make_home(tmp_path: Path, *, enabled: bool = True, team: str | None = None) -> Path:
    home = tmp_path / "home"
    (home / "telemetry" / "spool").mkdir(parents=True)
    identity = {"schema": 1, "user_ref": "ur-" + "0" * 32, "team": team, "enabled": enabled}
    (home / "telemetry" / "identity.json").write_text(json.dumps(identity))
    return home


def spooled(home: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted((home / "telemetry" / "spool").glob("*.jsonl")):
        rows.extend(json.loads(line) for line in path.read_text().splitlines())
    return rows


def emit(home: Path, payload: object, environ: dict[str, str] | None = None) -> int:
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return hook.run(raw, str(home), environ=environ or {}, now_ms=NOW_MS)


def test_a_normal_event_is_spooled_once(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = make_home(tmp_path)
    assert emit(home, PRE_TOOL_USE) == 0
    [row] = spooled(home)
    assert row["event"] == "skill.agent_chosen"
    assert row["user_ref"] == "ur-" + "0" * 32
    assert row["is_eval"] is False
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_the_team_from_identity_is_stamped(tmp_path: Path) -> None:
    home = make_home(tmp_path, team="platform")
    emit(home, PRE_TOOL_USE)
    assert spooled(home)[0]["team"] == "platform"


def test_installed_skills_file_adds_the_version(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    (home / "state").mkdir()
    (home / "state" / "installed-skills.json").write_text(
        json.dumps({"schema": 1, "skills": {"probe-skill": {"version": "2.0.0", "sha256": SHA}}})
    )
    emit(home, PRE_TOOL_USE)
    row = spooled(home)[0]
    assert row["skill_version"] == "2.0.0"
    assert row["skill_sha256"] == SHA


def test_a_broken_installed_skills_file_does_not_stop_the_event(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    (home / "state").mkdir()
    (home / "state" / "installed-skills.json").write_text("{not json")
    assert emit(home, PRE_TOOL_USE) == 0
    assert "skill_version" not in spooled(home)[0]


def test_bad_json_writes_a_content_free_error_and_no_event(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    assert emit(home, b"{") == 0
    assert spooled(home) == []
    lines = (home / "telemetry" / "emitter-errors.jsonl").read_text().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0]) == {"ts": "2026-11-26T10:00:03.600Z", "err": "bad_json"}


@pytest.mark.parametrize("raw", [b"[]", b"5", b'"text"', b"null", b""])
def test_json_that_is_not_an_object_is_bad_json(tmp_path: Path, raw: bytes) -> None:
    home = make_home(tmp_path)
    assert emit(home, raw) == 0
    assert spooled(home) == []
    assert (home / "telemetry" / "emitter-errors.jsonl").exists()


def test_an_oversized_payload_is_refused_without_parsing(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    assert emit(home, b" " * (hook.MAX_STDIN_BYTES + 1)) == 0
    assert spooled(home) == []


def error_kinds(home: Path) -> list[str]:
    """The `err` of every line in the emitter's error file, in order."""
    path = home / "telemetry" / "emitter-errors.jsonl"
    if not path.exists():
        return []
    kinds = [json.loads(line)["err"] for line in path.read_text().splitlines()]
    assert set(kinds) <= set(hook.ERROR_KINDS)  # `status` counts these by name
    return kinds


def test_an_oversized_payload_is_labelled_for_what_it_is(tmp_path: Path) -> None:
    """It is not bad JSON: it was never parsed. The label tells the owner which problem it is."""
    home = make_home(tmp_path)
    assert emit(home, b" " * (hook.MAX_STDIN_BYTES + 1)) == 0
    assert error_kinds(home) == ["stdin_too_big"]


@pytest.mark.parametrize("damage", [b"{not json", b"[1]", b"", b"\xff\xfe"])
def test_a_damaged_identity_file_is_recorded_not_silent(tmp_path: Path, damage: bytes) -> None:
    home = make_home(tmp_path)
    (home / "telemetry" / "identity.json").write_bytes(damage)
    assert emit(home, PRE_TOOL_USE) == 0
    assert spooled(home) == []
    assert error_kinds(home) == ["identity_unreadable"]


@pytest.mark.parametrize("user_ref", [None, 5, "", "has space", "x" * 200])
def test_consent_without_a_usable_user_reference_is_recorded(
    tmp_path: Path, user_ref: object
) -> None:
    home = make_home(tmp_path)
    identity = {"schema": 1, "user_ref": user_ref, "team": None, "enabled": True}
    (home / "telemetry" / "identity.json").write_text(json.dumps(identity))
    assert emit(home, PRE_TOOL_USE) == 0
    assert spooled(home) == []
    assert error_kinds(home) == ["identity_invalid"]


def test_consent_off_stays_silent_even_with_a_bad_user_reference(tmp_path: Path) -> None:
    home = make_home(tmp_path, enabled=False)
    identity = {"schema": 1, "user_ref": 5, "team": None, "enabled": False}
    (home / "telemetry" / "identity.json").write_text(json.dumps(identity))
    assert emit(home, PRE_TOOL_USE) == 0
    assert error_kinds(home) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write to a read-only directory")
def test_an_unwritable_spool_is_recorded_in_the_error_file(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    spool_dir = home / "telemetry" / "spool"
    spool_dir.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        assert emit(home, PRE_TOOL_USE) == 0
    finally:
        spool_dir.chmod(stat.S_IRWXU)
    assert error_kinds(home) == ["spool_write_failed"]


def test_an_unexpected_failure_is_recorded_without_its_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Failure injection: whatever the exception says is never copied into the file."""
    home = make_home(tmp_path)

    def explode(payload: object, ctx: object) -> None:
        raise RuntimeError("boom with a private path /Users/someone/secret-project")

    monkeypatch.setattr(hook, "build_envelope", explode)
    assert emit(home, PRE_TOOL_USE) == 0
    assert error_kinds(home) == ["internal_error"]
    text = (home / "telemetry" / "emitter-errors.jsonl").read_text()
    assert "boom" not in text and "secret-project" not in text
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_an_unexpected_failure_with_collection_opted_out_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = make_home(tmp_path)

    def explode(payload: object, ctx: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(hook, "build_envelope", explode)
    assert emit(home, PRE_TOOL_USE, {"DO_NOT_TRACK": "1"}) == 0
    assert error_kinds(home) == []


def test_a_broken_error_file_cannot_make_the_emitter_fail(tmp_path: Path) -> None:
    """The error file is itself unwritable (it is a directory): still exit 0, still silent."""
    home = make_home(tmp_path)
    (home / "telemetry" / "emitter-errors.jsonl").mkdir()
    (home / "telemetry" / "identity.json").write_text("{not json")
    assert emit(home, PRE_TOOL_USE) == 0
    assert spooled(home) == []


@pytest.mark.parametrize("environ", [{"DO_NOT_TRACK": "1"}, {"YAKIIRE_TELEMETRY": "off"}])
def test_opt_out_writes_nothing_at_all(tmp_path: Path, environ: dict[str, str]) -> None:
    home = make_home(tmp_path)
    assert emit(home, PRE_TOOL_USE, environ) == 0
    assert spooled(home) == []
    assert not (home / "telemetry" / "emitter-errors.jsonl").exists()
    assert not (home / "telemetry" / "dropped.count").exists()


def test_do_not_track_other_than_1_does_not_opt_out(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    emit(home, PRE_TOOL_USE, {"DO_NOT_TRACK": "0"})
    assert len(spooled(home)) == 1


def test_consent_off_or_missing_identity_writes_nothing(tmp_path: Path) -> None:
    off = make_home(tmp_path / "a", enabled=False)
    assert emit(off, PRE_TOOL_USE) == 0
    assert spooled(off) == []
    nowhere = tmp_path / "b"
    assert emit(nowhere, PRE_TOOL_USE) == 0
    assert not nowhere.exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write to a read-only directory")
def test_an_unwritable_spool_still_returns_0(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    home = make_home(tmp_path)
    spool_dir = home / "telemetry" / "spool"
    spool_dir.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        assert emit(home, PRE_TOOL_USE) == 0
    finally:
        spool_dir.chmod(stat.S_IRWXU)
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_double_fire_makes_two_envelopes_with_distinct_ids(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    emit(home, PRE_TOOL_USE)
    emit(home, PRE_TOOL_USE)
    first, second = spooled(home)
    assert first["envelope_id"] != second["envelope_id"]
    assert first["tool_use_id"] == second["tool_use_id"]


def test_a_secret_in_any_text_field_never_reaches_the_spool(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    secret = github_token()
    payload = {
        **PRE_TOOL_USE,
        "prompt": f"use {secret}",
        "last_assistant_message": secret,
        "compact_summary": secret,
        "error": secret,
        "tool_input": {"skill": "probe-skill", "args": secret, "file_path": f"/x/{secret}"},
        "tool_response": {"success": True, "output": secret},
    }
    emit(home, payload)
    text = "".join(path.read_text() for path in home.rglob("*") if path.is_file())
    assert survivors(secret, text) == []


def test_the_agent_is_stamped_from_the_flag(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    hook.run(
        json.dumps(PRE_TOOL_USE).encode(), str(home), agent="claude-code", environ={}, now_ms=NOW_MS
    )
    assert spooled(home)[0]["agent"] == "claude-code"


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["--agent", "claude-code"], "claude-code"),
        (["--agent=codex"], "codex"),
        (["--agent", "bad agent"], "claude-code"),
        (["--agent"], "claude-code"),
        ([], "claude-code"),
    ],
)
def test_agent_flag_parsing(args: list[str], expected: str) -> None:
    assert hook._agent_from_args(args) == expected


# --- audit findings: odd state files and where the hook looks for its state -----------------------


def test_a_named_pipe_in_place_of_identity_does_not_block_the_hook(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    identity = home / "telemetry" / "identity.json"
    identity.unlink()
    os.mkfifo(identity)
    with within(10):
        assert emit(home, PRE_TOOL_USE) == 0
    assert error_kinds(home) == ["identity_unreadable"] and spooled(home) == []


def test_a_named_pipe_in_place_of_installed_skills_does_not_lose_the_event(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    (home / "state").mkdir()
    os.mkfifo(home / "state" / "installed-skills.json")
    with within(10):
        assert emit(home, PRE_TOOL_USE) == 0
    [row] = spooled(home)
    assert "skill_version" not in row


def test_an_identity_file_over_the_cap_is_refused_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hook, "MAX_IDENTITY_BYTES", 100)
    home = make_home(tmp_path)
    (home / "telemetry" / "identity.json").write_bytes(b" " * 101)
    assert emit(home, PRE_TOOL_USE) == 0
    assert error_kinds(home) == ["identity_unreadable"]


def test_the_identity_cap_is_generous_for_a_real_file_and_far_below_a_memory_problem() -> None:
    """A real identity file is a few hundred bytes."""
    assert 4 * 1024 <= hook.MAX_IDENTITY_BYTES <= 1024 * 1024


def test_a_tilde_in_yakiire_home_is_expanded_like_the_cli_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.core.config import home_dir

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("YAKIIRE_HOME", "~/state")
    assert Path(hook._home()) == home_dir() == tmp_path / "state"


def test_a_relative_yakiire_home_falls_back_to_the_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("YAKIIRE_HOME", "relative/dir")
    assert hook._home() == str(tmp_path / ".yakiire")


def test_the_home_argument_beats_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "from-env"))
    chosen = tmp_path / "from-arg"
    assert hook._home(["--agent", "claude-code", "--home", str(chosen)]) == str(chosen)
    assert hook._home(["--home=" + str(chosen)]) == str(chosen)


def test_a_relative_home_argument_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "from-env"))
    assert hook._home(["--home", "relative"]) == str(tmp_path / "from-env")


def test_main_writes_into_the_home_it_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = make_home(tmp_path)
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    monkeypatch.delenv("YAKIIRE_TELEMETRY", raising=False)
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "somewhere-else"))
    stdin = types.SimpleNamespace(buffer=io.BytesIO(json.dumps(PRE_TOOL_USE).encode()))
    monkeypatch.setattr(sys, "stdin", stdin)
    assert hook.main(["--agent", "claude-code", "--home", str(home)]) == 0
    assert len(spooled(home)) == 1


# --- state-directory hardening: what stands where the hook writes -----------------------

TODAYS_SPOOL_FILE = "20261126.jsonl"  # the UTC day of NOW_MS


def test_a_named_pipe_at_todays_spool_file_does_not_block_the_hook(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    os.mkfifo(home / "telemetry" / "spool" / TODAYS_SPOOL_FILE)
    with within(5):
        assert emit(home, PRE_TOOL_USE) == 0
    assert error_kinds(home) == ["spool_write_failed"]


def test_a_symlink_at_todays_spool_file_is_not_followed(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep\n")
    (home / "telemetry" / "spool" / TODAYS_SPOOL_FILE).symlink_to(victim)
    assert emit(home, PRE_TOOL_USE) == 0
    assert victim.read_text() == "keep\n"
    assert error_kinds(home) == ["spool_write_failed"]


def test_an_installed_skills_file_over_the_cap_is_ignored_not_parsed(tmp_path: Path) -> None:
    """The hook parses this file on every event; a crafted 8 MiB one used to cost 120+ ms."""
    home = make_home(tmp_path)
    (home / "state").mkdir()
    skills = {"probe-skill": {"version": "1.0.0", "sha256": SHA}}
    body = json.dumps({"skills": skills}).encode()
    (home / "state" / "installed-skills.json").write_bytes(
        body + b" " * (hook.MAX_STATE_BYTES + 1 - len(body))
    )
    assert emit(home, PRE_TOOL_USE) == 0
    [row] = spooled(home)
    assert "skill_version" not in row


def test_the_installed_skills_cap_is_generous_for_a_real_file_and_small_for_the_hot_path() -> None:
    """A registry of a few hundred skills is tens of KB; the hook parses it on every event."""
    assert 256 * 1024 <= hook.MAX_STATE_BYTES <= 1024 * 1024


DEEP = b"[" * 20_000 + b"]" * 20_000  # valid JSON; far deeper than Python 3.12 and 3.13 will parse


def test_a_deeply_nested_identity_file_is_recorded_not_silently_fatal(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    (home / "telemetry" / "identity.json").write_bytes(DEEP)
    assert emit(home, PRE_TOOL_USE) == 0
    assert error_kinds(home) == ["identity_unreadable"] and spooled(home) == []


def test_a_deeply_nested_installed_skills_file_is_ignored_like_any_other_garbage(
    tmp_path: Path,
) -> None:
    home = make_home(tmp_path)
    (home / "state").mkdir()
    (home / "state" / "installed-skills.json").write_bytes(DEEP)
    assert emit(home, PRE_TOOL_USE) == 0
    [row] = spooled(home)
    assert "skill_version" not in row and error_kinds(home) == []


def test_an_installed_skills_file_of_exactly_the_cap_is_still_read(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    (home / "state").mkdir()
    body = json.dumps({"skills": {"probe-skill": {"version": "1.0.0", "sha256": SHA}}}).encode()
    padded = body + b" " * (hook.MAX_STATE_BYTES - len(body))
    assert len(padded) == hook.MAX_STATE_BYTES
    (home / "state" / "installed-skills.json").write_bytes(padded)
    assert emit(home, PRE_TOOL_USE) == 0
    [row] = spooled(home)
    assert row["skill_version"] == "1.0.0"


def test_the_error_log_stops_growing_at_its_cap(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    log = home / "telemetry" / "emitter-errors.jsonl"
    log.write_bytes(b"x" * (hook.ERROR_LOG_CAP - 10))
    for _ in range(5):
        assert emit(home, b"{not json") == 0  # each writes a 40-byte error line, if it can
    assert log.stat().st_size <= hook.ERROR_LOG_CAP


# --- links above the file: the hook refuses a linked spool or telemetry directory -----------------


def test_a_symlinked_spool_directory_is_refused_and_nothing_lands_outside(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (home / "telemetry" / "spool").rmdir()
    (home / "telemetry" / "spool").symlink_to(outside)
    assert emit(home, PRE_TOOL_USE) == 0
    assert list(outside.iterdir()) == []
    assert error_kinds(home) == ["spool_write_failed"]


def test_a_symlinked_telemetry_directory_is_refused_and_nothing_is_written(tmp_path: Path) -> None:
    real = make_home(tmp_path)  # a complete, enabled state directory
    home = tmp_path / "linked-home"
    (home / "state").mkdir(parents=True)
    (home / "telemetry").symlink_to(real / "telemetry")
    assert emit(home, PRE_TOOL_USE) == 0
    assert list((real / "telemetry" / "spool").iterdir()) == []
    assert not (real / "telemetry" / "emitter-errors.jsonl").exists()


def test_a_hard_link_at_todays_spool_file_is_refused_and_left_alone(tmp_path: Path) -> None:
    home = make_home(tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep\n")
    os.link(victim, home / "telemetry" / "spool" / TODAYS_SPOOL_FILE)
    assert emit(home, PRE_TOOL_USE) == 0
    assert victim.read_text() == "keep\n"
    assert error_kinds(home) == ["spool_write_failed"]


def test_the_state_directory_itself_may_be_a_link(tmp_path: Path) -> None:
    real = make_home(tmp_path)
    link = tmp_path / "home-link"
    link.symlink_to(real)
    assert emit(link, PRE_TOOL_USE) == 0
    [row] = spooled(real)
    assert row["event"] == "skill.agent_chosen"


def test_the_hook_asks_for_linked_folders_to_be_refused_at_every_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pin the arguments: a different value would reopen the hole and no other test would notice."""
    from yakiire.telemetry import spool

    seen: dict[str, Any] = {}
    real_line, real_bytes = spool.append_line, spool.append_bytes

    def line(*args: Any, **kwargs: Any) -> bool:
        seen["line"] = kwargs
        return real_line(*args, **kwargs)

    def raw(*args: Any, **kwargs: Any) -> None:
        seen["bytes"] = kwargs
        real_bytes(*args, **kwargs)

    monkeypatch.setattr(spool, "append_line", line)
    monkeypatch.setattr(spool, "append_bytes", raw)
    home = make_home(tmp_path)
    assert emit(home, PRE_TOOL_USE) == 0 and emit(home, b"{not json") == 0
    assert seen["line"]["links_below"] == 2 and seen["line"]["dropped_links_below"] == 1
    assert seen["bytes"]["links_below"] == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permission bits")
@pytest.mark.parametrize("folder", ["", "telemetry", "telemetry/spool"])
def test_a_folder_without_the_read_bit_loses_the_event_and_status_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str
) -> None:
    """The hook now opens each folder on the way to its file, which needs the read bit."""
    from typer.testing import CliRunner

    from yakiire.cli import app

    home = make_home(tmp_path)
    target = home / folder if folder else home
    target.chmod(0o300)
    try:
        assert emit(home, PRE_TOOL_USE) == 0
        monkeypatch.delenv("DO_NOT_TRACK", raising=False)
        monkeypatch.delenv("YAKIIRE_TELEMETRY", raising=False)
        status = CliRunner().invoke(app, ["telemetry", "status", "--home", str(home)])
    finally:
        target.chmod(0o700)
    assert spooled(home) == []
    # Colours, the error box and line breaks (which depend on the path length and the width of
    # the terminal) are taken out before looking for the words.
    shown = re.sub(r"\x1b\[[0-9;]*m", "", status.output)
    shown = " ".join(re.sub(r"[│╭╮╰╯─]", " ", shown).split())
    # for the state folder itself the command line already refuses a folder it cannot read
    assert "no read permission" in shown or "not readable" in shown

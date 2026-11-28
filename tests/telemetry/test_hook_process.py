"""The installed `yakiire-hook` script, as Claude Code runs it: a fresh process per event.

Covers S05 T6(h) (import hygiene), the privacy canary (gate G2) and the latency gate (gate G1,
KU-S05-4). These run the real console scripts from the virtual environment, so `uv sync` must
have installed the package; a missing script is a failure, not a skip.
"""

import json
import math
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from tests.core.redact_helpers import github_token, survivors
from yakiire.telemetry import privacy, spool

SRC = Path(__file__).resolve().parent.parent.parent / "src"
BIN = Path(sys.executable).parent
HOOK = BIN / "yakiire-hook"
SESSION = "391f3fdd-ec91-41a6-9d59-be5834a03a5c"

#: G1: S05 KU-S05-4 sets the budget for the emitter's cold start.
P95_BUDGET_MS = 80.0
LATENCY_RUNS = 200


def child_env(home: Path, **extra: str) -> dict[str, str]:
    """The environment of a hook child: the caller's, minus every variable that changes behaviour.

    DO_NOT_TRACK is dropped on purpose: the emitter honours it (it is set on this machine), and a
    test that left it in would measure the early exit instead of a real emit.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if key != "DO_NOT_TRACK" and not key.startswith(("YAKIIRE_", "EVAL_"))
    }
    env["YAKIIRE_HOME"] = str(home)
    env.update(extra)
    return env


def run_hook(
    home: Path, payload: bytes | dict[str, Any], *args: str, **env_extra: str
) -> subprocess.CompletedProcess[bytes]:
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return subprocess.run(
        [str(HOOK), *args],
        input=data,
        capture_output=True,
        env=child_env(home, **env_extra),
        check=False,
    )


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """An initialised, consenting state directory created through the real CLI."""
    state = tmp_path / "state"
    env = child_env(state)
    for step in (["init"], ["enable"]):
        done = subprocess.run(
            [str(BIN / "yakiire"), "telemetry", *step], env=env, capture_output=True, check=False
        )
        assert done.returncode == 0, done.stderr.decode()
    return state


def spool_rows(home: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted((home / "telemetry" / "spool").glob("*.jsonl")):
        rows.extend(json.loads(line) for line in path.read_text().splitlines())
    return rows


SKILL_CALL: dict[str, Any] = {
    "session_id": SESSION,
    "prompt_id": "297d0420-186a-4a8c-b1ad-9c1a72006e91",
    "hook_event_name": "PreToolUse",
    "tool_name": "Skill",
    "tool_input": {"skill": "probe-skill"},
    "tool_use_id": "toolu_bdrk_01YWvH4NCejbEBkLmBAgHesf",
}


# --- the installed scripts ----------------------------------------------------------------------


def test_the_console_scripts_exist() -> None:
    for name in ("yakiire", "yk", "yakiire-hook"):
        assert (BIN / name).is_file(), f"{name} is not installed in {BIN}; run `uv sync`"


def test_yk_is_the_same_program_as_yakiire() -> None:
    result = subprocess.run(
        [str(BIN / "yk"), "--help"], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0
    assert "telemetry" in result.stdout and "scan" in result.stdout


def test_a_real_spawn_spools_one_line_and_prints_nothing(home: Path) -> None:
    done = run_hook(home, SKILL_CALL, "--agent", "claude-code")
    assert done.returncode == 0
    assert done.stdout == b"" and done.stderr == b""
    [row] = spool_rows(home)
    assert row["event"] == "skill.agent_chosen" and row["skill"] == "probe-skill"
    assert row["agent"] == "claude-code" and row["is_eval"] is False


@pytest.mark.parametrize("stdin", [b"", b"{", b"not json at all", b"[1,2]", b"\xff\xfe\x00binary"])
def test_garbage_on_stdin_never_fails_the_agent(home: Path, stdin: bytes) -> None:
    done = run_hook(home, stdin)
    assert done.returncode == 0
    assert done.stdout == b"" and done.stderr == b""
    assert spool_rows(home) == []


def run_hook_within(
    seconds: int, home: Path, payload: bytes | dict[str, Any]
) -> subprocess.CompletedProcess[bytes]:
    """`run_hook` that fails the test, instead of hanging it, when the hook waits."""
    data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return subprocess.run(
        [str(HOOK)],
        input=data,
        capture_output=True,
        env=child_env(home),
        timeout=seconds,
        check=False,
    )


def test_a_named_pipe_at_the_error_log_never_blocks_the_agent(home: Path) -> None:
    """A bad payload makes the hook write an error line; a pipe there must not hold it."""
    os.mkfifo(home / "telemetry" / "emitter-errors.jsonl")
    for payload in (b"{not json", SKILL_CALL):
        done = run_hook_within(15, home, payload)
        assert done.returncode == 0 and done.stdout == b"" and done.stderr == b""
    assert [row["event"] for row in spool_rows(home)] == ["skill.agent_chosen"]


def test_a_named_pipe_at_todays_spool_file_never_blocks_the_agent(home: Path) -> None:
    """The hook does not know the clock of the test: cover the UTC day on each side of now."""
    now_ms = int(time.time() * 1000)
    for offset_ms in (-86_400_000, 0, 86_400_000):
        os.mkfifo(home / "telemetry" / "spool" / spool.day_file_name(now_ms + offset_ms))
    done = run_hook_within(15, home, SKILL_CALL)
    assert done.returncode == 0 and done.stdout == b"" and done.stderr == b""


def test_do_not_track_in_the_child_environment_writes_nothing(home: Path) -> None:
    done = run_hook(home, SKILL_CALL, DO_NOT_TRACK="1")
    assert done.returncode == 0 and done.stdout == b""
    assert spool_rows(home) == []
    assert not (home / "telemetry" / "emitter-errors.jsonl").exists()


def test_a_tmp_e_directory_is_ordinary_usage(home: Path) -> None:
    run_hook(home, {**SKILL_CALL, "cwd": "/private/tmp/e-run42/work"})
    assert spool_rows(home)[0]["is_eval"] is False


def test_the_explicit_eval_switch_in_the_child_environment_tags_the_event(home: Path) -> None:
    run_hook(home, SKILL_CALL, YAKIIRE_EVAL="1")
    assert spool_rows(home)[0]["is_eval"] is True


# --- T6(h): import hygiene ------------------------------------------------------------------------

FORBIDDEN_ROOTS = {"pydantic", "typer", "httpx", "jinja2", "rich", "click"}
HEAVY_STDLIB = {"dataclasses", "inspect", "pathlib", "argparse", "logging", "asyncio", "subprocess"}


def loaded_after_importing(*modules: str) -> set[str]:
    code = (
        "import sys; "
        + "".join(f"import {m}; " for m in modules)
        + "print('\\n'.join(sorted(sys.modules)))"
    )
    done = subprocess.run(
        [sys.executable, "-S", "-c", code], capture_output=True, text=True, cwd=SRC, check=True
    )
    return set(done.stdout.split())


def test_t6h_the_emitter_never_loads_core_or_third_party_code() -> None:
    loaded = loaded_after_importing(
        "yakiire.telemetry.hook", "yakiire.telemetry.privacy", "yakiire.telemetry.spool"
    )
    assert not {m for m in loaded if m == "yakiire.core" or m.startswith("yakiire.core.")}
    assert not {m for m in loaded if m.split(".")[0] in FORBIDDEN_ROOTS}
    assert "yakiire.cli" not in loaded and "yakiire.telemetry.cli" not in loaded


def test_the_emitter_avoids_the_heavy_standard_library_modules() -> None:
    """Each of these costs milliseconds at start-up; the process runs on every hook event."""
    loaded = loaded_after_importing("yakiire.telemetry.hook")
    assert not HEAVY_STDLIB & loaded, sorted(HEAVY_STDLIB & loaded)


# --- G2: the privacy canary -----------------------------------------------------------------------


def hostile_payloads(canary: str, secret: str) -> list[dict[str, Any]]:
    """Every hook event we install, each stuffed with text in every field that carries text."""
    text = f"{canary} {secret}"
    stuffing = {
        "prompt": text,
        "command_args": text,
        "last_assistant_message": text,
        "compact_summary": text,
        "transcript_path": f"/home/{canary}/{secret}.jsonl",
        "cwd": f"/work/{canary}",
        "error": text,
        "bash_command": text,
        "full_command": text,
        "file_path": f"/x/{canary}",
        "response": text,
        "tool_result": text,
        "tool_parameters": text,
        "unknown_field": text,
        "message": text,
    }
    nested = {
        "tool_input": {
            "skill": "probe-skill",
            "args": text,
            "command": text,
            "file_path": text,
            "content": text,
        }
    }
    response = {
        "tool_response": {"success": True, "output": text, "stdout": text, "commandName": canary}
    }
    base = {"session_id": SESSION, "prompt_id": "p-1", **stuffing}
    return [
        {
            **base,
            "hook_event_name": "SessionStart",
            "source": "startup",
            "model": "claude-sonnet-5-5",
        },
        {**base, "hook_event_name": "SessionEnd", "reason": "clear"},
        {
            **base,
            "hook_event_name": "UserPromptExpansion",
            "expansion_type": "slash_command",
            "command_name": "probe-skill",
            "command_source": "plugin",
        },
        {
            **base,
            **nested,
            "hook_event_name": "PreToolUse",
            "tool_name": "Skill",
            "tool_use_id": "toolu_1",
        },
        {
            **base,
            **nested,
            **response,
            "hook_event_name": "PostToolUse",
            "tool_name": "Skill",
            "tool_use_id": "toolu_1",
            "duration_ms": 12,
        },
        {
            **base,
            **nested,
            **response,
            "hook_event_name": "PostToolUseFailure",
            "tool_name": "Skill",
            "tool_use_id": "toolu_2",
        },
        {
            **base,
            "hook_event_name": "PreSkillShellCommand",
            "command_name": "probe-skill",
            "invoked_by": "user",
            "command_source": "plugin",
            "tool_use_id": "toolu_3",
        },
        {
            **base,
            "hook_event_name": "SubagentStart",
            "agent_id": "agent-1",
            "agent_type": "Explore",
        },
        {**base, "hook_event_name": "SubagentStop", "agent_id": "agent-1", "agent_type": "Explore"},
        {
            **base,
            **nested,
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_use_id": "toolu_4",
        },
    ]


def test_g2_no_canary_or_secret_reaches_any_file(home: Path) -> None:
    canary = "ZQXCANARY" + secrets.token_hex(6)
    secret = github_token()
    payloads = hostile_payloads(canary, secret)
    for payload in payloads:
        done = run_hook(home, payload)
        assert done.returncode == 0 and done.stdout == b"" and done.stderr == b""
    rows = spool_rows(home)
    assert len(rows) == len(payloads)  # every event was recorded: the check below is not vacuous
    everything = "".join(
        path.read_text(errors="replace") for path in home.rglob("*") if path.is_file()
    )
    assert canary not in everything
    assert survivors(secret, everything) == []
    allowed = set(privacy.ENVELOPE_FIELDS)
    for row in rows:
        assert set(row) <= allowed, sorted(set(row) - allowed)
        assert not set(row) & privacy.DENYLIST


def test_g2_the_spool_holds_only_validated_values(home: Path) -> None:
    """Each string in a row is an id, a name, a timestamp or a known constant, never free text."""
    canary = "ZQXCANARY" + secrets.token_hex(6)
    for payload in hostile_payloads(canary, github_token()):
        run_hook(home, payload)
    for row in spool_rows(home):
        for key, value in row.items():
            if isinstance(value, str):
                assert " " not in value, f"{key} holds text with a space: {value!r}"
                assert len(value) <= 130, f"{key} is suspiciously long"


# --- G1: latency --------------------------------------------------------------


def percentile(samples: list[float], q: float) -> float:
    ordered = sorted(samples)
    return ordered[max(0, math.ceil(q * len(ordered)) - 1)]


@pytest.mark.slow
def test_g1_the_emitter_meets_the_cold_start_budget(
    home: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """KU-S05-4: p95 wall time of 200 real spawns, each one doing a full emit, at most 80 ms."""
    payload = json.dumps(
        {
            **SKILL_CALL,
            "cwd": "/Users/someone/project",
            "transcript_path": "/Users/someone/.claude/p/s.jsonl",
        }
    ).encode()
    env = child_env(home)
    for _ in range(10):  # warm the file cache
        subprocess.run(
            [str(HOOK), "--agent", "claude-code"],
            input=payload,
            env=env,
            capture_output=True,
            check=True,
        )
    warmup_lines = len(spool_rows(home))
    samples: list[float] = []
    for _ in range(LATENCY_RUNS):
        started = time.perf_counter()
        subprocess.run(
            [str(HOOK), "--agent", "claude-code"],
            input=payload,
            env=env,
            capture_output=True,
            check=True,
        )
        samples.append((time.perf_counter() - started) * 1000)
    # A fast no-op must not pass: every run has to have written its line.
    assert len(spool_rows(home)) - warmup_lines == LATENCY_RUNS
    p50, p95, p99 = (percentile(samples, q) for q in (0.5, 0.95, 0.99))
    with capsys.disabled():
        print(
            f"\nG1 emitter latency over {LATENCY_RUNS} spawns: p50 {p50:.1f} p95 {p95:.1f} "
            f"p99 {p99:.1f} max {max(samples):.1f} ms"
        )
    assert p95 <= P95_BUDGET_MS, f"p95 {p95:.1f} ms exceeds the {P95_BUDGET_MS} ms budget"

"""The shared parts of the S05 pipeline pins (plan step 1).

A state folder, a clock that never moves, and spool lines that the SHIPPED emitter wrote: every
line of the fixture spool goes through `yakiire.telemetry.hook.run`, so a golden taken from it
describes what the emitter really spools and not what a test author imagined. Payloads are built
from small parts (a hook event name plus the few fields the emitter reads); nothing is copied from
a real session.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from typer.testing import CliRunner

from tests.telemetry.inventory_helpers import make_config
from yakiire.cli import app
from yakiire.telemetry import hook

SESSION_ONE = "391f3fdd-ec91-41a6-9d59-be5834a03a5c"
SESSION_TWO = "0b6a1c1e-7d57-4c53-8a61-4f0b2f6c0d11"
USER_ONE = "ur-golden-0001"
USER_TWO = "ur-golden-0002"
MINUTE_MS = 60_000
FIRST_MINUTE = 100  # the first event of the scenario is this many minutes before the clock
DATE = re.compile(r"\d{4}-\d\d-\d\d")

runner = CliRunner()


class FixedClock:
    """A clock that never moves: `ago(n)` is n minutes before the time it was built."""

    def __init__(self, now_ms: int | None = None) -> None:
        self.now_ms = int(time.time() * 1000) if now_ms is None else now_ms

    def ago(self, minutes: int) -> int:
        return self.now_ms - minutes * MINUTE_MS


def invoke(*args: str) -> Any:
    """Run `yakiire telemetry <args>` in this process."""
    return runner.invoke(app, ["telemetry", *args])


def isolate(root: Path, monkeypatch: Any) -> None:
    """Point HOME and the Claude config at nothing and work from `root`: no real file is read."""
    monkeypatch.setenv("HOME", str(root / "no-home"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(root / "no-config"))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    monkeypatch.delenv("YAKIIRE_TELEMETRY", raising=False)
    monkeypatch.chdir(root)


def make_home(root: Path) -> Path:
    """A state folder with collection on and an empty spool, as `telemetry init` leaves it."""
    home = root / "state"
    result = invoke("init", "--home", str(home))
    assert result.exit_code == 0, result.output
    return home


def set_user(home: Path, user_ref: str) -> None:
    path = home / "telemetry" / "identity.json"
    identity = json.loads(path.read_text())
    path.write_text(json.dumps({**identity, "user_ref": user_ref, "enabled": True}))


def emit(
    home: Path,
    payload: dict[str, Any],
    *,
    user: str,
    now_ms: int,
    environ: dict[str, str] | None = None,
) -> None:
    """Spool one payload through the shipped emitter, as `user`, at the instant `now_ms`."""
    set_user(home, user)
    raw = json.dumps(payload).encode()
    assert hook.run(raw, str(home), environ={} if environ is None else environ, now_ms=now_ms) == 0


# --- payloads, built from parts ------------------------------------------------------------------


def hook_event(name: str, session: str, **fields: Any) -> dict[str, Any]:
    return {"session_id": session, "hook_event_name": name, **fields}


def chosen(skill: str, tool_use_id: str, session: str = SESSION_ONE) -> dict[str, Any]:
    return hook_event(
        "PreToolUse",
        session,
        tool_name="Skill",
        tool_input={"skill": skill},
        tool_use_id=tool_use_id,
    )


def loaded(skill: str, tool_use_id: str, session: str = SESSION_ONE) -> dict[str, Any]:
    return hook_event(
        "PostToolUse",
        session,
        tool_name="Skill",
        tool_input={"skill": skill},
        tool_use_id=tool_use_id,
        tool_response={"success": True},
        duration_ms=12,
    )


def load_failed(skill: str, tool_use_id: str, session: str = SESSION_ONE) -> dict[str, Any]:
    return hook_event(
        "PostToolUseFailure",
        session,
        tool_name="Skill",
        tool_input={"skill": skill},
        tool_use_id=tool_use_id,
        tool_response={"success": False},
    )


def typed(skill: str, prompt_id: str, session: str = SESSION_ONE) -> dict[str, Any]:
    return hook_event(
        "UserPromptExpansion",
        session,
        prompt_id=prompt_id,
        expansion_type="slash_command",
        command_name=skill,
        command_args="",
        command_source="projectSettings",
    )


def other_tool(name: str, tool_use_id: str, session: str = SESSION_ONE) -> dict[str, Any]:
    return hook_event(
        "PreToolUse", session, tool_name=name, tool_input={"command": "ls"}, tool_use_id=tool_use_id
    )


# --- the fixture spool ---------------------------------------------------------------------------


def write_scenario(home: Path, clock: FixedClock) -> int:
    """Spool a fixed story of use through the emitter; returns how many events were emitted.

    Two users, tied counts (bravo and charlie), a double fire, an attempt that never completed, a
    failed load, a tool call that is not a skill, and traffic of an eval run.
    """
    emitted = 0
    minute = FIRST_MINUTE

    def put(
        payload: dict[str, Any], user: str = USER_ONE, environ: dict[str, str] | None = None
    ) -> None:
        nonlocal emitted, minute
        minute -= 1
        emit(home, payload, user=user, now_ms=clock.ago(minute), environ=environ)
        emitted += 1

    put(hook_event("SessionStart", SESSION_ONE, source="startup", model="a-model"))
    for number, skill in enumerate(("alpha", "alpha", "bravo")):
        tool_use_id = f"toolu_c{number}"
        put(chosen(skill, tool_use_id))
        put(loaded(skill, tool_use_id))
    put(chosen("alpha", "toolu_c0"))  # the same call seen by a second hook: a double fire
    put(loaded("alpha", "toolu_c0"))
    put(typed("alpha", "p-01"))
    for number in range(3):
        put(typed("beta", f"p-b{number}"))
    for number in range(2):
        put(typed("bravo", f"p-r{number}"))
        put(typed("charlie", f"p-c{number}"))
    put(chosen("gamma", "toolu_g0"))  # chosen and never completed: an attempt
    put(chosen("delta", "toolu_d0"))
    put(load_failed("delta", "toolu_d0"))
    put(other_tool("Bash", "toolu_t0"))
    put(chosen("alpha", "toolu_u0", SESSION_TWO), user=USER_TWO)
    put(loaded("alpha", "toolu_u0", SESSION_TWO), user=USER_TWO)
    put(typed("charlie", "p-u1", SESSION_TWO), user=USER_TWO)
    put(chosen("evalonly", "toolu_e0"), environ={"YAKIIRE_EVAL": "1"})
    put(loaded("evalonly", "toolu_e0"), environ={"YAKIIRE_EVAL": "1"})
    put(hook_event("SessionEnd", SESSION_ONE, reason="clear"))
    return emitted


def spool_lines(home: Path) -> list[bytes]:
    folder = home / "telemetry" / "spool"
    return [
        line for path in sorted(folder.glob("*.jsonl")) for line in path.read_bytes().splitlines()
    ]


def spool_bytes(home: Path) -> dict[str, bytes]:
    folder = home / "telemetry" / "spool"
    return {path.name: path.read_bytes() for path in sorted(folder.glob("*.jsonl"))}


def make_catalog(root: Path) -> Path:
    """A Claude config folder whose skills are alpha to charlie, gamma, delta and two never used."""
    return make_config(
        root / "cfg",
        user_skills=["alpha", "beta", "bravo", "charlie", "gamma", "delta", "omega"],
        overrides=[],
        plugins={"live@m": {"skills": ["one"], "enabled": True}},
    )


def normalised(text: str, root: Path) -> list[str]:
    """Output lines with the dates and the temporary folder taken out."""
    return [DATE.sub("<DATE>", line).replace(str(root), "<TMP>") for line in text.splitlines()]

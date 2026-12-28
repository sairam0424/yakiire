"""The hook emitter `yakiire-hook` (S05 5.2): read one Claude Code hook payload, spool a safe line.

It runs in a fresh process for every hook event, so it has three hard rules:

* it never blocks or fails the agent: nothing on stdout, exit status 0, whatever goes wrong;
* it never copies free text: every field of the envelope comes from an allowlist and is either a
  validated token or a number (prompt text, tool input, file paths and the working directory are
  read for decisions and then dropped);
* it stays cheap: standard library only, no regular expressions, no `yakiire.core` import, so a
  cold start stays well inside the 80 ms budget of KU-S05-4.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import TYPE_CHECKING

from yakiire.telemetry import fileio, privacy, spool

if TYPE_CHECKING:
    from collections.abc import Mapping

DEFAULT_AGENT = "claude-code"
MAX_STDIN_BYTES = 1 << 20
MAX_IDENTITY_BYTES = 64 * 1024  # a real identity file is a few hundred bytes
MAX_STATE_BYTES = 1024 * 1024  # a registry of a few hundred skills is tens of KB; parsed per event
ERROR_LOG_CAP = 1024 * 1024  # an error line is about 50 bytes: about 20,000 of them
SCHEMA = 1
_ULID_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_INVOKERS = frozenset({"user", "claude", "other"})

#: Every `err` value the emitter can write to `emitter-errors.jsonl`; `status` counts them by name.
ERROR_KINDS = (
    "bad_json",
    "identity_invalid",
    "identity_unreadable",
    "internal_error",
    "spool_write_failed",
    "stdin_too_big",
    "too_big",
)

#: hook event -> canonical event, for events that need no further look at the payload
_SIMPLE_EVENTS = {
    "SessionStart": "session.started",
    "SessionEnd": "session.ended",
    "PreSkillShellCommand": "skill.shell_injected",
    "SubagentStart": "subagent.started",
    "SubagentStop": "subagent.stopped",
}


class EmitterContext:
    """Everything the projection needs besides the payload; passed in so tests are exact."""

    __slots__ = ("agent", "envelope_id", "installed", "is_eval", "now_ms", "team", "user_ref")

    def __init__(
        self,
        *,
        agent: str,
        user_ref: str,
        now_ms: int,
        envelope_id: str,
        team: str | None = None,
        installed: Mapping[str, object] | None = None,
        is_eval: bool = False,
    ) -> None:
        self.agent = agent
        self.user_ref = user_ref
        self.now_ms = now_ms
        self.envelope_id = envelope_id
        self.team = team
        self.installed = installed if installed is not None else {}
        self.is_eval = is_eval


def format_utc_ms(ms: int) -> str:
    """`2026-11-26T10:00:03.600Z`: the same format as `yakiire.core.clock`, kept local."""
    return f"{time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ms // 1000))}.{ms % 1000:03d}Z"


def new_envelope_id(now_ms: int) -> str:
    """A ULID for the envelope: 48 bits of time, 80 random bits, Crockford base32."""
    value = (now_ms << 80) | int.from_bytes(os.urandom(10), "big")
    chars = []
    for _ in range(26):
        chars.append(_ULID_ALPHABET[value & 31])
        value >>= 5
    return "".join(reversed(chars))


def is_eval_traffic(environ: Mapping[str, str]) -> bool:
    """D-S05-16: events from our own evals are tagged so that no measure counts them.

    Only the explicit switches `YAKIIRE_EVAL=1` and `EVAL_YAKIIRE=1` do it [OWN:eval-explicit],
    each with exactly the value 1. The spec also tagged any `EVAL_*` variable and any working
    directory under /tmp/e-*; those belong to other people's workflows and silently dropped real
    usage from every number, so they are gone.
    """
    return environ.get("YAKIIRE_EVAL") == "1" or environ.get("EVAL_YAKIIRE") == "1"


def event_for(payload: Mapping[str, object]) -> str | None:
    """Map a hook payload to the canonical event name, or None to ignore it."""
    name = payload.get("hook_event_name")
    tool = payload.get("tool_name")
    if name == "PreToolUse":
        return "skill.agent_chosen" if tool == "Skill" else "tool.called"
    if name == "PostToolUse":
        return "skill.loaded" if tool == "Skill" else None
    if name == "PostToolUseFailure":
        return "skill.load_failed" if tool == "Skill" else None
    if name == "UserPromptExpansion":
        return "skill.user_typed" if payload.get("expansion_type") == "slash_command" else None
    return _SIMPLE_EVENTS.get(name) if isinstance(name, str) else None


def _as_dict(value: object) -> dict[str, object]:
    return value if isinstance(value, dict) else {}


def _skill_name(event: str, payload: Mapping[str, object]) -> str | None:
    if event in ("skill.agent_chosen", "skill.loaded", "skill.load_failed"):
        return privacy.skill_name_from_input(_as_dict(payload.get("tool_input")).get("skill"))
    if event in ("skill.user_typed", "skill.shell_injected"):
        return privacy.safe_name(payload.get("command_name"))
    return None


def build_envelope(payload: Mapping[str, object], ctx: EmitterContext) -> dict[str, object] | None:
    """Project a payload onto the HookEnvelope allowlist (S05 4.2). Returns None to skip."""
    event = event_for(payload)
    session_id = privacy.clean_token(payload.get("session_id"), 64)
    if event is None or session_id is None:
        return None
    tool_input = _as_dict(payload.get("tool_input"))
    command_args = payload.get("command_args")
    args = tool_input.get("args") or command_args
    fields: dict[str, object] = {
        "schema": SCHEMA,
        "envelope_id": ctx.envelope_id,
        "emitted_at": format_utc_ms(ctx.now_ms),
        "agent": ctx.agent,
        "event": event,
        "session_id": session_id,
        "has_args": "args" in tool_input or bool(command_args),
        "args_len": len(args) if isinstance(args, str) else 0,
        "user_ref": ctx.user_ref,
        "is_eval": ctx.is_eval,
    }
    for key, size in (("prompt_id", 64), ("agent_id", 64), ("tool_use_id", 96)):
        token = privacy.clean_token(payload.get(key), size)
        if token is not None:
            fields[key] = token
    skill = _skill_name(event, payload)
    if skill is not None:
        fields["skill"] = skill
        stamp = _as_dict(ctx.installed.get(skill))
        version = privacy.clean_token(stamp.get("version"), 64)
        if version is not None:
            fields["skill_version"] = version
        if privacy.is_sha256_hex(stamp.get("sha256")):
            fields["skill_sha256"] = stamp["sha256"]
    if event == "skill.user_typed":
        fields["expansion_type"] = "slash_command"
    if event in ("skill.user_typed", "skill.shell_injected"):
        source = privacy.clean_token(payload.get("command_source"), 32)
        if source is not None:
            fields["command_source"] = source
    if event == "skill.shell_injected" and payload.get("invoked_by") in _INVOKERS:
        fields["invoked_by"] = payload["invoked_by"]
    response = _as_dict(payload.get("tool_response"))
    if event in ("skill.loaded", "skill.load_failed") and isinstance(response.get("success"), bool):
        fields["success"] = response["success"]
    duration = payload.get("duration_ms")
    if isinstance(duration, int) and not isinstance(duration, bool) and duration >= 0:
        fields["duration_ms"] = duration
    if event == "tool.called":
        tool_name = privacy.clean_token(payload.get("tool_name"), 64)
        if tool_name is not None:
            fields["tool_name"] = tool_name
        server = payload.get("mcp_server")
        server_name = _as_dict(server).get("name") if isinstance(server, dict) else server
        if isinstance(server_name, str):
            fields["mcp_server"] = privacy.safe_name(server_name)
    for key, event_name, size in (
        ("source", "session.started", 32),
        ("model", "session.started", 128),
        ("reason", "session.ended", 64),
        ("agent_type", "subagent.started", 64),
    ):
        if event == event_name or (key == "agent_type" and event == "subagent.stopped"):
            token = privacy.clean_token(payload.get(key), size)
            if token is not None:
                fields[key] = token
    if ctx.team is not None:
        fields["team"] = ctx.team
    return {key: fields[key] for key in privacy.ENVELOPE_FIELDS if key in fields}


def serialize(envelope: Mapping[str, object]) -> bytes | None:
    """One compact JSONL line, or None when it would exceed the 4096-byte cap."""
    line = json.dumps(envelope, separators=(",", ":")).encode("utf-8") + b"\n"
    return line if len(line) <= privacy.MAX_ENVELOPE_BYTES else None


def _read_json(path: str) -> dict[str, object]:
    return _as_dict(json.loads(fileio.read_small_regular_file(path, MAX_STATE_BYTES)))


def _note_error(telemetry_dir: str, now_ms: int, kind: str) -> None:
    """A content-free line: when and what kind of failure, never any of the payload."""
    line = json.dumps({"ts": format_utc_ms(now_ms), "err": kind}, separators=(",", ":")) + "\n"
    spool.append_bytes(
        os.path.join(telemetry_dir, "emitter-errors.jsonl"),
        line.encode("ascii"),
        cap=ERROR_LOG_CAP,
        links_below=1,  # `telemetry` must be a real folder, not a link to somewhere else
    )


def _read_identity(telemetry_dir: str, now_ms: int) -> dict[str, object] | None:
    """The identity file, or None when there is nothing to act on.

    A missing file means "not set up on this machine" and stays silent. A file that exists but
    cannot be read or is not an object is a fault the owner should hear about, so it is recorded.
    """
    try:
        path = os.path.join(telemetry_dir, "identity.json")
        loaded = json.loads(fileio.read_small_regular_file(path, MAX_IDENTITY_BYTES))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):  # RecursionError: nested far too deep to parse
        loaded = None
    if not isinstance(loaded, dict):
        _note_error(telemetry_dir, now_ms, "identity_unreadable")
        return None
    return loaded


def _run(raw: bytes, home: str, agent: str, environ: Mapping[str, str], now_ms: int | None) -> None:
    if privacy.opt_out_reason(environ) is not None:
        return
    telemetry_dir = os.path.join(home, "telemetry")
    now = int(time.time() * 1000) if now_ms is None else now_ms
    identity = _read_identity(telemetry_dir, now)
    if identity is None or identity.get("enabled") is not True:
        return
    user_ref = privacy.clean_token(identity.get("user_ref"), 64)
    if user_ref is None:
        _note_error(telemetry_dir, now, "identity_invalid")
        return
    try:
        _spool_event(raw, home, telemetry_dir, agent, identity, user_ref, environ, now)
    except Exception:  # a bug in the projection: say that it happened, never what it saw
        _note_error(telemetry_dir, now, "internal_error")


def _spool_event(
    raw: bytes,
    home: str,
    telemetry_dir: str,
    agent: str,
    identity: Mapping[str, object],
    user_ref: str,
    environ: Mapping[str, str],
    now: int,
) -> None:
    if len(raw) > MAX_STDIN_BYTES:
        _note_error(telemetry_dir, now, "stdin_too_big")
        return
    try:
        parsed = json.loads(raw)
    except ValueError:
        parsed = None
    if not isinstance(parsed, dict):
        _note_error(telemetry_dir, now, "bad_json")
        return
    installed: Mapping[str, object] = {}
    try:
        installed = _as_dict(
            _read_json(os.path.join(home, "state", "installed-skills.json")).get("skills")
        )
    except (OSError, ValueError, RecursionError):
        installed = {}
    ctx = EmitterContext(
        agent=agent,
        user_ref=user_ref,
        now_ms=now,
        envelope_id=new_envelope_id(now),
        team=privacy.clean_token(identity.get("team"), 64),
        installed=installed,
        is_eval=is_eval_traffic(environ),
    )
    envelope = build_envelope(parsed, ctx)
    if envelope is None:
        return
    line = serialize(envelope)
    if line is None:
        _note_error(telemetry_dir, now, "too_big")
        return
    try:
        spool.append_line(
            os.path.join(telemetry_dir, "spool"),
            now,
            line,
            os.path.join(telemetry_dir, "dropped.count"),
            links_below=2,  # `telemetry` and `spool` must be real folders
            dropped_links_below=1,
        )
    except OSError:
        _note_error(telemetry_dir, now, "spool_write_failed")


def run(
    raw: bytes,
    home: str,
    agent: str = DEFAULT_AGENT,
    environ: Mapping[str, str] | None = None,
    now_ms: int | None = None,
) -> int:
    """Emit one event. Always returns 0 and prints nothing, whatever happens."""
    try:
        _run(raw, home, agent, os.environ if environ is None else environ, now_ms)
    except BaseException:  # the agent must never see a failure from telemetry
        return 0
    return 0


def _agent_from_args(args: list[str]) -> str:
    for index, arg in enumerate(args):
        value = arg[len("--agent=") :] if arg.startswith("--agent=") else None
        if arg == "--agent" and index + 1 < len(args):
            value = args[index + 1]
        if value is not None:
            return privacy.clean_token(value, 32) or DEFAULT_AGENT
    return DEFAULT_AGENT


def _home_from_args(args: list[str]) -> str | None:
    for index, arg in enumerate(args):
        if arg.startswith("--home="):
            return arg[len("--home=") :]
        if arg == "--home" and index + 1 < len(args):
            return args[index + 1]
    return None


def _home(args: list[str] | None = None) -> str:
    """Where the state lives: `--home`, else `$YAKIIRE_HOME`, else `~/.yakiire`.

    A leading `~` is expanded exactly as the CLI does; a value that is still relative is ignored
    (the hook cannot raise, and it runs from the agent's directory, not the user's).
    """
    for value in (_home_from_args(args or []), os.environ.get("YAKIIRE_HOME")):
        if value:
            expanded = os.path.expanduser(value)
            if os.path.isabs(expanded):
                return expanded
    return os.path.join(os.path.expanduser("~"), ".yakiire")


def main(argv: list[str] | None = None) -> int:
    """Console entry point: `yakiire-hook --agent claude-code`, payload on stdin."""
    try:
        args = sys.argv[1:] if argv is None else argv
        agent = _agent_from_args(args)
        raw = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        run(raw, _home(args), agent)
    except BaseException:
        pass
    return 0

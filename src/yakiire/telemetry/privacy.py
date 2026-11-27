"""Privacy rules for the hook emitter (S05 4.3 and D-S05-21).

Everything the emitter writes is built from an allowlist of fields; free text never reaches the
spool. A skill name is model-controlled input (`tool_input.skill` can hold any string), so it is
validated and replaced by a hash when it does not look like a name.

No regular expressions and no heavy imports: this module is loaded on every hook event.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

MAX_ENVELOPE_BYTES = 4096
NAME_PART_MAX = 64
TOKEN_MAX = 128

_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_NAME_REST = _ALNUM | frozenset("._-")
_TOKEN_CHARS = _NAME_REST | frozenset(":/[]")

#: Fields that must never appear in anything we store (S05 4.3). Asserted disjoint from the
#: envelope allowlist by the tests.
DENYLIST = frozenset(
    {
        "prompt",
        "prompt_text",
        "response",
        "tool_input",
        "tool_parameters",
        "tool_result",
        "tool_response",
        "command_args",
        "bash_command",
        "last_assistant_message",
        "compact_summary",
        "transcript_path",
        "cwd",
        "error",
        "full_command",
        "file_path",
    }
)

#: Every key a HookEnvelope may carry, in serialisation order (S05 4.2).
ENVELOPE_FIELDS = (
    "schema",
    "envelope_id",
    "emitted_at",
    "agent",
    "event",
    "session_id",
    "prompt_id",
    "agent_id",
    "tool_use_id",
    "skill",
    "skill_version",
    "skill_sha256",
    "expansion_type",
    "command_source",
    "invoked_by",
    "has_args",
    "args_len",
    "success",
    "duration_ms",
    "tool_name",
    "mcp_server",
    "source",
    "model",
    "reason",
    "agent_type",
    "user_ref",
    "team",
    "is_eval",
)


def _valid_part(part: str) -> bool:
    return (
        0 < len(part) <= NAME_PART_MAX and part[0] in _ALNUM and all(c in _NAME_REST for c in part)
    )


def is_valid_name(value: str) -> bool:
    """`name` or `plugin:name`, each part 1 to 64 characters of letters, digits, `.`, `_`, `-`."""
    plugin, colon, skill = value.partition(":")
    if not colon:
        return _valid_part(plugin)
    return _valid_part(plugin) and _valid_part(skill)


def safe_name(value: object) -> str:
    """The name itself when it is valid, otherwise `invalid:<12 hex of its sha256>`."""
    text = value if isinstance(value, str) else repr(value)
    if isinstance(value, str) and is_valid_name(text):
        return text
    import hashlib  # imported late: valid names, the common case, never need it

    digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    return "invalid:" + digest[:12]


def skill_name_from_input(value: object) -> str:
    """`safe_name` of a skill name the MODEL sent in a Skill tool call.

    The model sometimes writes the name the way a user types it (`/loop`, or with stray space).
    One leading slash and surrounding whitespace are dropped so that both the hooks and the
    transcript reader name a skill the same way; anything else still has to be a valid name.
    """
    if isinstance(value, str):
        value = value.strip().removeprefix("/")
    return safe_name(value)


def clean_token(value: object, max_len: int = TOKEN_MAX) -> str | None:
    """A short identifier-like string, or None. Used for ids, models, sources and reasons."""
    if not isinstance(value, str) or not 0 < len(value) <= max_len:
        return None
    return value if all(c in _TOKEN_CHARS for c in value) else None


def is_sha256_hex(value: object) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)
    )


def opt_out_reason(environ: Mapping[str, str]) -> str | None:
    """Why the environment forbids collection (`DO_NOT_TRACK=1`, `YAKIIRE_TELEMETRY=off`), or None.

    The emitter stays silent when this is set and `status` reports it, from this one definition.
    Only the exact values count: `DO_NOT_TRACK=0` does not opt out.
    """
    if environ.get("DO_NOT_TRACK") == "1":
        return "DO_NOT_TRACK=1"
    if environ.get("YAKIIRE_TELEMETRY") == "off":
        return "YAKIIRE_TELEMETRY=off"
    return None

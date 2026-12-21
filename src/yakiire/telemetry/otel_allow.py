"""Allowlist projection of OTel and hook attributes, with casts and cost derivation (S05 4.3).

Pure functions, no I/O. Everything not named in the allowlist of its event is dropped and
counted; the keys the decoder turns into typed columns (`CONSUMED`, `HOOK_CONSUMED`) are neither
kept nor counted. Values are validated by the key's kind:

* names (`NAME_KEYS`) go through `privacy.safe_name`, the one function the emitter uses;
* ids (`ID_KEYS`) go through `privacy.clean_token(v, 128)` and are dropped when invalid. They
  never pass the redactor: its entropy rule would mangle a high-entropy id such as a tool use id;
* `skill_sha256` must be 64 lowercase hex digits;
* booleans accept a bool or the strings `true` and `false`; integers accept an int or a decimal
  string, clamped to int64, never a bool; `cost_usd` is a finite float;
* every other OTel string goes through `redact_text(v, max_chars=256)`, every other hook string
  must be a clean token (the emitter validated it already).

A value that is not a scalar (`None`, list, dict) is dropped and counted, and so is a non-string
value for a key that holds text.

Standard library, `core.redact`, `telemetry.privacy` and `telemetry.pipeline_types` only. Nothing
here is loaded by `import yakiire` or by the hook emitter.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Final

from yakiire.core.redact import redact_text
from yakiire.telemetry import privacy
from yakiire.telemetry.pipeline_types import Scalar

#: Free-form OTel strings are cut to this many characters after redaction.
FREE_TEXT_MAX: Final[int] = 256

INT64_MIN: Final[int] = -(2**63)
INT64_MAX: Final[int] = 2**63 - 1
_INT64_MIN_F: Final[float] = float(INT64_MIN)
_INT64_MAX_F: Final[float] = float(INT64_MAX)
_MICROS_PER_USD: Final[float] = 1e6

#: Keys the decoder reads into typed columns or pseudonymizes: never kept, never counted.
CONSUMED: Final[frozenset[str]] = frozenset(
    {
        "session.id",
        "prompt.id",
        "event.name",
        "event.timestamp",
        "event.sequence",
        "user.id",
        "enduser.id",
        "user.account_uuid",
        "user.account_id",
        "user.email",
        "organization.id",
    }
)

#: Envelope fields the decoder turns into columns of the record; the rest is kept as attributes.
HOOK_CONSUMED: Final[frozenset[str]] = frozenset(
    {"emitted_at", "event", "session_id", "prompt_id", "agent", "user_ref", "team", "is_eval"}
)
#: Exactly the HookEnvelope fields that stay attributes.
HOOK_KEPT: Final[frozenset[str]] = frozenset(privacy.ENVELOPE_FIELDS) - HOOK_CONSUMED

#: The ten canonical hook events (S05 4.2).
HOOK_EVENTS: Final[frozenset[str]] = frozenset(
    {
        "session.started",
        "session.ended",
        "skill.agent_chosen",
        "skill.loaded",
        "skill.load_failed",
        "skill.user_typed",
        "skill.shell_injected",
        "subagent.started",
        "subagent.stopped",
        "tool.called",
    }
)

_AGENT_IDS: Final[frozenset[str]] = frozenset({"agent_id", "parent_agent_id"})
_API_ERROR: Final[frozenset[str]] = (
    frozenset(
        {"model", "request_id", "client_request_id", "query_source", "duration_ms", "skill.name"}
    )
    | _AGENT_IDS
)
_PLUGIN: Final[frozenset[str]] = frozenset(
    {
        "plugin.name",
        "marketplace.name",
        "plugin.version",
        "plugin.scope",
        "plugin_id_hash",
        "has_hooks",
        "has_mcp",
        "install.trigger",
    }
)

#: Kept attributes per OTel event name (without the `claude_code.` prefix), from the S05 4.3 table.
#: PROPOSAL: the table row for compaction and subagent_completed separates two lists with a
#: semicolon, read as first list = compaction, second = subagent_completed; the row for plugin and
#: mcp events likewise (first = plugin_loaded and plugin_installed, second = mcp_server_connection).
ALLOWLISTS: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        "skill_activated": frozenset(
            {
                "skill.name",
                "invocation_trigger",
                "skill.source",
                "skill.kind",
                "plugin.name",
                "marketplace.name",
            }
        )
        | _AGENT_IDS,
        "api_request": frozenset(
            {
                "model",
                "cost_usd",
                "cost_usd_micros",
                "input_tokens",
                "output_tokens",
                "cache_read_tokens",
                "cache_creation_tokens",
                "duration_ms",
                "request_id",
                "client_request_id",
                "query_source",
                "speed",
                "effort",
                "skill.name",
                "plugin.name",
            }
        )
        | _AGENT_IDS,
        "api_error": _API_ERROR,
        "api_refusal": _API_ERROR,
        "tool_result": frozenset(
            {
                "tool_name",
                "tool_use_id",
                "request_id",
                "success",
                "duration_ms",
                "error_type",
                "tool_input_size_bytes",
                "tool_result_size_bytes",
            }
        )
        | _AGENT_IDS,
        "tool_decision": frozenset(
            {
                "tool_name",
                "tool_use_id",
                "request_id",
                "decision",
                "source",
                "tool_source",
                "permission_mode",
            }
        ),
        "user_prompt": frozenset({"prompt_length", "command_name", "command_source"}),
        "compaction": frozenset(
            {"trigger", "success", "duration_ms", "pre_tokens", "post_tokens", "agent_id"}
        ),
        "subagent_completed": frozenset(
            {"agent_type", "model", "total_tokens", "total_tool_uses", "is_async"}
        ),
        "plugin_loaded": _PLUGIN,
        "plugin_installed": _PLUGIN,
        "mcp_server_connection": frozenset(
            {"server_name", "status", "transport_type", "server_scope", "is_plugin"}
        ),
    }
)

#: Strings that name a skill, plugin, command or MCP server: `privacy.safe_name`.
NAME_KEYS: Final[frozenset[str]] = frozenset(
    {"skill.name", "plugin.name", "command_name", "skill", "mcp_server"}
)
#: High-entropy ids: `privacy.clean_token`, never the redactor.
ID_KEYS: Final[frozenset[str]] = frozenset(
    {
        "tool_use_id",
        "request_id",
        "client_request_id",
        "agent_id",
        "parent_agent_id",
        "plugin_id_hash",
        "envelope_id",
    }
)
SHA256_KEYS: Final[frozenset[str]] = frozenset({"skill_sha256"})
BOOL_KEYS: Final[frozenset[str]] = frozenset(
    {"success", "is_async", "has_hooks", "has_mcp", "is_plugin", "has_args"}
)
INT_KEYS: Final[frozenset[str]] = frozenset(
    {"prompt_length", "total_tool_uses", "args_len", "schema", "cost_usd_micros"}
)
INT_SUFFIXES: Final[tuple[str, ...]] = ("_tokens", "_ms", "_bytes", "_count")
FLOAT_KEYS: Final[frozenset[str]] = frozenset({"cost_usd"})


def _check_tables() -> None:
    """Fail at import when an allowlist holds a key the privacy rules forbid."""
    forbidden = privacy.DENYLIST | CONSUMED
    for event, keys in ALLOWLISTS.items():
        overlap = keys & forbidden
        if overlap:
            raise RuntimeError(f"allowlist of {event} holds forbidden keys {sorted(overlap)}")
    hook_overlap = HOOK_KEPT & privacy.DENYLIST
    if hook_overlap:
        raise RuntimeError(f"hook attributes hold denylisted keys {sorted(hook_overlap)}")


_check_tables()


def _clamp(value: int) -> int:
    return max(INT64_MIN, min(INT64_MAX, value))


def _is_int_key(key: str) -> bool:
    return key in INT_KEYS or key.endswith(INT_SUFFIXES)


def _is_scalar(value: object) -> bool:
    return isinstance(value, str | int | float)  # a bool is an int


def _to_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if value == "true":
        return True
    if value == "false":
        return False
    return None


def _is_decimal(text: str) -> bool:
    digits = text[1:] if text[:1] in ("-", "+") else text
    return digits.isascii() and digits.isdigit()


def _to_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return _clamp(value)
    if isinstance(value, str) and _is_decimal(value):
        try:
            return _clamp(int(value))
        except ValueError:  # more digits than Python converts (4300): refuse, never raise
            return None
    return None


def _to_float(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        number = float(value)
    except OverflowError:  # an int beyond the float range
        return None
    return number if math.isfinite(number) else None


def _otel_text(value: str) -> str:
    return redact_text(value, max_chars=FREE_TEXT_MAX)


def _hook_text(value: str) -> str | None:
    return privacy.clean_token(value, privacy.TOKEN_MAX)


def _cast(key: str, value: object, free_text: Callable[[str], str | None]) -> Scalar | None:
    """The cleaned value, or None when it is invalid and must be dropped and counted."""
    if key in BOOL_KEYS:
        return _to_bool(value)
    if key in FLOAT_KEYS:
        return _to_float(value)
    if _is_int_key(key):
        return _to_int(value)
    if not isinstance(value, str):
        return None
    if key in NAME_KEYS:
        return privacy.safe_name(value)
    if key in ID_KEYS:
        return privacy.clean_token(value, privacy.TOKEN_MAX)
    if key in SHA256_KEYS:
        return value if privacy.is_sha256_hex(value) else None
    return free_text(value)


def _project(
    attrs: Mapping[str, object],
    allowed: frozenset[str],
    consumed: frozenset[str],
    free_text: Callable[[str], str | None],
) -> tuple[dict[str, Scalar], int]:
    kept: dict[str, Scalar] = {}
    dropped = 0
    for key, value in attrs.items():
        if key in consumed:
            continue
        cleaned: Scalar | None = None
        if key in allowed and key not in privacy.DENYLIST and _is_scalar(value):
            cleaned = _cast(key, value, free_text)
        if cleaned is None:
            dropped += 1
        else:
            kept[key] = cleaned
    return kept, dropped


def project_otel(event_name: str, attrs: Mapping[str, object]) -> tuple[dict[str, Scalar], int]:
    """The kept attributes of one OTel record and how many attributes were dropped.

    `event_name` is the OTel name without `claude_code.`. An unknown event keeps nothing and
    counts nothing: the decoder counts the name itself.
    """
    allowed = ALLOWLISTS.get(event_name)
    if allowed is None:
        return {}, 0
    return _project(attrs, allowed, CONSUMED, _otel_text)


def project_hook_attrs(
    event_name: str, attrs: Mapping[str, object]
) -> tuple[dict[str, Scalar], int]:
    """The kept attributes of one hook envelope and how many attributes were dropped.

    Kept keys are the HookEnvelope fields that are not columns of the record (`HOOK_KEPT`).
    An unknown event keeps nothing and counts nothing.
    """
    if event_name not in HOOK_EVENTS:
        return {}, 0
    return _project(attrs, HOOK_KEPT, HOOK_CONSUMED, _hook_text)


def derive_cost_micros(kept: Mapping[str, Scalar]) -> int | None:
    """The sent `cost_usd_micros`, else `round(cost_usd * 1e6)`, else None (S06 D-S06-27)."""
    sent = kept.get("cost_usd_micros")
    if isinstance(sent, int) and not isinstance(sent, bool):
        return sent
    cost = kept.get("cost_usd")
    if isinstance(cost, bool) or not isinstance(cost, int | float) or not math.isfinite(cost):
        return None
    scaled = max(_INT64_MIN_F, min(_INT64_MAX_F, cost * _MICROS_PER_USD))
    return _clamp(round(scaled))

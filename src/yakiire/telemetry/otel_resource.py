"""Resource-level mapping of an OTLP record: agent, eval tag, team and user ids (S05 4.3).

Pure functions over plain mappings, no I/O. Nothing here reads the working directory or the
environment: the cwd and `EVAL_*` rules of the eval tag (D-S05-16) belong to the hook emitter, which
sees the process; this module only reads the resource attributes the decoder hands over.

* `canonical_agent`: the resource `service.name` as a canonical agent id (D-S05-17);
* `hook_agent`: the agent the hook envelope already carries, kept when it is a clean token;
* `is_eval_resource`: the `yakiire.eval` and `yakiire.run_kind` tags (D-S05-16, D-X-3);
* `team_key`: the `yakiire.team` resource attribute when it is a clean token;
* `user_candidates` and `best_user`: the raw user ids by rank (1 `enduser.id`, 2
  `user.account_uuid`, 3 `user.id`). The record attribute beats the resource attribute inside a
  rank. Every rank present is returned because the store needs all of them to write aliases;
* `hook_user_candidates`: the envelope `user_ref` as the single rank 1 candidate.

A raw id is returned in memory only: no function here formats, logs or raises with one, and no
function raises for a value of an unexpected type. Standard library and `telemetry.privacy` only.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final

from yakiire.telemetry import privacy

_CLAUDE_CODE: Final[str] = "claude-code"
_UNKNOWN: Final[str] = "unknown"
_CLAUDE_CODE_SERVICE_NAMES: Final[tuple[str, ...]] = (_CLAUDE_CODE, "claude-code-desktop")

_EVAL_KEY: Final[str] = "yakiire.eval"
_RUN_KIND_KEY: Final[str] = "yakiire.run_kind"
_WORKSHOP_COMPILE: Final[str] = "workshop-compile"
_EVAL_TEXT_VALUES: Final[tuple[str, ...]] = ("1", "true")

_TOKEN_MAX: Final[int] = 64
_HOOK_USER_KEY: Final[str] = "user_ref"
#: (rank, attribute key), best first. Rank 1 is also the hook envelope `user_ref`.
_RANK_KEYS: Final[tuple[tuple[int, str], ...]] = (
    (1, "enduser.id"),
    (2, "user.account_uuid"),
    (3, "user.id"),
)


def canonical_agent(service_name: object) -> str:
    """`claude-code` for a `service.name` of Claude Code (CLI or desktop), else `unknown`."""
    if isinstance(service_name, str) and service_name in _CLAUDE_CODE_SERVICE_NAMES:
        return _CLAUDE_CODE
    return _UNKNOWN


def hook_agent(value: object) -> str:
    """The envelope `agent` when it is a clean token of at most 64 characters, else `unknown`."""
    return privacy.clean_token(value, _TOKEN_MAX) or _UNKNOWN


def is_eval_resource(resource: Mapping[str, object]) -> bool:
    """True for `yakiire.eval` of `'1'`, `1`, `True` or `'true'`, or for the workshop compile run.

    The match is exact: `'TRUE'`, `'0'`, `2`, `1.0` and every other value are not eval traffic.
    """
    if _is_eval_flag(resource.get(_EVAL_KEY)):
        return True
    return resource.get(_RUN_KIND_KEY) == _WORKSHOP_COMPILE


def team_key(value: object) -> str | None:
    """The `yakiire.team` value when it is a clean token of at most 64 characters, else None."""
    return privacy.clean_token(value, _TOKEN_MAX)


def user_candidates(
    record_attrs: Mapping[str, object], resource_attrs: Mapping[str, object]
) -> tuple[tuple[int, str], ...]:
    """Every raw user id present as `(rank, raw)` in rank order.

    Inside a rank the record attribute beats the resource attribute; an empty or non-string value
    is skipped, so it never masks the other source. A rank with no usable value is absent.
    """
    found: list[tuple[int, str]] = []
    for rank, key in _RANK_KEYS:
        raw = _first_usable_id(record_attrs.get(key), resource_attrs.get(key))
        if raw is not None:
            found.append((rank, raw))
    return tuple(found)


def best_user(candidates: Sequence[tuple[int, str]]) -> tuple[int, str] | None:
    """The first candidate (the best rank, as `user_candidates` orders them), or None."""
    return candidates[0] if candidates else None


def hook_user_candidates(attrs: Mapping[str, object]) -> tuple[tuple[int, str], ...]:
    """The envelope `user_ref` as the single rank 1 candidate, or no candidate."""
    raw = _first_usable_id(attrs.get(_HOOK_USER_KEY))
    return ((1, raw),) if raw is not None else ()


def _is_eval_flag(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    return isinstance(value, str) and value in _EVAL_TEXT_VALUES


def _first_usable_id(*values: object) -> str | None:
    for value in values:
        if isinstance(value, str) and value:
            return value
    return None

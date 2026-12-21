"""The payloads of the six `security.*` events (S12 4.5, EVENTS.md 4.12) and who sends each.

This module builds payloads and hands them to the sink a caller injects (`core.events.EventSink`);
it sends nothing on its own, and the install gate stays pure and emits nothing. A payload carries
ids, hashes, enums, counts and short text: every text is passed through `clean_text`, which
redacts secrets, replaces anything that looks like a file path (a payload never names the user's
folders) and cuts to 200 characters. Standard library plus the S05 redactor.
"""

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from yakiire.core.events import EventSink, validate_event_name
from yakiire.security.redact import redact_text

__all__ = [
    "DISCOVERY_FINISHED",
    "INTEGRITY_DRIFT",
    "LOCK_CHANGED",
    "MAX_VALUE_CHARS",
    "PATH_PLACEHOLDER",
    "PAYLOAD_KEYS",
    "PRODUCERS",
    "PROVENANCE_VERIFIED",
    "REVOCATION_HIT",
    "SCAN_FINISHED",
    "clean_text",
    "discovery_finished",
    "integrity_drift",
    "lock_changed",
    "provenance_verified",
    "publish",
    "revocation_hit",
    "scan_finished",
]

SCAN_FINISHED: Final = "security.scan.finished"
PROVENANCE_VERIFIED: Final = "security.provenance.verified"
INTEGRITY_DRIFT: Final = "security.integrity.drift"
REVOCATION_HIT: Final = "security.revocation.hit"
LOCK_CHANGED: Final = "security.lock.changed"
DISCOVERY_FINISHED: Final = "security.discovery.finished"

MAX_VALUE_CHARS: Final = 200
PATH_PLACEHOLDER: Final = "<path>"

# The keys of every payload, in the order of EVENTS.md 4.12.
PAYLOAD_KEYS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        SCAN_FINISHED: (
            "scan_result_id",
            "skill_sha256",
            "recommendation",
            "scan_status",
            "score",
            "is_complete",
            "risk_class",
        ),
        PROVENANCE_VERIFIED: (
            "subject_name",
            "subject_sha256",
            "level",
            "backend",
            "verified",
            "reason",
        ),
        INTEGRITY_DRIFT: ("key", "expected_hash", "observed_hash"),
        REVOCATION_HIT: ("kind", "value", "subject_key"),
        LOCK_CHANGED: ("key", "action", "folder_hash", "tier"),
        DISCOVERY_FINISHED: ("snapshot_id", "asset_count", "risky_count", "is_complete"),
    }
)

# Who sends each event: (command, the step of the plan that builds it). The gate sends nothing
# (it stays pure); `lock revoke` sends nothing (it prints which lock entries now match); `scan
# discover` and the provenance commands are wave 3 (EVENTS.md 4.12, S12 plan step 9).
PRODUCERS: Final[Mapping[str, tuple[tuple[str, str], ...]]] = MappingProxyType(
    {
        SCAN_FINISHED: (("scan --record", "step 10"),),
        LOCK_CHANGED: (
            ("lock add", "step 13"),
            ("lock approve", "step 13"),
            ("lock remove", "step 13"),
        ),
        INTEGRITY_DRIFT: (("lock verify", "step 12"),),
        REVOCATION_HIT: (
            ("lock verify", "step 12"),
            ("lock check", "step 12"),
            ("lock add", "step 13"),
        ),
        PROVENANCE_VERIFIED: (
            ("lock provenance verify", "wave 3"),
            ("release sync", "wave 3"),
        ),
        DISCOVERY_FINISHED: (("scan discover", "wave 3"),),
    }
)

# A path: an absolute one, `~/`, `./`, `../`, a drive letter, a UNC share. At the start of the text
# or after ANY character that is not an ASCII letter, a digit, `_`, `-`, `.`, `~`, `/` or a
# backslash, a path may start (after a space, `=`, `(`, `|`, `>`, a backtick, a quote, a letter with
# an accent...): those are the characters that a file name, an origin or an ordinary word puts
# right before a slash, so they keep it plain (`and/or`, `1/2`, `a/b`, `x-/y`). So may a path
# after the scheme `file://` (any host), also when a VCS prefix names it (`git+file:///home/a/r`);
# a name that ends in `file` (`profile://host/x`) is no such scheme. An origin
# (`git:github.com/o/r`) and an identity URL (`https://github.com/o/r`, whose `//` is not followed
# by a name at once) are not paths. The boundary is a one-character lookbehind and every part
# reads a few characters at each position, so the search is linear in the text.
_PATH: Final = re.compile(
    r"^(?:~|\.{1,2})?/|^[A-Za-z]:[\\/]|\\\\"
    r"|(?<![A-Za-z0-9_\-.~/\\])(?:(?:~|\.{1,2})?/[^\s/]|[A-Za-z]:[\\/])"
    r"|(?<![A-Za-z0-9])(?i:file)://[^\s/]*/[^\s/]"
)


def clean_text(value: str) -> str:
    """`value` as a payload may carry it: a path becomes `<path>`, secrets are redacted, and the
    text is cut to `MAX_VALUE_CHARS`."""
    if _PATH.search(value):
        return PATH_PLACEHOLDER
    return redact_text(value, MAX_VALUE_CHARS)


def _optional(value: str | None) -> str | None:
    return None if value is None else clean_text(value)


def scan_finished(
    *,
    scan_result_id: str,
    skill_sha256: str | None,
    recommendation: str,
    scan_status: str,
    score: int,
    is_complete: bool,
    risk_class: str,
) -> dict[str, object]:
    return {
        "scan_result_id": clean_text(scan_result_id),
        "skill_sha256": _optional(skill_sha256),
        "recommendation": clean_text(recommendation),
        "scan_status": clean_text(scan_status),
        "score": score,
        "is_complete": is_complete,
        "risk_class": clean_text(risk_class),
    }


def provenance_verified(
    *,
    subject_name: str,
    subject_sha256: str,
    level: int,
    backend: str,
    verified: bool,
    reason: str,
) -> dict[str, object]:
    return {
        "subject_name": clean_text(subject_name),
        "subject_sha256": clean_text(subject_sha256),
        "level": level,
        "backend": clean_text(backend),
        "verified": verified,
        "reason": clean_text(reason),
    }


def integrity_drift(*, key: str, expected_hash: str, observed_hash: str) -> dict[str, object]:
    return {
        "key": clean_text(key),
        "expected_hash": clean_text(expected_hash),
        "observed_hash": clean_text(observed_hash),
    }


def revocation_hit(*, kind: str, value: str, subject_key: str) -> dict[str, object]:
    return {
        "kind": clean_text(kind),
        "value": clean_text(value),
        "subject_key": clean_text(subject_key),
    }


def lock_changed(
    *, key: str, action: str, folder_hash: str | None, tier: str | None
) -> dict[str, object]:
    return {
        "key": clean_text(key),
        "action": clean_text(action),
        "folder_hash": _optional(folder_hash),
        "tier": _optional(tier),
    }


def discovery_finished(
    *, snapshot_id: str, asset_count: int, risky_count: int, is_complete: bool
) -> dict[str, object]:
    return {
        "snapshot_id": clean_text(snapshot_id),
        "asset_count": asset_count,
        "risky_count": risky_count,
        "is_complete": is_complete,
    }


def publish(sink: EventSink, name: str, payload: Mapping[str, object]) -> None:
    """Hand `payload` to `sink` under `name`, after checking that the name is a security event
    and that the payload has exactly the keys of EVENTS.md 4.12."""
    validate_event_name(name)
    expected = PAYLOAD_KEYS.get(name)
    if expected is None:
        raise ValueError(f"not a security event: {name!r}")
    if set(payload) != set(expected):
        raise ValueError(f"the payload of {name} does not have the keys of the event")
    sink.emit(name, payload)

"""The writer of a tier-move evidence file: the `sha256:` prefix goes on BEFORE the hash (S02 4.2).

`gate_evidence.build_graduation_payload` builds the object of a move and `evidence_sha256_of`
digests it, but its docstring leaves the written form to M3: this module is that step. M2 reads a
file back with `evidence.parse_evidence` and V4 compares the digest taken over the object AS
WRITTEN (prefixes included) with the stored one, so the order matters. A writer that hashed the
bare hashes and prefixed them afterwards would write a file V4 refuses.

`render_evidence_file(payload, *, reason=None)` takes the payload of a move (the exact key set of
`yakiire.market.graduation/1` without `evidence_sha256`, or with a stale one that is dropped) and:

1. rewrites `content_hash` and `config_sha256` as `sha256:<64 lowercase hex>`; a value that
   already carries the prefix keeps exactly one, and anything else is an `EvidenceError`;
2. adds `reason` for a demotion (never for a graduation);
3. digests the object as it now stands (`evidence_sha256_of`, which leaves its own key out);
4. sets `evidence_sha256` to `sha256:` plus that digest, so every hash of the file has one form;
5. emits canonical JSON (`core.canonical_json`: sorted keys, no spaces, UTF-8) and ONE trailing
   newline, so equal inputs give equal bytes whatever the key order of the input;
6. reads the bytes back with `parse_evidence` and refuses a file whose digest it recomputes to
   another value: a file the reader of M2 would not accept is never returned.

`RenderedEvidence` carries the bytes, the bare digest (64 hex, the form of every database hash)
and the object as written, read-only: mappings are `MappingProxyType`, lists are tuples, nothing
is shared with the input. `evidence_path(plugin, from_tier, to_tier, evaluated_at)` names the file,
`graduations/<plugin>/<YYYY-MM-DD>-<from>-to-<to>.json`, from a kebab-case plugin name (the layout
rule of `layout.MK_KEBAB`, at most 64 characters), two different tiers and a real UTC stamp.

Every refusal is `errors.EvidenceError` (exit code 2) whose text names a key or a rule and never a
value of the payload.

PROPOSAL (the spec is silent, recorded for the PR body):
- A `reason` given as an argument wins over a `reason` key of the payload. Either way it must be
  printable text of 1 to 280 characters that is not blank; the parser accepts a blank one but V9
  would ignore it, so the writer refuses it. A `reason` for a graduation is refused.
- `evidence_path` refuses a move that keeps the tier, as V9 does.
- The payload of `build_graduation_payload` already carries `content_hash` with the `sha256:`
  prefix (the signals parser keeps it so); `config_sha256` is bare. Both are normalised.

The module is pure: standard library, `core.canonical_json` and `yakiire.market` only.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any, Final

from yakiire.core.canonical_json import canonical_json
from yakiire.market.errors import EvidenceError
from yakiire.market.evidence import parse_evidence
from yakiire.market.gate_evidence import evidence_sha256_of
from yakiire.market.layout import MK_KEBAB, PLUGIN_NAME_MAX
from yakiire.market.models import Tier

__all__ = ["RenderedEvidence", "evidence_path", "render_evidence_file"]

HASH_PREFIX: Final = "sha256:"
DIGEST_KEY: Final = "evidence_sha256"
REASON_KEY: Final = "reason"
REASON_MAX_CHARS: Final = 280
MAX_NESTING: Final = 16  # the depth the reader of M2 accepts
GRADUATIONS_DIR: Final = "graduations"
STAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"

_MK_HASH: Final = re.compile(r"(?:sha256:)?([0-9a-f]{64})")
_MK_STAMP: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_HASHED_KEYS: Final = ("content_hash", "config_sha256")
_COMMON_KEYS: Final = frozenset(
    {
        "schema",
        "kind",
        "plugin",
        "version",
        "content_hash",
        "from_tier",
        "to_tier",
        "evaluated_at",
        "config_sha256",
        "signals",
        "passed",
    }
)
_ROWS_KEY: Final = {"graduation": "gates", "demotion": "triggers"}


def _fail(text: str) -> EvidenceError:
    return EvidenceError(f"evidence {text}")


def _frozen(value: object) -> Any:
    """`value` with every mapping read-only and every list a tuple."""
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): _frozen(item) for key, item in value.items()})
    if isinstance(value, list | tuple):
        return tuple(_frozen(item) for item in value)
    return value


@dataclass(frozen=True, slots=True)
class RenderedEvidence:
    """An evidence file ready to be written: its bytes, bare digest and the object as written."""

    data: bytes
    sha256: str
    payload: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "payload", _frozen(self.payload))


def _plain(value: object, depth: int = 0) -> Any:
    """A copy of `value` as plain JSON containers; refuses what the reader would refuse."""
    if depth > MAX_NESTING:
        raise _fail("payload is nested too deeply")
    if isinstance(value, Mapping):
        return {str(key): _plain(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(item, depth + 1) for item in value]
    return value


def _kind_of(payload: Mapping[str, Any]) -> str:
    kind = payload.get("kind")
    if not isinstance(kind, str) or kind not in _ROWS_KEY:
        raise _fail("payload kind must be graduation or demotion")
    return kind


def _check_keys(payload: Mapping[str, Any], kind: str) -> None:
    required = _COMMON_KEYS | {_ROWS_KEY[kind]}
    optional = {DIGEST_KEY, REASON_KEY} if kind == "demotion" else {DIGEST_KEY}
    keys = frozenset(payload)
    if keys - required - optional:
        raise _fail("payload has an unknown key")
    if required - keys:
        raise _fail("payload lacks a required key")


def _prefixed(payload: Mapping[str, Any], key: str) -> str:
    value = payload[key]
    match = _MK_HASH.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise _fail(f"payload {key} must be 64 lowercase hex characters")
    return HASH_PREFIX + match.group(1)


def _reason_of(payload: Mapping[str, Any], kind: str, reason: str | None) -> str | None:
    chosen = reason if reason is not None else payload.get(REASON_KEY)
    if chosen is None:
        return None
    if kind != "demotion":
        raise _fail("reason belongs to a demotion only")
    if (
        not isinstance(chosen, str)
        or not chosen.strip()
        or len(chosen) > REASON_MAX_CHARS
        or not chosen.isprintable()
    ):
        raise _fail(f"reason must be printable text of 1 to {REASON_MAX_CHARS} characters")
    return chosen


def _body(payload: Mapping[str, Any], kind: str, reason: str | None) -> dict[str, Any]:
    """The object to digest: prefixed hashes, the reason, and no `evidence_sha256`."""
    kept = {
        str(key): _plain(item, 1)
        for key, item in payload.items()
        if key not in (DIGEST_KEY, REASON_KEY)
    }
    body: dict[str, Any] = {**kept, **{key: _prefixed(payload, key) for key in _HASHED_KEYS}}
    chosen = _reason_of(payload, kind, reason)
    return body if chosen is None else {**body, REASON_KEY: chosen}


def render_evidence_file(
    payload: Mapping[str, Any], *, reason: str | None = None
) -> RenderedEvidence:
    """The evidence file of one move: canonical bytes, their bare digest and the object.

    Raises `EvidenceError` for a payload that is not exactly the move shape, a hash that is not
    64 lowercase hex characters (with or without one prefix), a bad reason, a value JSON cannot
    carry, or a file the strict reader of M2 would not take back unchanged.
    """
    kind = _kind_of(payload)
    _check_keys(payload, kind)
    body = _body(payload, kind, reason)
    try:
        digest = evidence_sha256_of(body)
        sealed = {**body, DIGEST_KEY: HASH_PREFIX + digest}
        data = canonical_json(sealed) + b"\n"
    except (TypeError, ValueError):
        raise _fail("payload cannot be put into canonical form") from None
    read_back = parse_evidence(data)
    if read_back.computed_sha256 != digest or read_back.evidence_sha256 != digest:
        raise _fail("digest does not match the file as written")
    return RenderedEvidence(data=data, sha256=digest, payload=sealed)


def _stamp_date(evaluated_at: str) -> str:
    if _MK_STAMP.fullmatch(evaluated_at) is None:
        raise _fail("path needs a UTC stamp like 2026-12-20T00:00:00Z")
    try:
        datetime.strptime(evaluated_at, STAMP_FORMAT)
    except ValueError:
        raise _fail("path needs a real date and time") from None
    return evaluated_at[:10]


def evidence_path(plugin: str, from_tier: Tier, to_tier: Tier, evaluated_at: str) -> str:
    """`graduations/<plugin>/<YYYY-MM-DD>-<from>-to-<to>.json`, the date of `evaluated_at`.

    Raises `EvidenceError` for a plugin name that is not kebab-case of at most 64 characters, a
    move that keeps the tier, or a stamp that is not a real UTC `YYYY-MM-DDTHH:MM:SSZ`.
    """
    if len(plugin) > PLUGIN_NAME_MAX or MK_KEBAB.fullmatch(plugin) is None:
        raise _fail(f"path needs a kebab-case plugin name of at most {PLUGIN_NAME_MAX} characters")
    if from_tier is to_tier:
        raise _fail("path needs two different tiers")
    day = _stamp_date(evaluated_at)
    return f"{GRADUATIONS_DIR}/{plugin}/{day}-{from_tier.value}-to-{to_tier.value}.json"

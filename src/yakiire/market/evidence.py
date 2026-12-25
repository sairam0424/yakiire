"""The evidence file of a tier move, its strict reader and the checks V2..V9 of S02 5.8.

`parse_evidence(raw)` reads one move file (`yakiire.market.graduation/1`, the object that
`gate_evidence.build_graduation_payload` plus `evidence_sha256` describes) into a
`GraduationEvidence`. The reader is strict: the bytes go through `safe_io.load_strict_object`
(UTF-8, no duplicate key, no NaN, an object at the top), every key set is exact, every value has a
fixed shape, and the file is capped at `MAX_EVIDENCE_BYTES`. Every refusal is the existing
`errors.EvidenceError`, whose text names a key and never a value of the file.

`verify_evidence(...)` returns the MK-019 findings of one move. Every message ends with the clause
it comes from, `(V2)` to `(V9)`, and never carries a value read from the file. V1 (is there a
file) belongs to MK-019.

* V2 plugin, `from_tier` and `to_tier` equal the move, and `version` equals the head version.
* V3 `content_hash` equals the plugin hash at head AND at base (a tier move keeps the content).
* V4 `evidence_sha256` equals the digest of the object as it was read. The digest is the one of
  `gate_evidence.evidence_sha256_of`; no second canonical form exists here.
* V5 `config_sha256` equals the digest of the BASE configuration, and every echoed threshold
  equals the base-configuration threshold of the same gate id.
* V6 the gates (or triggers) are evaluated again from the embedded `signals` with the base
  configuration and the budget, at the stamp of the file, and every row (id, `passed`, `observed`)
  and the overall `passed` must match the file.
* V7 `evaluated_at` is not in the future and not older than `gates.evidence_max_age_days`.
* V8 the pull request author is one of `github.graduation_authors`; an empty list is a warning.
* V9 the direction (by `TIER_RANK`): upward needs a graduation that passed, and a move to
  always-on must start in core; downward needs a demotion with a reason or a fired trigger; a move
  that keeps the tier is an error.

Hash forms: the file may spell `content_hash`, `config_sha256` and `evidence_sha256` with or
without one `sha256:` prefix; the model keeps the bare 64 hex characters. The digest is taken over
the object as written, prefixes included.

V6 runs only when V2 and V9 are clean: the re-evaluation judges the plugin the move names, in the
direction the file claims. A signals block that does not parse, or one that does not describe the
moved plugin version (plugin, version, content hash, and `current_tier` equal to `from_tier`), is
a V6 finding, never an exception.

PROPOSAL (the spec is silent, recorded for the PR body):
- V6 re-derives every row from the embedded signals; the spec's V6 says only that `passed`
  recomputes from `observed` and the thresholds. This is stronger and rests on the same M1 code.
- A threshold that differs from the base configuration is reported as V5, and observed values and
  `passed` flags as V6, from one re-evaluation; with V6 held back, the threshold half of V5 is
  held back with it (the V2 or V9 error already fails the run).
- The file holds `reason` (demotion only, at most 280 characters) for a demotion that no trigger
  fired for. The model also carries `computed_sha256`, the digest taken at read time.
- A file of at most 256 KiB and values nested at most 16 levels deep are read.
- An unknown pull request author (None) with a non-empty `graduation_authors` list is an error.
  Authors are compared without a leading `@` and without regard to case.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any, Final, Literal

from yakiire.market.config_hash import config_sha256
from yakiire.market.config_model import MarketConfig
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.errors import EvidenceError, SignalsFileError
from yakiire.market.gate_evidence import (
    GRADUATION_SCHEMA,
    build_graduation_payload,
    evidence_sha256_of,
)
from yakiire.market.gate_models import AlwaysOnBudget, GateEvidence
from yakiire.market.gates import evaluate_gates
from yakiire.market.models import TIER_RANK, Tier
from yakiire.market.report import CheckFinding, finding
from yakiire.market.safe_io import UnsafeFile, load_strict_object
from yakiire.market.signals import parse_gate_evidence

__all__ = [
    "CHECK_ID",
    "MAX_EVIDENCE_BYTES",
    "GateEntry",
    "GraduationEvidence",
    "TierMove",
    "parse_evidence",
    "verify_evidence",
]

type Kind = Literal["graduation", "demotion"]

CHECK_ID: Final = "MK-019"
MAX_EVIDENCE_BYTES: Final = 256 * 1024
MAX_NESTING: Final = 16
MAX_ROWS: Final = 32
MAX_REASON_CHARS: Final = 280
HASH_PREFIX: Final = "sha256:"
STAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"

_MK_TOKEN: Final = re.compile(r"[\x21-\x7e]{1,64}")
_MK_VERSION: Final = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
_MK_HASH: Final = re.compile(r"(?:sha256:)?([0-9a-f]{64})")
_MK_STAMP: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_MK_ROW_ID: Final = re.compile(r"[A-Z][0-9]{1,2}")
_MK_ROW_NAME: Final = re.compile(r"[\x20-\x7e]{1,64}")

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
        "evidence_sha256",
    }
)
_ROW_KEYS: Final = frozenset({"id", "name", "passed", "observed", "threshold"})
_NO_KEYS: Final[frozenset[str]] = frozenset()

_FIX_REGENERATE: Final = (
    "Regenerate the evidence file from the current content and the base config."
)
_FIX_CORE_FIRST: Final = "Graduate the plugin to core first, then from core to always-on."
_FIX_AUTHOR: Final = "Ask an author listed in github.graduation_authors to open the move."


# --- the model ---------------------------------------------------------------------------------


def _freeze(value: object, depth: int = 0) -> Any:
    """`value` with every mapping read-only and every list a tuple; refuses a deep nesting."""
    if depth > MAX_NESTING:
        raise EvidenceError("evidence is nested too deeply")
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): _freeze(item, depth + 1) for key, item in value.items()})
    if isinstance(value, list | tuple):
        return tuple(_freeze(item, depth + 1) for item in value)
    return value


def _thaw(value: object) -> Any:
    """`value` as plain JSON containers again: every mapping a dict, every tuple a list."""
    if isinstance(value, Mapping):
        return {str(key): _thaw(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_thaw(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class GateEntry:
    """One gate (or demotion trigger) row as the file states it."""

    id: str
    name: str
    passed: bool
    observed: Mapping[str, Any]
    threshold: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "observed", _freeze(self.observed))
        object.__setattr__(self, "threshold", _freeze(self.threshold))


@dataclass(frozen=True, slots=True)
class GraduationEvidence:
    """The move file read strictly. `gates` is empty for a demotion, `triggers` for a graduation.

    `content_hash`, `config_sha256` and `evidence_sha256` are the bare 64 hex characters.
    `computed_sha256` is the digest of the object as it was read; V4 compares it with
    `evidence_sha256`.
    """

    schema: str
    kind: Kind
    plugin: str
    version: str
    content_hash: str
    from_tier: Tier
    to_tier: Tier
    evaluated_at: datetime
    config_sha256: str
    signals: Mapping[str, Any]
    gates: tuple[GateEntry, ...]
    triggers: tuple[GateEntry, ...]
    passed: bool
    evidence_sha256: str
    reason: str | None
    computed_sha256: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "signals", _freeze(self.signals))


@dataclass(frozen=True, slots=True)
class TierMove:
    """A plugin that a pull request moves from one tier folder to another."""

    plugin: str
    from_tier: Tier
    to_tier: Tier


# --- the strict reader -------------------------------------------------------------------------


def _fail(text: str) -> EvidenceError:
    return EvidenceError(f"evidence {text}")


def _object(value: object, where: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise _fail(f"{where or 'file'} must be an object")
    return value


def _exact_keys(
    obj: Mapping[str, object], required: frozenset[str], optional: frozenset[str], where: str
) -> None:
    keys = frozenset(obj)
    label = where or "file"
    if keys - required - optional:
        raise _fail(f"{label} has an unknown key")
    if required - keys:
        raise _fail(f"{label} lacks a required key")


def _matching(
    obj: Mapping[str, object], key: str, pattern: re.Pattern[str], what: str, where: str
) -> re.Match[str]:
    value = obj[key]
    match = pattern.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise _fail(f"{where}{key} must be {what}")
    return match


def _flag(obj: Mapping[str, object], key: str, where: str) -> bool:
    value = obj[key]
    if not isinstance(value, bool):
        raise _fail(f"{where}{key} must be true or false")
    return value


def _tier(obj: Mapping[str, object], key: str) -> Tier:
    value = obj[key]
    tiers = {tier.value: tier for tier in Tier}
    if isinstance(value, str) and value in tiers:
        return tiers[value]
    raise _fail(f"{key} must be a tier")


def _stamp(obj: Mapping[str, object], key: str) -> datetime:
    text = _matching(obj, key, _MK_STAMP, "a UTC stamp like 2026-12-20T00:00:00Z", "").group(0)
    try:
        return datetime.strptime(text, STAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        raise _fail(f"{key} must be a real date and time") from None


def _hash(obj: Mapping[str, object], key: str, where: str = "") -> str:
    return _matching(obj, key, _MK_HASH, "64 lowercase hex characters", where).group(1)


def _entries(value: object, key: str) -> tuple[GateEntry, ...]:
    if not isinstance(value, list) or len(value) > MAX_ROWS:
        raise _fail(f"{key} must be a list of at most {MAX_ROWS} entries")
    entries: list[GateEntry] = []
    for index, item in enumerate(value):
        where = f"{key}[{index}]."
        row = _object(item, where.rstrip("."))
        _exact_keys(row, _ROW_KEYS, _NO_KEYS, where.rstrip("."))
        entries.append(
            GateEntry(
                id=_matching(row, "id", _MK_ROW_ID, "a gate id like C3", where).group(0),
                name=_matching(row, "name", _MK_ROW_NAME, "a short name", where).group(0),
                passed=_flag(row, "passed", where),
                observed=_object(row["observed"], f"{where}observed"),
                threshold=_object(row["threshold"], f"{where}threshold"),
            )
        )
    return tuple(entries)


def _kind(obj: Mapping[str, object]) -> Kind:
    value = obj.get("kind")
    if value == "graduation":
        return "graduation"
    if value == "demotion":
        return "demotion"
    raise _fail("kind must be graduation or demotion")


def _reason(obj: Mapping[str, object]) -> str | None:
    if "reason" not in obj:
        return None
    value = obj["reason"]
    if not isinstance(value, str) or len(value) > MAX_REASON_CHARS or not value.isprintable():
        raise _fail(f"reason must be printable text of at most {MAX_REASON_CHARS} characters")
    return value


def _encode(raw: bytes | str) -> bytes:
    if isinstance(raw, bytes):
        return raw
    try:
        return raw.encode("utf-8")
    except UnicodeEncodeError:
        raise _fail("file is not valid UTF-8 text") from None


def _build(obj: Mapping[str, object]) -> GraduationEvidence:
    kind = _kind(obj)
    rows_key = "gates" if kind == "graduation" else "triggers"
    optional = frozenset({"reason"}) if kind == "demotion" else _NO_KEYS
    _exact_keys(obj, _COMMON_KEYS | {rows_key}, optional, "")
    if obj["schema"] != GRADUATION_SCHEMA:
        raise _fail("schema is not yakiire.market.graduation/1")
    rows = _entries(obj[rows_key], rows_key)
    fields: dict[str, Any] = {
        "schema": GRADUATION_SCHEMA,
        "kind": kind,
        "plugin": _matching(obj, "plugin", _MK_TOKEN, "a plugin name", "").group(0),
        "version": _matching(obj, "version", _MK_VERSION, "a version like 1.2.3", "").group(0),
        "content_hash": _hash(obj, "content_hash"),
        "from_tier": _tier(obj, "from_tier"),
        "to_tier": _tier(obj, "to_tier"),
        "evaluated_at": _stamp(obj, "evaluated_at"),
        "config_sha256": _hash(obj, "config_sha256"),
        "signals": _freeze(_object(obj["signals"], "signals")),
        "gates": rows if kind == "graduation" else (),
        "triggers": rows if kind == "demotion" else (),
        "passed": _flag(obj, "passed", ""),
        "evidence_sha256": _hash(obj, "evidence_sha256"),
        "reason": _reason(obj),
    }
    try:
        computed = evidence_sha256_of(obj)
    except (TypeError, ValueError):
        raise _fail("cannot be put into canonical form") from None
    return GraduationEvidence(computed_sha256=computed, **fields)


def parse_evidence(raw: bytes | str) -> GraduationEvidence:
    """The move file in `raw` as a `GraduationEvidence`, or an `EvidenceError` naming a key only."""
    data = _encode(raw)
    if len(data) > MAX_EVIDENCE_BYTES:
        raise _fail("file is larger than the allowed size")
    try:
        obj = load_strict_object(data, what="evidence file")
    except UnsafeFile as refusal:
        raise EvidenceError(str(refusal)) from None
    return _build(obj)


# --- the checks --------------------------------------------------------------------------------


def _bare(text: str) -> str:
    return text.removeprefix(HASH_PREFIX)


def _error(move: TierMove, text: str, clause: str, fix: str = _FIX_REGENERATE) -> CheckFinding:
    return finding(CHECK_ID, "error", f"{text} ({clause})", plugin=move.plugin, fix=fix)


def _v2_header(
    evidence: GraduationEvidence, move: TierMove, head_version: str
) -> list[CheckFinding]:
    pairs = (
        ("plugin", evidence.plugin == move.plugin),
        ("from_tier", evidence.from_tier is move.from_tier),
        ("to_tier", evidence.to_tier is move.to_tier),
        ("version", evidence.version == head_version),
    )
    return [
        _error(move, f"evidence {name} does not match the move", "V2")
        for name, same in pairs
        if not same
    ]


def _v3_hashes(
    evidence: GraduationEvidence, move: TierMove, head_hash: str, base_hash: str
) -> list[CheckFinding]:
    pairs = (("head", head_hash), ("base", base_hash))
    return [
        _error(move, f"evidence content_hash differs from the plugin content at {side}", "V3")
        for side, expected in pairs
        if _bare(expected) != evidence.content_hash
    ]


def _v4_digest(evidence: GraduationEvidence, move: TierMove) -> list[CheckFinding]:
    if evidence.computed_sha256 == evidence.evidence_sha256:
        return []
    return [_error(move, "evidence_sha256 does not match the content of the file", "V4")]


def _v5_config(
    evidence: GraduationEvidence, move: TierMove, base_cfg: MarketConfig
) -> list[CheckFinding]:
    if evidence.config_sha256 == config_sha256(base_cfg):
        return []
    return [_error(move, "evidence config_sha256 differs from the base config", "V5")]


def _v7_age(
    evidence: GraduationEvidence, move: TierMove, base_cfg: MarketConfig, now: datetime
) -> list[CheckFinding]:
    age = now - evidence.evaluated_at
    if age < timedelta(0):
        return [_error(move, "evidence evaluated_at is in the future", "V7")]
    if age > timedelta(days=base_cfg.gates.evidence_max_age_days):
        return [_error(move, "evidence is older than gates.evidence_max_age_days", "V7")]
    return []


def _author_key(author: str) -> str:
    return author.removeprefix("@").casefold()


def _v8_author(move: TierMove, base_cfg: MarketConfig, pr_author: str | None) -> list[CheckFinding]:
    allowed = base_cfg.github.graduation_authors
    if not allowed:
        text = "github.graduation_authors is empty, so any pull request author may move a plugin"
        return [finding(CHECK_ID, "warn", f"{text} (V8)", plugin=move.plugin)]
    if pr_author is not None and _author_key(pr_author) in {_author_key(item) for item in allowed}:
        return []
    return [
        _error(
            move, "the pull request author is not in github.graduation_authors", "V8", _FIX_AUTHOR
        )
    ]


def _v9_direction(evidence: GraduationEvidence, move: TierMove) -> list[CheckFinding]:
    rank_from = TIER_RANK[move.from_tier]
    rank_to = TIER_RANK[move.to_tier]
    if rank_to == rank_from:
        return [
            _error(move, "a move that keeps the tier is neither a graduation nor a demotion", "V9")
        ]
    if rank_to > rank_from:
        if move.to_tier is Tier.ALWAYS_ON and move.from_tier is not Tier.CORE:
            return [_error(move, "a plugin enters always-on from core only", "V9", _FIX_CORE_FIRST)]
        if evidence.kind != "graduation":
            return [_error(move, "an upward move needs graduation evidence", "V9")]
        if not evidence.passed:
            return [_error(move, "the graduation evidence does not pass", "V9")]
        return []
    if evidence.kind != "demotion":
        return [_error(move, "a downward move needs demotion evidence", "V9")]
    fired = any(entry.passed for entry in evidence.triggers)
    if not fired and not (evidence.reason and evidence.reason.strip()):
        return [_error(move, "the demotion evidence has no fired trigger and no reason", "V9")]
    return []


def _same_subject(ev: GateEvidence, evidence: GraduationEvidence, move: TierMove) -> bool:
    return (
        ev.plugin == evidence.plugin
        and ev.version == evidence.version
        and _bare(ev.content_hash) == evidence.content_hash
        and ev.current_tier is move.from_tier
    )


def _compare_rows(
    evidence: GraduationEvidence, move: TierMove, expected: list[dict[str, Any]]
) -> list[CheckFinding]:
    entries = evidence.gates if evidence.kind == "graduation" else evidence.triggers
    found: list[CheckFinding] = []
    if [entry.id for entry in entries] != [row["id"] for row in expected]:
        found.append(
            _error(move, "evidence lists other gates than the base config evaluates", "V6")
        )
    by_id = {str(row["id"]): row for row in expected}
    for entry in entries:
        row = by_id.get(entry.id)
        if row is None:
            continue
        if _thaw(entry.threshold) != row["threshold"]:
            text = f"gate {entry.id} echoes a threshold that differs from the base config"
            found.append(_error(move, text, "V5"))
        if entry.passed is not row["passed"]:
            text = f"gate {entry.id} has a passed flag that differs from the re-evaluation"
            found.append(_error(move, text, "V6"))
        if _thaw(entry.observed) != row["observed"]:
            text = f"gate {entry.id} has observed values that differ from the re-evaluation"
            found.append(_error(move, text, "V6"))
    return found


def _rederive(
    evidence: GraduationEvidence,
    move: TierMove,
    base_cfg: MarketConfig,
    budget: AlwaysOnBudget | None,
) -> list[CheckFinding]:
    """V6 and the threshold half of V5: evaluate the signals again with the base config."""
    try:
        ev = parse_gate_evidence(_thaw(evidence.signals))
    except SignalsFileError:
        return [_error(move, "the signals block is not a valid signals object", "V6")]
    if not _same_subject(ev, evidence, move):
        return [_error(move, "the signals do not describe the moved plugin version", "V6")]
    if evidence.kind == "graduation":
        result = evaluate_gates(
            evidence.to_tier, ev, base_cfg, now=evidence.evaluated_at, budget=budget
        )
    else:
        result = evaluate_demotion(ev, base_cfg, now=evidence.evaluated_at)
    payload = build_graduation_payload(
        result,
        ev,
        config_sha256=evidence.config_sha256,
        evaluated_at=evidence.evaluated_at.strftime(STAMP_FORMAT),
    )
    found = _compare_rows(
        evidence, move, payload["gates" if evidence.kind == "graduation" else "triggers"]
    )
    if evidence.kind == "demotion" and result.target is not evidence.to_tier:
        text = "the demotion triggers evaluate to another tier than the evidence names"
        found.append(_error(move, text, "V6"))
    if evidence.passed is not result.passed:
        found.append(_error(move, "the overall passed flag differs from the re-evaluation", "V6"))
    return found


def verify_evidence(
    evidence: GraduationEvidence,
    *,
    move: TierMove,
    base_cfg: MarketConfig,
    head_hash: str,
    base_hash: str,
    head_version: str,
    now: datetime,
    pr_author: str | None,
    budget: AlwaysOnBudget | None = None,
) -> tuple[CheckFinding, ...]:
    """The MK-019 findings of one tier move; empty when V2..V9 all hold.

    `base_cfg` is the judging configuration (the base one), `head_hash` and `base_hash` the plugin
    content hashes at the two ends of the pull request (bare or with the prefix), `now` an aware
    instant and `budget` the always-on listing for an always-on target (None when there is none).
    Raises ValueError for a naive `now`; bad evidence content is a finding, never an exception.
    """
    if now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    header = _v2_header(evidence, move, head_version)
    direction = _v9_direction(evidence, move)
    found = [
        *header,
        *_v3_hashes(evidence, move, head_hash, base_hash),
        *_v4_digest(evidence, move),
        *_v5_config(evidence, move, base_cfg),
        *_v7_age(evidence, move, base_cfg, now),
        *_v8_author(move, base_cfg, pr_author),
        *direction,
    ]
    if not header and not direction:
        found.extend(_rederive(evidence, move, base_cfg, budget))
    return tuple(found)

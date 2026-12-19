"""Experiment arms: the pure core of the A/B and canary pull feed (S03 4.4 and 5.8a, S07 5.5).

A client decides its own arm from a feed that the operator publishes in the marketplace
repository: `parse_feed` checks the whole file, `resolve_arm` turns one verified experiment into
the decision of one user. Nothing here opens a file, reads a clock, a database or the
environment, so sync, the planner and the platform share one formula (D-X-9).

`bucket = int(sha256(f"{exp_id}:{user_hash}").hexdigest()[:8], 16) % 10000` and the arm is the
candidate iff `bucket < weight_bp` (S07 5.5). Weights only grow during a ramp, so a user who is
on the candidate stays there. The `subject` is the experiment-scoped token the platform may keep;
the raw user reference never leaves the caller and is never stored in a decision.

The three value types are frozen dataclasses (OD-S03-2: standard library only), hashable, and
round-trip through `dataclasses.asdict` and JSON. `parse_feed` strips the `sha256:` prefix of the
JSON file (OD-X5), so every hash held in memory is 64 lowercase hex digits.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Final, Literal

from yakiire.core.errors import YakiireError

Arm = Literal["control", "candidate"]
Kind = Literal["canary", "ab"]
State = Literal["running", "held", "invalid_srm", "promoted"]

FEED_SCHEMA: Final = "yakiire.market.experiments/1"
HASH_PREFIX: Final = "sha256:"
MAX_FEED_BYTES: Final = 256 * 1024
BUCKETS: Final = 10_000
MAX_WEIGHT_BP: Final = BUCKETS
SUBJECT_CHARS: Final = 32
MAX_STEP_IDX: Final = 1_000_000  # proposal: a ramp has a handful of steps
MAX_SERIAL: Final = 2**53 - 1  # proposal: a serial stays exact in any JSON reader
MAX_PATH_CHARS: Final = 256  # proposal
MAX_STAMP_CHARS: Final = 64  # proposal

_KINDS: Final[tuple[Kind, ...]] = ("canary", "ab")
_STATES: Final[tuple[State, ...]] = ("running", "held", "invalid_srm", "promoted")
_TOP_KEYS: Final = frozenset({"schema", "marketplace", "serial", "generated_at", "experiments"})
_ENTRY_KEYS: Final = frozenset(
    {
        "exp_id", "skill_key", "kind", "state", "step_idx", "weight_bp",
        "control_hash", "candidate_hash", "path",
    }
)  # fmt: skip
_EXP_ID_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_SKILL_KEY_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_HEX_RE: Final = re.compile(r"[0-9a-f]{64}")
_PATH_PART_RE: Final = re.compile(r"[A-Za-z0-9._-]+")


class FeedRejected(YakiireError):
    """The whole feed is refused and the last accepted one stays in force.

    `reason` is `too_large`, `serial_rollback` or `schema_invalid:<why>`; `where` names the entry
    (`experiments[1]`) when one entry caused it. The text never repeats what the feed said.
    """

    def __init__(self, reason: str, where: str | None = None) -> None:
        super().__init__(f"experiment feed rejected: {reason}" + (f" ({where})" if where else ""))
        self.reason: Final = reason
        self.where: Final = where


@dataclass(frozen=True, slots=True)
class FeedExperiment:
    """One entry of the feed; both hashes are 64 lowercase hex digits without a prefix."""

    exp_id: str
    skill_key: str
    kind: Kind
    state: State
    step_idx: int
    weight_bp: int
    control_hash: str
    candidate_hash: str
    path: str


@dataclass(frozen=True, slots=True)
class ExperimentFeed:
    """A verified feed: at most one experiment per skill."""

    marketplace: str
    serial: int
    experiments: tuple[FeedExperiment, ...]


@dataclass(frozen=True, slots=True)
class ArmDecision:
    """The arm of one user for one skill; `hash` is the candidate or the control hash.

    It holds the experiment-scoped `subject` and never the raw user reference.
    """

    exp_id: str
    skill_key: str
    arm: Arm
    bucket: int
    step_idx: int
    hash: str
    subject: str


# --- the formula ---------------------------------------------------------------------------------


def _digest(exp_id: str, user_hash: str) -> str:
    for name, value in (("exp_id", exp_id), ("user_hash", user_hash)):
        if not isinstance(value, str):
            raise TypeError(f"{name} must be text")
        if not value:
            raise ValueError(f"{name} must not be empty")
    if ":" in exp_id:
        raise ValueError("exp_id must not contain ':' (it separates the two parts of the hash)")
    return hashlib.sha256(f"{exp_id}:{user_hash}".encode()).hexdigest()


def assign_arm(exp_id: str, user_hash: str, weight_bp: int) -> tuple[Arm, int]:
    """The arm and the bucket (0..9999) of one user in one experiment at one weight."""
    if isinstance(weight_bp, bool) or not isinstance(weight_bp, int):
        raise TypeError("weight_bp must be an integer")
    if not 0 <= weight_bp <= MAX_WEIGHT_BP:
        raise ValueError(f"weight_bp must be between 0 and {MAX_WEIGHT_BP}")
    bucket = int(_digest(exp_id, user_hash)[:8], 16) % BUCKETS
    arm: Arm = "candidate" if bucket < weight_bp else "control"
    return arm, bucket


def arm_subject(exp_id: str, user_hash: str) -> str:
    """The experiment-scoped token that stands for the user in reports (never joins elsewhere)."""
    return _digest(exp_id, user_hash)[:SUBJECT_CHARS]


def resolve_arm(feed: ExperimentFeed, skill_key: str, user_hash: str) -> ArmDecision | None:
    """The decision for `skill_key`, or None when the feed has no (or no single) experiment for it.

    A feed that names one skill twice cannot come from `parse_feed`; built by hand it decides
    nothing, which leaves the user on the release.
    """
    named = [item for item in feed.experiments if item.skill_key == skill_key]
    if len(named) != 1:
        return None
    experiment = named[0]
    arm, bucket = assign_arm(experiment.exp_id, user_hash, experiment.weight_bp)
    return ArmDecision(
        exp_id=experiment.exp_id,
        skill_key=experiment.skill_key,
        arm=arm,
        bucket=bucket,
        step_idx=experiment.step_idx,
        hash=experiment.candidate_hash if arm == "candidate" else experiment.control_hash,
        subject=arm_subject(experiment.exp_id, user_hash),
    )


# --- the feed ------------------------------------------------------------------------------------


class _Invalid(Exception):
    def __init__(self, why: str, where: str | None = None) -> None:
        super().__init__(why)
        self.why = why
        self.where = where


class _DuplicateKey(ValueError):
    """The same key twice in one JSON object."""


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _DuplicateKey
    return result


def _refuse_constant(name: str) -> object:
    raise ValueError(f"{name} is not JSON")


def _load(raw: bytes) -> object:
    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_refuse_constant
        )
    except _DuplicateKey:
        raise _Invalid("duplicate_key") from None
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _Invalid("invalid_json") from None


def _integer(why: str, value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise _Invalid(why)
    return value


def _text(why: str, value: object, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise _Invalid(why)
    return value


def _kind(value: object) -> Kind:
    for kind in _KINDS:
        if value == kind:
            return kind
    raise _Invalid("enum")


def _state(value: object) -> State:
    for state in _STATES:
        if value == state:
            return state
    raise _Invalid("enum")


def _bare_hash(value: object) -> str:
    if not isinstance(value, str) or not value.startswith(HASH_PREFIX):
        raise _Invalid("hash")
    return _text("hash", value[len(HASH_PREFIX) :], _HEX_RE)


def _path(value: object) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= MAX_PATH_CHARS or ".." in value:
        raise _Invalid("path")
    for part in value.split("/"):
        if part in {"", "."} or _PATH_PART_RE.fullmatch(part) is None:
            raise _Invalid("path")
    return value


def _experiment(item: dict[str, object]) -> FeedExperiment:
    weight_bp = _integer("weight", item["weight_bp"], 0, MAX_WEIGHT_BP)
    kind, state = _kind(item["kind"]), _state(item["state"])
    control_hash = _bare_hash(item["control_hash"])
    candidate_hash = _bare_hash(item["candidate_hash"])
    path = _path(item["path"])
    return FeedExperiment(
        exp_id=_text("exp_id", item["exp_id"], _EXP_ID_RE),
        skill_key=_text("skill_key", item["skill_key"], _SKILL_KEY_RE),
        kind=kind,
        state=state,
        step_idx=_integer("step_idx", item["step_idx"], 0, MAX_STEP_IDX),
        weight_bp=weight_bp,
        control_hash=control_hash,
        candidate_hash=candidate_hash,
        path=path,
    )


def _items(document: object) -> tuple[dict[str, object], list[dict[str, object]]]:
    """The top-level object and its entries, once every key set at every level is exact."""
    if not isinstance(document, dict):
        raise _Invalid("type")
    if set(document) != _TOP_KEYS:
        raise _Invalid("unknown_or_missing_key")
    listed = document["experiments"]
    if not isinstance(listed, list):
        raise _Invalid("type")
    for index, item in enumerate(listed):
        if not isinstance(item, dict):
            raise _Invalid("type", f"experiments[{index}]")
        if set(item) != _ENTRY_KEYS:
            raise _Invalid("unknown_or_missing_key", f"experiments[{index}]")
    return document, listed


def _build(raw: bytes, marketplace: str, min_serial: int) -> ExperimentFeed:
    top, listed = _items(_load(raw))
    if top["schema"] != FEED_SCHEMA or top["marketplace"] != marketplace:
        raise _Invalid("schema_or_marketplace")
    serial = _integer("serial", top["serial"], 0, MAX_SERIAL)
    stamp = top["generated_at"]
    if not isinstance(stamp, str) or not 0 < len(stamp) <= MAX_STAMP_CHARS:
        raise _Invalid("generated_at")
    if serial < min_serial:
        raise FeedRejected("serial_rollback")
    experiments: list[FeedExperiment] = []
    for index, item in enumerate(listed):
        try:
            experiments.append(_experiment(item))
        except _Invalid as error:
            raise _Invalid(error.why, f"experiments[{index}]") from None
    if len({item.skill_key for item in experiments}) != len(experiments):
        raise _Invalid("duplicate_skill")
    return ExperimentFeed(marketplace=marketplace, serial=serial, experiments=tuple(experiments))


def parse_feed(raw: bytes, *, marketplace: str, min_serial: int) -> ExperimentFeed:
    """Check the whole file and return the feed, or raise `FeedRejected` (never anything else).

    The checks run in the order of S03 5.8a: size, JSON, the keys at every level, schema and
    marketplace, serial (below `min_serial` is a rollback, equal is accepted), then the values of
    each entry (weight, enums, hashes, path), then two entries for one skill.
    """
    if not isinstance(raw, bytes):
        raise TypeError("the feed must be bytes")
    if isinstance(min_serial, bool) or not isinstance(min_serial, int):
        raise TypeError("min_serial must be an integer")
    if min_serial < 0:
        raise ValueError("min_serial must not be negative")
    if len(raw) > MAX_FEED_BYTES:
        raise FeedRejected("too_large")
    try:
        return _build(raw, marketplace, min_serial)
    except _Invalid as error:
        raise FeedRejected(f"schema_invalid:{error.why}", error.where) from None

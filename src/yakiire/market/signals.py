"""Reading the signals file (`GateEvidence`, S02 4.2) strictly, and the source of live signals.

`parse_gate_evidence` takes the text or bytes of a JSON file, or an already parsed mapping, and
returns a `GateEvidence`. It is strict at every depth: a key that the format does not know is an
error, so is a key that is left out, a value of the wrong type (a bool is not a number, a float
is not a count), a duplicate key, NaN or Infinity, a text longer than 1 MiB (counted in bytes)
and a file that is not UTF-8. `gate_evidence_to_dict` is its inverse for whole-second stamps.

Every refusal is a `SignalsFileError` whose text names the file and the key path, for example
`signals file: usage.users_28d must be a whole number from 0 to 1000000000`, and never the value
that was found. An unknown key is named by its own text (printable, 40 characters at most).

PROPOSALS where the spec is silent, all recorded in the unit notes:
- a count is a whole number from 0 up to 10**9, so that a later float conversion cannot overflow;
- the provenance level is a whole number from 0 to 3, the levels of the scale;
- `lint.nonblocking_passed` may not exceed `lint.nonblocking_total`, as the other pairs;
- names are kebab case, 64 characters at most; the version is `X.Y.Z`; a model id follows the
  rule of the configuration (lowercase `[a-z0-9._:-]`, 3 to 128 characters, one digit at least),
  so a bare alias such as `sonnet` is refused;
- a skill, a model, a maintainer or a week listed twice is an error;
- `NullSignalSource` is what runs when no adapter of S05, S08, S09 or S12 is wired (OD-W2-32).
"""

import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, date, datetime
from typing import Any, Final, Protocol, runtime_checkable

from yakiire.core.redact import redact_text
from yakiire.market.area import is_owner_token
from yakiire.market.errors import SignalsFileError, SignalsUnavailable
from yakiire.market.gate_models import (
    SCAN_RECOMMENDATIONS,
    ErrorEvidence,
    EvalEvidence,
    GateEvidence,
    LintEvidence,
    RetentionEvidence,
    ScanEvidence,
    SkillAblation,
    UsageEvidence,
    WeeklyQuality,
)
from yakiire.market.models import AblationVerdict, Tier

__all__ = [
    "MAX_SIGNALS_BYTES",
    "NULL_SOURCE_ADAPTERS",
    "NullSignalSource",
    "SignalSource",
    "gate_evidence_to_dict",
    "parse_gate_evidence",
]

SOURCE: Final = "signals file"
MAX_SIGNALS_BYTES: Final = 1_048_576
MAX_COUNT: Final = 10**9
MAX_PROVENANCE_LEVEL: Final = 3
MAX_SHOWN_KEY_CHARS: Final = 40
MAX_NAME_CHARS: Final = 64
MAX_OWNER_CHARS: Final = 254
STAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
DATE_FORMAT: Final = "%Y-%m-%d"
MONDAY: Final = 0
HASH_PREFIX: Final = "sha256:"
NULL_SOURCE_ADAPTERS: Final = (
    "S05 telemetry usage/retention/errors/teams",
    "S08 eval runs",
    "S09 ablation verdicts",
    "S12 provenance",
)

TOP_KEYS: Final = (
    "plugin",
    "version",
    "content_hash",
    "current_tier",
    "first_released_at",
    "hash_first_seen_at",
    "tier_entered_at",
    "lint",
    "eval",
    "ablation",
    "supported_models",
    "usage",
    "retention",
    "errors",
    "median_tokens_per_use",
    "scan",
    "provenance_level",
    "maintainers",
    "readme_has_rollback",
    "weekly_quality",
    "canary_passed",
)
LINT_KEYS: Final = ("blocking_failures", "nonblocking_passed", "nonblocking_total")
EVAL_KEYS: Final = ("runs_passed", "runs_total", "last_pass_at")
ABLATION_KEYS: Final = ("skill", "verdicts")
USAGE_KEYS: Final = ("users_28d", "teams_28d", "active_users_28d", "p95_users_28d_in_tier")
RETENTION_KEYS: Final = ("activated", "retained")
ERROR_KEYS: Final = ("invocations", "failed")
SCAN_KEYS: Final = ("recommendation", "complete")
WEEK_KEYS: Final = ("week_start", "composite", "provisional")

_MK_STAMP: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_MK_DATE: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_MK_HASH: Final = re.compile(r"sha256:[0-9a-f]{64}")
_MK_VERSION: Final = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
_MK_KEBAB: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_MK_MODEL_ID: Final = re.compile(r"(?=[a-z0-9._:-]*[0-9])[a-z0-9._:-]{3,128}")


class _Refused(Exception):
    """A value that does not fit. It carries the reason and never the value."""


def _refusal(message: str) -> SignalsFileError:
    return SignalsFileError(f"{SOURCE}: {message}")


def _shown(key: object) -> str:
    # redacted on both sides: an unprintable character can stand before or inside a token
    printable = "".join(char for char in redact_text(str(key)) if char.isprintable())
    return redact_text(printable)[:MAX_SHOWN_KEY_CHARS]


def _dotted(path: str, key: str) -> str:
    return f"{path}.{key}" if path else key


# --- reading the text ------------------------------------------------------------------------


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _value in pairs]
    if len(keys) != len(set(keys)):
        duplicate = next(key for key in keys if keys.count(key) > 1)
        raise _Refused(f"has the key {_shown(duplicate)} twice")
    return dict(pairs)


def _no_constant(_name: str) -> Any:
    raise _Refused("holds NaN or Infinity")


def _decode(source: str | bytes) -> str:
    if isinstance(source, str):
        if len(source) > MAX_SIGNALS_BYTES:
            raise _refusal(f"is longer than {MAX_SIGNALS_BYTES} bytes")
        try:
            data = source.encode("utf-8")
        except UnicodeEncodeError:
            raise _refusal("is not valid UTF-8 text") from None
    else:
        data = source
    if len(data) > MAX_SIGNALS_BYTES:
        raise _refusal(f"is longer than {MAX_SIGNALS_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise _refusal("is not valid UTF-8 text") from None


def _load_json(text: str) -> object:
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except _Refused as refused:
        raise _refusal(str(refused)) from None
    except json.JSONDecodeError as error:
        raise _refusal(f"is not valid JSON (line {error.lineno}, column {error.colno})") from None
    except RecursionError:
        raise _refusal("is nested too deeply") from None
    except ValueError:
        raise _refusal("is not valid JSON") from None


# --- the checks of one value ------------------------------------------------------------------


def _object(value: object, path: str, keys: tuple[str, ...]) -> Mapping[str, Any]:
    """`value` as a mapping whose key set is exactly `keys`; the first fault is the error."""
    where = path or "the top level"
    if not isinstance(value, Mapping):
        raise _refusal(f"{where} must be an object")
    unknown = sorted(str(item) for item in value if item not in keys)
    if unknown:
        raise _refusal(f"{where} has the unknown key {_shown(unknown[0])}")
    for key in keys:
        if key not in value:
            raise _refusal(f"{_dotted(path, key)} is missing")
    return value


def _array(value: object, path: str) -> Sequence[Any]:
    if isinstance(value, str | bytes) or not isinstance(value, list | tuple):
        raise _refusal(f"{path} must be a list")
    return value


def _count(value: object, path: str, cap: int = MAX_COUNT) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= cap:
        raise _refusal(f"{path} must be a whole number from 0 to {cap}")
    return value


def _optional[T](convert: Callable[[object, str], T]) -> Callable[[object, str], T | None]:
    def read(value: object, path: str) -> T | None:
        return None if value is None else convert(value, path)

    return read


def _flag(value: object, path: str) -> bool:
    if not isinstance(value, bool):
        raise _refusal(f"{path} must be true or false")
    return value


def _text(pattern: re.Pattern[str], what: str) -> Callable[[object, str], str]:
    def read(value: object, path: str) -> str:
        if not isinstance(value, str) or pattern.fullmatch(value) is None:
            raise _refusal(f"{path} must be {what}")
        return value

    return read


def _name(value: object, path: str) -> str:
    if not isinstance(value, str) or len(value) > MAX_NAME_CHARS:
        raise _refusal(f"{path} must be a kebab-case name of at most {MAX_NAME_CHARS} characters")
    return _text(_MK_KEBAB, "a kebab-case name")(value, path)


def _stamp(value: object, path: str) -> datetime:
    shape = "a UTC time like 2026-12-20T00:00:00Z"
    text = _text(_MK_STAMP, shape)(value, path)
    try:
        return datetime.strptime(text, STAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        raise _refusal(f"{path} must be {shape}") from None


def _monday(value: object, path: str) -> date:
    shape = "a Monday date like 2026-12-14"
    text = _text(_MK_DATE, shape)(value, path)
    try:
        day = datetime.strptime(text, DATE_FORMAT).date()
    except ValueError:
        raise _refusal(f"{path} must be {shape}") from None
    if day.weekday() != MONDAY:
        raise _refusal(f"{path} must be {shape}")
    return day


def _ratio(value: object, path: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise _refusal(f"{path} must be a number from 0 to 1")
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise _refusal(f"{path} must be a number from 0 to 1")
    return number


def _model_id(value: object, path: str) -> str:
    return _text(_MK_MODEL_ID, "a full model id")(value, path)


def _owner(value: object, path: str) -> str:
    if not isinstance(value, str) or len(value) > MAX_OWNER_CHARS or not is_owner_token(value):
        raise _refusal(f"{path} must hold owner tokens (@user, @org/team or an e-mail)")
    return value


def _distinct_list[T](
    value: object, path: str, convert: Callable[[object, str], T], what: str
) -> tuple[T, ...]:
    items = tuple(
        convert(item, f"{path}[{index}]") for index, item in enumerate(_array(value, path))
    )
    if len(set(items)) != len(items):
        raise _refusal(f"{path} lists {what} twice")
    return items


def _not_above(path: str, part: int, whole: int, whole_path: str) -> None:
    if part > whole:
        raise _refusal(f"{path} must not exceed {whole_path}")


# --- the sections -----------------------------------------------------------------------------


def _lint(value: object) -> LintEvidence:
    data = _object(value, "lint", LINT_KEYS)
    passed = _count(data["nonblocking_passed"], "lint.nonblocking_passed")
    total = _count(data["nonblocking_total"], "lint.nonblocking_total")
    _not_above("lint.nonblocking_passed", passed, total, "lint.nonblocking_total")
    return LintEvidence(_count(data["blocking_failures"], "lint.blocking_failures"), passed, total)


def _eval(value: object) -> EvalEvidence:
    data = _object(value, "eval", EVAL_KEYS)
    passed = _count(data["runs_passed"], "eval.runs_passed")
    total = _count(data["runs_total"], "eval.runs_total")
    _not_above("eval.runs_passed", passed, total, "eval.runs_total")
    return EvalEvidence(passed, total, _optional(_stamp)(data["last_pass_at"], "eval.last_pass_at"))


def _verdicts(value: object, path: str) -> dict[str, AblationVerdict]:
    if not isinstance(value, Mapping):
        raise _refusal(f"{path} must be an object")
    found: dict[str, AblationVerdict] = {}
    for model, verdict in value.items():
        _model_id(model, f"{path} (model id)")
        try:
            found[model] = AblationVerdict(verdict)
        except ValueError:
            raise _refusal(
                f"{path} must hold the verdicts helps, borderline, absorbed, hurts or none"
            ) from None
    return found


def _ablation_entry(value: object, path: str) -> SkillAblation:
    data = _object(value, path, ABLATION_KEYS)
    skill = _name(data["skill"], _dotted(path, "skill"))
    return SkillAblation(skill, _verdicts(data["verdicts"], _dotted(path, "verdicts")))


def _ablation(value: object) -> tuple[SkillAblation, ...]:
    entries = tuple(
        _ablation_entry(item, f"ablation[{index}]")
        for index, item in enumerate(_array(value, "ablation"))
    )
    if len({entry.skill for entry in entries}) != len(entries):
        raise _refusal("ablation lists a skill twice")
    return entries


def _usage(value: object) -> UsageEvidence:
    data = _object(value, "usage", USAGE_KEYS)
    return UsageEvidence(
        users_28d=_count(data["users_28d"], "usage.users_28d"),
        teams_28d=_optional(_count)(data["teams_28d"], "usage.teams_28d"),
        active_users_28d=_count(data["active_users_28d"], "usage.active_users_28d"),
        p95_users_28d_in_tier=_optional(_count)(
            data["p95_users_28d_in_tier"], "usage.p95_users_28d_in_tier"
        ),
    )


def _retention(value: object) -> RetentionEvidence:
    data = _object(value, "retention", RETENTION_KEYS)
    activated = _count(data["activated"], "retention.activated")
    retained = _count(data["retained"], "retention.retained")
    _not_above("retention.retained", retained, activated, "retention.activated")
    return RetentionEvidence(activated, retained)


def _errors(value: object) -> ErrorEvidence:
    data = _object(value, "errors", ERROR_KEYS)
    invocations = _count(data["invocations"], "errors.invocations")
    failed = _count(data["failed"], "errors.failed")
    _not_above("errors.failed", failed, invocations, "errors.invocations")
    return ErrorEvidence(invocations, failed)


def _scan(value: object) -> ScanEvidence:
    data = _object(value, "scan", SCAN_KEYS)
    recommendation = data["recommendation"]
    for known in SCAN_RECOMMENDATIONS:
        if recommendation == known:
            return ScanEvidence(known, _flag(data["complete"], "scan.complete"))
    raise _refusal("scan.recommendation must be SAFE, CAUTION or DO_NOT_INSTALL")


def _tier(value: object, path: str) -> Tier:
    for tier in Tier:
        if value == tier.value:
            return tier
    raise _refusal(f"{path} must be always-on, core or domain")


def _week(value: object, path: str) -> WeeklyQuality:
    data = _object(value, path, WEEK_KEYS)
    return WeeklyQuality(
        week_start=_monday(data["week_start"], _dotted(path, "week_start")),
        composite=_optional(_ratio)(data["composite"], _dotted(path, "composite")),
        provisional=_flag(data["provisional"], _dotted(path, "provisional")),
    )


def _weekly_quality(value: object) -> tuple[WeeklyQuality, ...]:
    weeks = tuple(
        _week(item, f"weekly_quality[{index}]")
        for index, item in enumerate(_array(value, "weekly_quality"))
    )
    if len({week.week_start for week in weeks}) != len(weeks):
        raise _refusal("weekly_quality lists a week twice")
    return weeks


# --- the public functions ---------------------------------------------------------------------


def _evidence(data: Mapping[str, Any]) -> GateEvidence:
    return GateEvidence(
        plugin=_name(data["plugin"], "plugin"),
        version=_text(_MK_VERSION, "a version like 1.2.3")(data["version"], "version"),
        content_hash=_text(_MK_HASH, "sha256: and 64 lowercase hex characters")(
            data["content_hash"], "content_hash"
        ),
        current_tier=_tier(data["current_tier"], "current_tier"),
        first_released_at=_stamp(data["first_released_at"], "first_released_at"),
        hash_first_seen_at=_stamp(data["hash_first_seen_at"], "hash_first_seen_at"),
        tier_entered_at=_stamp(data["tier_entered_at"], "tier_entered_at"),
        lint=_lint(data["lint"]),
        eval=_eval(data["eval"]),
        ablation=_ablation(data["ablation"]),
        supported_models=_distinct_list(
            data["supported_models"], "supported_models", _model_id, "a model"
        ),
        usage=_usage(data["usage"]),
        retention=_retention(data["retention"]),
        errors=_errors(data["errors"]),
        median_tokens_per_use=_optional(_count)(
            data["median_tokens_per_use"], "median_tokens_per_use"
        ),
        scan=_scan(data["scan"]),
        provenance_level=_count(data["provenance_level"], "provenance_level", MAX_PROVENANCE_LEVEL),
        maintainers=_distinct_list(data["maintainers"], "maintainers", _owner, "a maintainer"),
        readme_has_rollback=_flag(data["readme_has_rollback"], "readme_has_rollback"),
        weekly_quality=_weekly_quality(data["weekly_quality"]),
        canary_passed=_optional(_flag)(data["canary_passed"], "canary_passed"),
    )


def parse_gate_evidence(source: str | bytes | Mapping[str, Any]) -> GateEvidence:
    """The `GateEvidence` of a signals file (text or UTF-8 bytes) or of a parsed mapping.

    Raises `SignalsFileError` for the first fault found; the text names the key path, not a value.
    """
    loaded: object = _load_json(_decode(source)) if isinstance(source, str | bytes) else source
    return _evidence(_object(loaded, "", TOP_KEYS))


def _format_stamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("a stamp of the evidence must be timezone-aware")
    return value.astimezone(UTC).strftime(STAMP_FORMAT)


def gate_evidence_to_dict(ev: GateEvidence) -> dict[str, Any]:
    """The evidence as plain JSON values in the printed key order; the parser reads it back."""
    last_pass = ev.eval.last_pass_at
    return {
        "plugin": ev.plugin,
        "version": ev.version,
        "content_hash": ev.content_hash,
        "current_tier": ev.current_tier.value,
        "first_released_at": _format_stamp(ev.first_released_at),
        "hash_first_seen_at": _format_stamp(ev.hash_first_seen_at),
        "tier_entered_at": _format_stamp(ev.tier_entered_at),
        "lint": {
            "blocking_failures": ev.lint.blocking_failures,
            "nonblocking_passed": ev.lint.nonblocking_passed,
            "nonblocking_total": ev.lint.nonblocking_total,
        },
        "eval": {
            "runs_passed": ev.eval.runs_passed,
            "runs_total": ev.eval.runs_total,
            "last_pass_at": None if last_pass is None else _format_stamp(last_pass),
        },
        "ablation": [
            {
                "skill": entry.skill,
                "verdicts": {model: verdict.value for model, verdict in entry.verdicts.items()},
            }
            for entry in ev.ablation
        ],
        "supported_models": list(ev.supported_models),
        "usage": {
            "users_28d": ev.usage.users_28d,
            "teams_28d": ev.usage.teams_28d,
            "active_users_28d": ev.usage.active_users_28d,
            "p95_users_28d_in_tier": ev.usage.p95_users_28d_in_tier,
        },
        "retention": {"activated": ev.retention.activated, "retained": ev.retention.retained},
        "errors": {"invocations": ev.errors.invocations, "failed": ev.errors.failed},
        "median_tokens_per_use": ev.median_tokens_per_use,
        "scan": {"recommendation": ev.scan.recommendation, "complete": ev.scan.complete},
        "provenance_level": ev.provenance_level,
        "maintainers": list(ev.maintainers),
        "readme_has_rollback": ev.readme_has_rollback,
        "weekly_quality": [
            {
                "week_start": week.week_start.strftime(DATE_FORMAT),
                "composite": week.composite,
                "provisional": week.provisional,
            }
            for week in ev.weekly_quality
        ],
        "canary_passed": ev.canary_passed,
    }


@runtime_checkable
class SignalSource(Protocol):
    """Where the evidence of a plugin version comes from (the adapters of S05, S08, S09, S12)."""

    def gate_evidence(self, plugin: str, version: str, *, now: datetime) -> GateEvidence:
        """The evidence for `plugin` at `version` as of `now`."""
        ...


class NullSignalSource:
    """The source of a build with no adapter wired: it never has evidence (OD-W2-32)."""

    def gate_evidence(self, plugin: str, version: str, *, now: datetime) -> GateEvidence:
        """Always raises `SignalsUnavailable` naming the four adapter families."""
        raise SignalsUnavailable(NULL_SOURCE_ADAPTERS)

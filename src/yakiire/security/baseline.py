"""The baseline: findings a person chose to live with, by exact fingerprint (S12 4.2 Baseline,
5.2 step 9, 5.12, D-S12-26, S12G-3).

A baseline is `{"schema": "yakiire.security.baseline/1", "ruleset_version": "1.0.0", "entries":
[{"fingerprint", "rule_id", "file", "reason", "approved_by"}]}`. This module is the pure model: the
strict parse of its text, the set of fingerprints it suppresses and the test of whether it is
stale. It imports neither `models` (so that `models` can name `Baseline` without a cycle) nor the
supply-chain package, opens no database, starts no process and writes nothing; the one read goes
through `core.safeio.read_untrusted_text`.

The text is untrusted, so the parse refuses what it does not know instead of guessing: an unknown
or missing key, a duplicate key (in the JSON or as a fingerprint), a fingerprint that is not 64
lowercase hex characters, a rule id the catalogue does not know (asked of `catalog.rule_by_id`,
never counted), a path that is absolute or holds `..`, a reason outside 3 to 200 characters, an
empty approver, a control, format or line-separator character in a free-text field, more than
`MAX_ENTRIES` entries and text over `MAX_BASELINE_BYTES` (1 MiB). No error repeats the text that
caused it: it names the place and the kind of problem, and the length of a value it withheld.

What is suppressed. `suppressed_set` is exactly the fingerprints of the entries, and only when the
baseline was written for the ruleset that is running (`stale` is false) and the tier honours a
baseline. A fingerprint is the hash of the rule, the file and the digest of the matched line, so an
entry never matches by rule id and file alone, and `rule_id` and `file` of an entry are labels for
the reader. `score_findings` never suppresses a critical finding, whatever the set holds. Tiers
`always-on` and `core` ignore the baseline (D-S12-26 names always-on; the design review S12G-3
adds core: those two tiers are where a repository file must not weaken the judge).

Not here: that a person recorded the entry (a ledger `baseline` event that verifies, S12G-3) and
where the file is read from belong to the callers that have a ledger and a home folder.
"""

import json
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Final, Literal, NoReturn

from yakiire.core.safeio import read_untrusted_text
from yakiire.security.catalog import rule_by_id
from yakiire.security.errors import SecurityError

__all__ = [
    "BASELINE_IGNORED_TIERS",
    "BASELINE_SCHEMA",
    "MAX_BASELINE_BYTES",
    "MAX_ENTRIES",
    "TIERS",
    "Baseline",
    "BaselineEntry",
    "BaselineError",
    "Tier",
    "load_baseline",
    "parse_baseline",
    "stale",
    "suppressed_set",
]

BASELINE_SCHEMA: Final = "yakiire.security.baseline/1"
MAX_BASELINE_BYTES: Final = 1 << 20
MAX_ENTRIES: Final = 10_000
REASON_MIN: Final = 3
REASON_MAX: Final = 200
APPROVER_MAX: Final = 200
FILE_MAX: Final = 4_096

type Tier = Literal["always-on", "core", "domain", "external"]

TIERS: Final[tuple[Tier, ...]] = ("always-on", "core", "domain", "external")
BASELINE_IGNORED_TIERS: Final[frozenset[Tier]] = frozenset({"always-on", "core"})

_WHERE: Final = "baseline"
_TOP_KEYS: Final = ("schema", "ruleset_version", "entries")
_ENTRY_KEYS: Final = ("fingerprint", "rule_id", "file", "reason", "approved_by")
# 64 lowercase hex characters, and 1 to 64 ASCII letters, digits and `.+_-` that start with a
# letter or a digit. Plain character sets, not patterns: the lengths are small and fixed.
_FINGERPRINT_CHARS: Final = 64
_HEX: Final = frozenset("0123456789abcdef")
_VERSION_MAX_CHARS: Final = 64
_ALNUM: Final = frozenset("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_VERSION_REST: Final = _ALNUM | frozenset(".+_-")
_FILE_UNSAFE: Final = frozenset({"Cc", "Cs", "Zl", "Zp"})
_TEXT_UNSAFE: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


class BaselineError(SecurityError):
    """The baseline text cannot be read as a baseline. Exit code 2, like every scanner error."""

    reason: ClassVar[str] = "baseline_invalid"

    def __init__(self, where: str, problem: str, *, offending: str | None = None) -> None:
        message = f"{where}: {problem}"
        if offending is not None:
            message += f" (value withheld, {len(offending)} characters)"
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class BaselineEntry:
    """One finding a person accepted: its fingerprint and the labels that say what and why."""

    fingerprint: str
    rule_id: str
    file: str
    reason: str
    approved_by: str


@dataclass(frozen=True, slots=True)
class Baseline:
    """The entries, in file order, and the ruleset they were written for."""

    ruleset_version: str
    entries: tuple[BaselineEntry, ...]


def parse_baseline(text: str) -> Baseline:
    """The baseline that `text` holds. Raises BaselineError for anything that is not exactly one."""
    _check_size(text)
    top = _exact_keys(_decode(text), _WHERE, _TOP_KEYS)
    if top["schema"] != BASELINE_SCHEMA:
        _fail(f"{_WHERE} schema", f"is not {BASELINE_SCHEMA!r}")
    version = _version(top["ruleset_version"])
    raw_entries = top["entries"]
    if not isinstance(raw_entries, list):
        _fail(f"{_WHERE} entries", "is not a list")
    if len(raw_entries) > MAX_ENTRIES:
        _fail(f"{_WHERE} entries", f"has more than {MAX_ENTRIES} entries")
    entries = tuple(_entry(item, index) for index, item in enumerate(raw_entries))
    seen: set[str] = set()
    for index, each in enumerate(entries):
        if each.fingerprint in seen:
            _fail(f"{_WHERE} entries[{index}]", "has a duplicate fingerprint")
        seen.add(each.fingerprint)
    return Baseline(ruleset_version=version, entries=entries)


def load_baseline(path: Path | str) -> Baseline:
    """`parse_baseline` of the file `path`, read through the safe reader.

    A symbolic link, a file that is not a regular file, one over `MAX_BASELINE_BYTES` and one that
    is not UTF-8 text raise `core.safeio.UnsafeFile` (exit code 2) before any parse.
    """
    return parse_baseline(read_untrusted_text(path, max_bytes=MAX_BASELINE_BYTES))


def stale(baseline: Baseline, ruleset_version: str) -> bool:
    """True when the baseline was written for another ruleset than `ruleset_version`.

    The comparison is exact: a baseline of the previous ruleset suppresses nothing, because its
    fingerprints were made for rules that may since have changed.
    """
    return baseline.ruleset_version != ruleset_version


def suppressed_set(
    baseline: Baseline | None, *, tier: Tier, ruleset_version: str
) -> frozenset[str]:
    """The fingerprints that the scan marks as suppressed.

    Empty without a baseline, for a stale baseline (`ruleset_version` is the running one) and at a
    tier in `BASELINE_IGNORED_TIERS`; otherwise the fingerprint of every entry. A tier that is not
    one of `TIERS` is a bug of the caller and raises ValueError, so that a typo cannot read as a
    tier that honours the baseline. Critical findings are kept out by the scorer, not here.
    """
    if tier not in TIERS:
        raise ValueError(f"unknown tier {tier!r}: expected one of {', '.join(TIERS)}")
    if baseline is None or tier in BASELINE_IGNORED_TIERS or stale(baseline, ruleset_version):
        return frozenset()
    return frozenset(each.fingerprint for each in baseline.entries)


# --- the parse ------------------------------------------------------------------------------------


def _fail(where: str, problem: str, offending: str | None = None) -> NoReturn:
    raise BaselineError(where, problem, offending=offending)


def _check_size(text: str) -> None:
    # A character is at least one byte, so a text longer than the cap in characters is over it
    # without being encoded; otherwise the bytes are counted, because the cap is on bytes.
    if len(text) > MAX_BASELINE_BYTES or (
        len(text.encode("utf-8", errors="surrogatepass")) > MAX_BASELINE_BYTES
    ):
        _fail(_WHERE, f"is larger than {MAX_BASELINE_BYTES} bytes")


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found = dict(pairs)
    if len(found) != len(pairs):
        _fail(_WHERE, "has a duplicate key")
    return found


def _no_constant(_name: str) -> NoReturn:
    _fail(_WHERE, "holds a number that is not finite")


def _decode(text: str) -> object:
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constant)
    except json.JSONDecodeError as exc:
        raise BaselineError(
            _WHERE, f"is not valid JSON (line {exc.lineno}, column {exc.colno})"
        ) from exc
    except RecursionError as exc:
        raise BaselineError(_WHERE, "is nested too deeply") from exc
    except ValueError as exc:
        raise BaselineError(_WHERE, "holds a number that is too large") from exc


def _exact_keys(value: object, where: str, keys: tuple[str, ...]) -> dict[str, object]:
    if not isinstance(value, dict):
        _fail(where, "is not an object")
    missing = [key for key in keys if key not in value]
    if missing:
        _fail(where, f"lacks {', '.join(missing)}")
    if len(value) != len(keys):
        _fail(where, "has an unknown key")
    return value


def _string(value: object, where: str) -> str:
    if not isinstance(value, str):
        _fail(where, "is not a string")
    return value


def _has_any(text: str, categories: frozenset[str]) -> bool:
    return any(unicodedata.category(char) in categories for char in text)


def _is_fingerprint(text: str) -> bool:
    return len(text) == _FINGERPRINT_CHARS and _HEX.issuperset(text)


def _is_version(text: str) -> bool:
    return (
        0 < len(text) <= _VERSION_MAX_CHARS and text[0] in _ALNUM and _VERSION_REST.issuperset(text)
    )


def _version(value: object) -> str:
    where = f"{_WHERE} ruleset_version"
    text = _string(value, where)
    if not _is_version(text):
        _fail(where, "is not a version of at most 64 letters, digits and . + _ -", text)
    return text


def _entry(value: object, index: int) -> BaselineEntry:
    place = f"{_WHERE} entries[{index}]"
    fields = _exact_keys(value, place, _ENTRY_KEYS)
    return BaselineEntry(
        fingerprint=_fingerprint(fields["fingerprint"], f"{place} fingerprint"),
        rule_id=_rule_id(fields["rule_id"], f"{place} rule_id"),
        file=_file(fields["file"], f"{place} file"),
        reason=_free_text(fields["reason"], f"{place} reason", REASON_MIN, REASON_MAX),
        approved_by=_free_text(fields["approved_by"], f"{place} approved_by", 1, APPROVER_MAX),
    )


def _fingerprint(value: object, where: str) -> str:
    text = _string(value, where)
    if not _is_fingerprint(text):
        _fail(where, "is not 64 lowercase hex characters", text)
    return text


def _rule_id(value: object, where: str) -> str:
    text = _string(value, where)
    if rule_by_id(text) is None:
        _fail(where, "is not a rule of this scanner", text)
    return text


def _file(value: object, where: str) -> str:
    text = _string(value, where)
    if not text or len(text) > FILE_MAX:
        _fail(where, f"is empty or longer than {FILE_MAX} characters", text)
    if text.startswith("/") or ".." in text.split("/"):
        _fail(where, "is not a relative path inside the scanned tree", text)
    if _has_any(text, _FILE_UNSAFE):
        _fail(where, "holds a control or line-separator character", text)
    return text


def _free_text(value: object, where: str, shortest: int, longest: int) -> str:
    text = _string(value, where)
    if not shortest <= len(text) <= longest:
        _fail(where, f"is not {shortest} to {longest} characters long", text)
    if not text.strip():
        _fail(where, "is blank", text)
    if _has_any(text, _TEXT_UNSAFE):
        _fail(where, "holds a control, format or line-separator character", text)
    return text

"""The neutral seam between the scan command line and the optional scan extension.

`scan skill` and `scan plugin` can write a report file, record a run, honour a reviewed baseline and
merge the verdict of an optional second scanner. None of that belongs to the scanner package: the
scanner reads, scores and never writes, and it must not know that a database, a ledger or a child
process exists. This module is the only thing the two sides share. It holds plain values and one
Protocol, so the command line can ask "is an extension loaded?" and hand it work without importing
it, and the extension (in `yakiire.supplychain`) can answer without the scanner importing it.

Everything here is pure: no file is read, no process is started, no environment variable is looked
at, and no regular expression is compiled (the tokens are checked with string methods, so importing
this module costs nothing). The values are frozen and slotted. `Baseline`, `Tier` and `ScanResult`
are names for the type checker only; no runtime import reaches the scanner, the baseline parser or
the supplychain package.

Text that came from outside (a verdict of the second scanner) cannot be built into a value
unscrubbed: every text field refuses a control, format, surrogate or line or paragraph separator
character, the same set `core.terminal.printable` turns into a visible escape. The scrubbing itself
(`printable`, redaction) is the extension's job; this module only refuses what was not scrubbed.
"""

import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Final, Literal, Protocol, cast

from yakiire.security.errors import SecurityError

if TYPE_CHECKING:  # names for the type checker only: no runtime edge to these modules
    from yakiire.security.baseline import Baseline, Tier
    from yakiire.security.models import ScanResult

EXTENSION_KEY: Final = "yakiire.scan_extension"

type Kind = Literal["skill", "plugin"]

MAX_RULE_CHARS: Final = 80
MAX_FILE_CHARS: Final = 4096
MAX_MESSAGE_CHARS: Final = 2000
MAX_VERSION_CHARS: Final = 64
MAX_REASON_CHARS: Final = 64
MAX_ISSUES: Final = 200
FLOORS: Final = (0, 3)
FINISHED_EXITS: Final = (0, 1, 2, 3)
SEVERITIES: Final = frozenset({"critical", "high", "medium", "low", "info"})
RECOMMENDATIONS: Final = frozenset({"SAFE", "CAUTION", "DO_NOT_INSTALL"})
SKILLSPECTOR_EXITS: Final = (0, 1)
SHA256_HEX_CHARS: Final = 64

# The categories `core.terminal.printable` turns into a visible escape: controls (Cc), format
# characters such as the bidirectional overrides (Cf), surrogates (Cs), line and paragraph
# separators (Zl, Zp).
_UNSAFE_CATEGORIES: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_TOKEN_CHARS: Final = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_")
_HEX_CHARS: Final = frozenset("0123456789abcdef")
_UNAVAILABLE_MESSAGE: Final = (
    "extension_unavailable: the scan extension is not loaded (the root command did not run)"
)


def is_display_safe(text: str) -> bool:
    """True if no character of `text` could drive a terminal (see the module docstring)."""
    return all(unicodedata.category(char) not in _UNSAFE_CATEGORIES for char in text)


def _is_whole(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_member(value: object, allowed: frozenset[str]) -> bool:
    """True if `value` is a string in `allowed`; any other type, even an unhashable one, is not."""
    return isinstance(value, str) and value in allowed


def _require_text(value: object, where: str, *, low: int, high: int) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{where} must be text")
    if not low <= len(value) <= high:
        raise ValueError(f"{where} must be {low} to {high} characters, not {len(value)}")
    if not is_display_safe(value):
        raise ValueError(f"{where} holds a control or format character: scrub it first")


def _require_notes(value: object, where: str) -> None:
    if not isinstance(value, tuple):
        raise ValueError(f"{where} must be a tuple of text")
    for note in value:
        _require_text(note, f"a note of {where}", low=0, high=MAX_FILE_CHARS)


def _is_token(value: object) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= MAX_REASON_CHARS
        and all(char in _TOKEN_CHARS for char in value)
    )


def _is_sha256_hex(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == SHA256_HEX_CHARS
        and all(char in _HEX_CHARS for char in value)
    )


@dataclass(frozen=True, slots=True)
class ExternalIssue:
    """One finding of the second scanner, already scrubbed by the extension that built it."""

    rule: str
    severity: str
    file: str
    line: int
    message: str

    def __post_init__(self) -> None:
        _require_text(self.rule, "rule", low=1, high=MAX_RULE_CHARS)
        if not _is_member(self.severity, SEVERITIES):
            raise ValueError("severity must be one of critical, high, medium, low, info")
        _require_text(self.file, "file", low=0, high=MAX_FILE_CHARS)
        if not _is_whole(self.line) or self.line < 0:
            raise ValueError("line must be a whole number of at least 0")
        _require_text(self.message, "message", low=0, high=MAX_MESSAGE_CHARS)


@dataclass(frozen=True, slots=True)
class ExternalVerdict:
    """What the second scanner said about one target: a verdict (`ok`) or a refusal (`error`).

    `ok` carries a recommendation, the exit status of the scanner (0 or 1), at most 200 issues and
    the optional version, score and severity; `reason` stays None. `error` carries only `reason`, a
    token of 1 to 64 characters from a-z, 0-9 and `_`; every other field is None or empty. The
    reason is a fixed word, never a copy of what the child printed.
    """

    name: Literal["skillspector"]
    status: Literal["ok", "error"]
    recommendation: str | None
    reason: str | None
    issues: tuple[ExternalIssue, ...] = ()
    version: str | None = None
    score: int | None = None
    severity: str | None = None
    exit: int | None = None

    def __post_init__(self) -> None:
        if self.name != "skillspector":
            raise ValueError("name must be skillspector")
        if self.status == "ok":
            self._check_ok()
        elif self.status == "error":
            self._check_error()
        else:
            raise ValueError("status must be ok or error")

    def _check_ok(self) -> None:
        if not _is_member(self.recommendation, RECOMMENDATIONS):
            raise ValueError("recommendation must be SAFE, CAUTION or DO_NOT_INSTALL")
        if self.reason is not None:
            raise ValueError("an ok verdict has no reason")
        if not _is_whole(self.exit) or self.exit not in SKILLSPECTOR_EXITS:
            raise ValueError("exit must be 0 or 1")
        if not isinstance(self.issues, tuple) or len(self.issues) > MAX_ISSUES:
            raise ValueError(f"issues must be a tuple of at most {MAX_ISSUES}")
        if not all(isinstance(issue, ExternalIssue) for issue in self.issues):
            raise ValueError("every issue must be an ExternalIssue")
        if self.severity is not None and not _is_member(self.severity, SEVERITIES):
            raise ValueError("severity must be one of critical, high, medium, low, info")
        if self.score is not None and (not _is_whole(self.score) or self.score < 0):
            raise ValueError("score must be a whole number of at least 0")
        if self.version is not None:
            _require_text(self.version, "version", low=0, high=MAX_VERSION_CHARS)

    def _check_error(self) -> None:
        if not _is_token(self.reason):
            raise ValueError("reason must be 1 to 64 characters from a-z, 0-9 and _")
        others = (self.recommendation, self.version, self.score, self.severity, self.exit)
        if any(value is not None for value in others) or self.issues != ():
            raise ValueError("an error verdict carries only its reason")


@dataclass(frozen=True, slots=True)
class ScanExtras:
    """The options of `scan skill` and `scan plugin` that only the extension understands.

    `home` alone asks for nothing: it only says where the extension looks, so `requested()` leaves
    it out and the command line refuses it when nothing else is set.
    """

    output: Path | None = None
    record: bool = False
    baseline: Path | None = None
    tier: "Tier | None" = None
    skillspector: bool = False
    home: Path | None = None

    def requested(self) -> bool:
        """True if any option that needs the extension is set."""
        return (
            self.output is not None
            or self.record
            or self.baseline is not None
            or self.tier is not None
            or self.skillspector
        )


@dataclass(frozen=True, slots=True)
class Prepared:
    """What `prepare` hands the command line before any path is scanned.

    `exit_floor` is 0 or 3: 3 lifts a clean run to partial (a stale or unapproved baseline).
    `baseline` is the baseline to honour, or None; `baseline_sha256` is set only with a baseline.
    `external` runs the second scanner on one folder, or is None when it was not asked for.
    """

    tier: "Tier | None"
    baseline: "Baseline | None"
    baseline_sha256: str | None
    external: Callable[[Path], ExternalVerdict] | None
    notes: tuple[str, ...]
    exit_floor: int
    home: Path | None = None

    def __post_init__(self) -> None:
        _require_notes(self.notes, "notes")
        if not _is_whole(self.exit_floor) or self.exit_floor not in FLOORS:
            raise ValueError("exit_floor must be 0 or 3")
        if self.baseline_sha256 is not None:
            if self.baseline is None:
                raise ValueError("baseline_sha256 needs a baseline")
            if not _is_sha256_hex(self.baseline_sha256):
                raise ValueError("baseline_sha256 must be 64 lowercase hex characters")
        if self.external is not None and not callable(self.external):
            raise ValueError("external must be callable or None")


@dataclass(frozen=True, slots=True)
class Finished:
    """What `finish` hands back after the scan: notes for stderr and the exit code (0 to 3)."""

    notes: tuple[str, ...]
    exit_code: int

    def __post_init__(self) -> None:
        _require_notes(self.notes, "notes")
        if not _is_whole(self.exit_code) or self.exit_code not in FINISHED_EXITS:
            raise ValueError("exit_code must be 0, 1, 2 or 3")


class ScanExtension(Protocol):
    """The two calls the command line makes: `prepare` before the scan, `finish` after it."""

    def prepare(self, extras: ScanExtras, *, ruleset_version: str) -> Prepared: ...

    def finish(
        self,
        extras: ScanExtras,
        prepared: Prepared,
        results: Sequence["ScanResult"],
        *,
        folders: Sequence[Path],
        rendered: str,
        exit_code: int,
        target_kind: Kind,
    ) -> Finished: ...


class ExtensionUnavailable(SecurityError):
    """The command line was asked for the extension and none is loaded (exit 2).

    The seam answers "unavailable"; it never imports the extension itself, so a program started
    without the root command (an embedder that calls the sub-command directly) fails closed here
    instead of silently dropping an option that was asked for.
    """

    reason: ClassVar[str] = "extension_unavailable"

    def __init__(self) -> None:
        super().__init__(_UNAVAILABLE_MESSAGE)


def extension_from(obj: object) -> ScanExtension:
    """The extension held in `obj` (the Click `ctx.obj`), or ExtensionUnavailable.

    `obj` must be a Mapping that binds EXTENSION_KEY to something with a callable `prepare` and a
    callable `finish`. None, any other kind of object, a missing key or an incomplete value all
    raise; the answer is never None and nothing is imported.
    """
    if not isinstance(obj, Mapping):
        raise ExtensionUnavailable
    value = obj.get(EXTENSION_KEY)
    if value is None or not callable(getattr(value, "prepare", None)):
        raise ExtensionUnavailable
    if not callable(getattr(value, "finish", None)):
        raise ExtensionUnavailable
    return cast("ScanExtension", value)

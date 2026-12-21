"""The typed errors of the lock and baseline commands, and the one way to describe any error.

Thirteen classes, each a `SupplychainError` with the stable `reason` of the closed table of the
wave (contract section 2) and a fixed `summary`. A class says WHERE and WHAT KIND of problem, never
the value that caused it: a value handed as `offending` keeps only its length. `errors.py` is
pinned to its seven names by `test_errors.py`, so the new classes live here, the way `lockfile.py`
and `revocation.py` already keep their own.

`describe(error)` is what every command uses to turn a caught exception into the lines it prints
and the exit code it returns:

- `HomeUnsafe` becomes reason `unsafe_home` with the library reason (`home_mode_open` ...) as the
  detail. Wave 1 (`scan --baseline`) prints the library reason as the reason itself; the lock
  commands print `unsafe_home` plus `detail`, because the plan types this refusal `unsafe_home`.
  The divergence is deliberate and pinned by a test;
- any other `YakiireError` keeps its own exit code and its own `reason` (`FeedError`, `StoreError`,
  `LockBusy` ...); an error with no usable reason gets the reason `error`;
- anything else is a defect: `internal error (TypeName)`, exit 2, no traceback and not one word of
  the exception's own message, because that text can hold a path or a secret.

The message of a typed error was made printable once, where `SecurityError` built it; a message of
another `YakiireError` is made printable here, once. Standard library, the error base classes and
`core.terminal` at the top level; `homecheck` (which loads `core.config`) is imported inside
`describe`.
"""

import re
from dataclasses import dataclass
from typing import ClassVar, Final

from yakiire.core.errors import YakiireError
from yakiire.core.terminal import printable
from yakiire.security.errors import SecurityError
from yakiire.supplychain.errors import SupplychainError

__all__ = [
    "EXIT_USAGE",
    "GENERIC_REASON",
    "INTERNAL_REASON",
    "UNSAFE_HOME_REASON",
    "ApprovalChallengeFailed",
    "BadText",
    "BadUsage",
    "DiffHexUnavailable",
    "ErrorReport",
    "FeedRejected",
    "HashMismatch",
    "LedgerWriteFailed",
    "LockWriteFailed",
    "PluginUnsupported",
    "RescanUnavailable",
    "ResolverUnavailable",
    "SourcePathUnsupported",
    "UnknownKey",
    "describe",
]

EXIT_USAGE: Final = 2
UNSAFE_HOME_REASON: Final = "unsafe_home"
INTERNAL_REASON: Final = "internal_error"
GENERIC_REASON: Final = "error"
_SLUG: Final = re.compile(r"[a-z][a-z0-9_]{0,63}")


class ApprovalChallengeFailed(SupplychainError):
    """The answer typed at the approval prompt was not the challenge: EOF, empty, too long, any
    other text. No retry; nothing was written."""

    reason: ClassVar[str] = "approval_challenge_failed"
    summary: ClassVar[str] = "the approval answer did not match the challenge"


class LockWriteFailed(SupplychainError):
    """The lock file could not be written after the ledger rows were: a compensating `fail` row
    follows (S12G-10 known limit: an approval stands even when the lock write failed)."""

    reason: ClassVar[str] = "lock_write_failed"
    summary: ClassVar[str] = "skills.lock could not be written"


class LedgerWriteFailed(SupplychainError):
    """A ledger row or its mirror could not be written."""

    reason: ClassVar[str] = "ledger_write_failed"
    summary: ClassVar[str] = "the ledger could not be written"


class BadText(SupplychainError):
    """A text option (`--as`, `--note`, `--reason`, `--ref`) holds a control, format, surrogate or
    separator character, or is longer than 200 characters."""

    reason: ClassVar[str] = "bad_text"
    summary: ClassVar[str] = "a text option holds a character or a length that is not allowed"


class BadUsage(SupplychainError):
    """The arguments do not make a command: a missing or a conflicting selector, a bad value."""

    reason: ClassVar[str] = "bad_usage"
    summary: ClassVar[str] = "the command line is not valid"


class UnknownKey(SupplychainError):
    """No entry of the lock file has this key."""

    reason: ClassVar[str] = "unknown_key"
    summary: ClassVar[str] = "no entry of skills.lock has this key"


class HashMismatch(SupplychainError):
    """The hash given on the command line is not the hash of the entry it names."""

    reason: ClassVar[str] = "hash_mismatch"
    summary: ClassVar[str] = "the hash does not match the entry"


class ResolverUnavailable(SupplychainError):
    """`lock verify` needs a place to find the sources and none was given."""

    reason: ClassVar[str] = "resolver_unavailable"
    summary: ClassVar[str] = "no source resolver is available"


class RescanUnavailable(SupplychainError):
    """`lock verify --rescan` needs the verifier of wave 3, which this build does not have."""

    reason: ClassVar[str] = "rescan_unavailable"
    summary: ClassVar[str] = "rescanning is not available in this build"


class DiffHexUnavailable(SupplychainError):
    """`lock diff --against HEX` cannot show a file list: only a hash is known on that side."""

    reason: ClassVar[str] = "diff_hex_unavailable"
    summary: ClassVar[str] = "a file list cannot be shown against a bare hash"


class PluginUnsupported(SupplychainError):
    """`lock add` does not lock plugin keys yet."""

    reason: ClassVar[str] = "plugin_unsupported"
    summary: ClassVar[str] = "plugin entries cannot be locked yet"


class SourcePathUnsupported(SupplychainError):
    """The path to lock is not a real folder inside the scope root, or its relative form cannot be
    written in the lock file (a link, the root itself, a `.` or `..` segment)."""

    reason: ClassVar[str] = "source_path_unsupported"
    summary: ClassVar[str] = "the path cannot be locked"


class FeedRejected(SupplychainError):
    """A revocation feed was refused. `detail` is the reason of the library's own error, a slug."""

    reason: ClassVar[str] = "feed_rejected"
    summary: ClassVar[str] = "the revocation feed was rejected"

    def __init__(
        self,
        where: str = "",
        problem: str = "",
        *,
        offending: str | None = None,
        detail: str = "",
    ) -> None:
        super().__init__(where, problem, offending=offending)
        self.detail = detail if _SLUG.fullmatch(detail) else ""


@dataclass(frozen=True, slots=True)
class ErrorReport:
    """What a command prints and returns for a failure: `message` is already printable."""

    exit_code: int
    reason: str
    detail: str | None
    message: str


def describe(error: Exception) -> ErrorReport:
    """The report of any exception; see the module text for the three cases."""
    from yakiire.supplychain.homecheck import HomeUnsafe  # loads core.config: not at import time

    if isinstance(error, HomeUnsafe):
        detail = _slug(error.reason) or None
        return ErrorReport(error.exit_code, UNSAFE_HOME_REASON, detail, _message(error))
    if isinstance(error, YakiireError):
        reason = _slug(getattr(error, "reason", None)) or GENERIC_REASON
        detail = _slug(error.detail) if isinstance(error, FeedRejected) else ""
        return ErrorReport(error.exit_code, reason, detail or None, _message(error))
    name = printable(type(error).__name__)
    return ErrorReport(EXIT_USAGE, INTERNAL_REASON, None, f"internal error ({name})")


def _slug(value: object) -> str:
    return value if isinstance(value, str) and _SLUG.fullmatch(value) else ""


def _message(error: YakiireError) -> str:
    text = str(error)
    return text if isinstance(error, SecurityError) else printable(text)

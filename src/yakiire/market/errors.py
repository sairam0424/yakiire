"""The errors of the marketplace package and the exit code each one maps to (contract C5).

Every error of this package is a `MarketError`, whose exit code is 2 (a usage or configuration
class of failure, D-X-5). `ConfigError` is core's class, re-exported and not redefined, and a
`HashRefused` from the folder hasher is raised as it is; `exit_code_of` maps both to 2 as well.

Messages name a key, a path or a program, never a value, a ref or an environment value. The one
free-text part, the first stderr line of a failed git call, is kept on `GitError.detail`,
sanitized, and is never part of `str(error)`.
"""

from typing import ClassVar, Final

from yakiire.core.errors import ConfigError, YakiireError

__all__ = [
    "ConfigError",
    "EvidenceError",
    "GitError",
    "GitHubApiError",
    "GitHubRateLimited",
    "LayoutError",
    "MarketError",
    "ReleaseConflict",
    "SignalsFileError",
    "SignalsUnavailable",
    "VersionContentConflict",
    "exit_code_of",
]

MARKET_EXIT_CODE: Final = 2
DEFAULT_EXIT_CODE: Final = 1
MAX_DETAIL_CHARS: Final = 200

# The hasher's refusal lives in `yakiire.core.folderhash`, which the pure modules of this package
# may not import (contract C2). It is recognised by where it is defined, along the whole class
# chain, so a subclass counts and a look-alike class of the same name elsewhere does not.
_HASH_REFUSED: Final = ("yakiire.core.folderhash", "HashRefused")


class MarketError(YakiireError):
    """Base class of every error the marketplace package raises on purpose."""

    exit_code: ClassVar[int] = MARKET_EXIT_CODE


class LayoutError(MarketError):
    """A path or a folder does not follow the marketplace layout."""


class GitError(MarketError):
    """A git call failed. The text is the verb and the exit status, nothing from git itself."""

    def __init__(self, verb: str, returncode: int, detail: str = "") -> None:
        super().__init__(f"git {verb} failed (exit {returncode})")
        self.verb = verb
        self.returncode = returncode
        self.detail = sanitize_detail(detail)


class GitHubApiError(MarketError):
    """A call to the GitHub API failed."""


class GitHubRateLimited(GitHubApiError):
    """GitHub asked the caller to wait `retry_after_s` seconds."""

    def __init__(self, retry_after_s: int) -> None:
        super().__init__(f"GitHub rate limit reached; retry after {retry_after_s} s")
        self.retry_after_s = retry_after_s


class EvidenceError(MarketError):
    """The evidence a gate needs is missing, malformed or does not match its subject."""


class ReleaseConflict(MarketError):
    """A release cannot be written because one already exists in a different state."""


class VersionContentConflict(MarketError):
    """A version that is already released would get different content."""


class SignalsFileError(MarketError):
    """A signals file is unreadable or does not have the expected shape."""


class SignalsUnavailable(MarketError):
    """One or more signal adapters could not deliver, so the evidence cannot be built."""

    def __init__(self, adapters: tuple[str, ...]) -> None:
        names = ", ".join(sorted(adapters))
        super().__init__(f"signals unavailable from: {names}" if names else "signals unavailable")
        self.adapters = tuple(adapters)


def sanitize_detail(text: str) -> str:
    """The first non-blank line of a stderr text, printable only, cut to 200 characters."""
    first_line = next((line for line in text.splitlines() if line.strip()), "")
    printable = "".join(char for char in first_line if char.isprintable())
    return printable[:MAX_DETAIL_CHARS]


def _is_hash_refused(exc: BaseException) -> bool:
    return any((cls.__module__, cls.__qualname__) == _HASH_REFUSED for cls in type(exc).__mro__)


def exit_code_of(exc: BaseException) -> int:
    """The process exit code for an exception.

    2 for a `MarketError`, a `ConfigError` and a `HashRefused`; the own `exit_code` of any other
    exception that has an integer one (every other `YakiireError`); 1 for the rest.
    """
    if isinstance(exc, MarketError | ConfigError) or _is_hash_refused(exc):
        return MARKET_EXIT_CODE
    code = getattr(exc, "exit_code", DEFAULT_EXIT_CODE)
    if isinstance(code, int) and not isinstance(code, bool):
        return code
    return DEFAULT_EXIT_CODE

"""The GitHub adapter of the marketplace CI: reviews and CODEOWNERS errors through `gh`.

`GhCliGitHub` implements `GitHubPort` (what MK-017 and MK-018 ask of GitHub) on top of an injected
`GhRunner`. This module starts no process and imports no networking module and not `core.proc`:
the runner is the seam, a callable that takes the arguments after the program name and returns a
`GhReply`. The real runner (a guarded later unit) is the only part that runs `gh`; the tests pass a
scripted fake, so every branch here is exercised without a network.

Two calls exist, each with one exact argument list (every flag has a row for `gh api` in the
argument rules of `core.proc`; `-H`, `-f`, `--hostname` and `--include` are never used):

- `list_reviews`: `api --paginate --slurp -- repos/<repo>/pulls/<n>/reviews?per_page=100`. The
  output is a JSON array of pages; the pages are joined in order, so the reviews stay oldest first.
- `codeowners_errors`: `api -- repos/<repo>/codeowners/errors?ref=<commit>`, an object with an
  `errors` list, each entry turned into one `path:line: message` line. The commit is 40 lower-case
  hex digits; anything else is refused before any call, so no other text reaches the query.

Rate limits: a failed call whose output mentions `HTTP 429`, or `HTTP 403` with "rate limit", is
a rate limit. The wait comes from a `retry-after: N` line or from `x-ratelimit-reset` minus the
clock. A wait of at most `max_wait_s` is slept once and the call is made once more; an unknown or
longer wait raises `GitHubRateLimited` at once, without sleeping. Because the real argument list
has no `--include`, real `gh` prints no response headers, so against real `gh` a rate limit
normally raises without a retry (the safe direction); the retry path is exercised through the fake
runner only.

Secrets: the token travels only in the environment mapping handed to the runner, under `GH_TOKEN`.
It is never in an argument list, in `repr`/`str`, in an exception text, or in the detail of a
failure (the detail is the first output line with the token replaced by `***`).
"""

import json
import math
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Final, Protocol

from yakiire.market.errors import (
    GitHubApiError,
    GitHubRateLimited,
    MarketError,
    sanitize_detail,
)
from yakiire.market.gh_port import Review, ReviewState, is_repo_slug

__all__ = [
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_MAX_WAIT_S",
    "DEFAULT_TIMEOUT_S",
    "MAX_REVIEWS",
    "TOKEN_ENV_KEY",
    "GhCallFailed",
    "GhCliGitHub",
    "GhReply",
    "GhRunner",
]

MAX_REVIEWS: Final = 5_000
MAX_PULL_NUMBER: Final = 2_147_483_647
DEFAULT_MAX_WAIT_S: Final = 60.0
DEFAULT_TIMEOUT_S: Final = 30.0
DEFAULT_MAX_OUTPUT_BYTES: Final = 16 * 1024 * 1024
# PROPOSAL: the wait reported when GitHub limited the call and said nothing about how long.
UNKNOWN_RETRY_AFTER_S: Final = 60
TOKEN_ENV_KEY: Final = "GH_TOKEN"
TOKEN_MASK: Final = "***"
SHAPE_MESSAGE: Final = "unexpected response shape"

_MK_REPO: Final = re.compile(r"[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}")
_MK_COMMIT: Final = re.compile(r"[0-9a-f]{40}")
_MK_HTTP_429: Final = re.compile(r"\bHTTP 429\b")
_MK_HTTP_403: Final = re.compile(r"\bHTTP 403\b")
_MK_RETRY_AFTER: Final = re.compile(r"\bretry-after:\s*(\d{1,9})\b", re.IGNORECASE)
_MK_RATE_RESET: Final = re.compile(r"\bx-ratelimit-reset:\s*(\d{1,12})\b", re.IGNORECASE)

_STATES: Final[Mapping[str, ReviewState]] = MappingProxyType(
    {
        "approved": "approved",
        "changes_requested": "changes_requested",
        "commented": "commented",
        "dismissed": "dismissed",
        "pending": "pending",
    }
)


@dataclass(frozen=True, slots=True)
class GhReply:
    """What one `gh` call gave back; `repr` shows the exit status only (the text may hold data)."""

    returncode: int
    stdout: str = field(default="", repr=False)
    stderr: str = field(default="", repr=False)


class GhRunner(Protocol):
    """Runs `gh` with `args` (everything after the program name) and returns what it printed."""

    def __call__(
        self,
        args: Sequence[str],
        *,
        env: Mapping[str, str],
        timeout_s: float,
        max_output_bytes: int,
    ) -> GhReply: ...


class GhCallFailed(GitHubApiError):
    """A `gh api` call exited non-zero. `detail` is the sanitized first output line, token masked.

    The detail is never part of `str(error)`, which is the verb and the exit status only.
    """

    def __init__(self, returncode: int, detail: str = "") -> None:
        super().__init__(f"gh api failed (exit {returncode})")
        self.returncode = returncode
        self.detail = sanitize_detail(detail)


def _shape_error() -> GitHubApiError:
    return GitHubApiError(SHAPE_MESSAGE)


def _require_repo(repo: str) -> None:
    if not isinstance(repo, str) or _MK_REPO.fullmatch(repo) is None or not is_repo_slug(repo):
        raise GitHubApiError("repository is not an owner/name slug")


def _require_commit(ref: str) -> None:
    if not isinstance(ref, str) or _MK_COMMIT.fullmatch(ref) is None:
        raise GitHubApiError("commit id must be 40 lower-case hex digits")


def _require_number(number: int) -> None:
    if not isinstance(number, int) or isinstance(number, bool) or not 0 < number <= MAX_PULL_NUMBER:
        raise GitHubApiError("pull request number must be a positive integer")


def _output_text(reply: GhReply) -> str:
    return f"{reply.stderr}\n{reply.stdout}"


def _is_rate_limited(reply: GhReply) -> bool:
    if reply.returncode == 0:
        return False
    text = _output_text(reply)
    if _MK_HTTP_429.search(text) is not None:
        return True
    return _MK_HTTP_403.search(text) is not None and "rate limit" in text.lower()


def _wait_seconds(reply: GhReply, now: float) -> int | None:
    """The seconds GitHub asked for, or None when the output does not say."""
    text = _output_text(reply)
    retry_after = _MK_RETRY_AFTER.search(text)
    if retry_after is not None:
        return int(retry_after.group(1))
    reset = _MK_RATE_RESET.search(text)
    if reset is not None:
        return max(0, math.ceil(int(reset.group(1)) - now))
    return None


def _load_json(text: str) -> object:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        raise _shape_error() from None


def _parse_review(item: object) -> Review:
    if not isinstance(item, dict):
        raise _shape_error()
    user = item.get("user")
    login = user.get("login") if isinstance(user, dict) else None
    state_text = item.get("state")
    commit_id = item.get("commit_id")
    submitted = item.get("submitted_at")
    if not (isinstance(login, str) and isinstance(state_text, str) and isinstance(commit_id, str)):
        raise _shape_error()
    state = _STATES.get(state_text.lower())
    if state is None:
        raise _shape_error()
    try:
        submitted_at = datetime.fromisoformat(submitted) if isinstance(submitted, str) else None
        # PROPOSAL: only a pending review may lack a time (GitHub sends none for it).
        if submitted_at is None and state != "pending":
            raise _shape_error()
        return Review(login, state, commit_id, submitted_at)
    except ValueError:
        raise _shape_error() from None


def _parse_reviews(text: str) -> tuple[Review, ...]:
    pages = _load_json(text)
    if not isinstance(pages, list):
        raise _shape_error()
    reviews: list[Review] = []
    for page in pages:
        if not isinstance(page, list):
            raise _shape_error()
        for item in page:
            if len(reviews) >= MAX_REVIEWS:
                raise GitHubApiError(f"more than {MAX_REVIEWS} reviews")
            reviews.append(_parse_review(item))
    return tuple(reviews)


def _describe_codeowners_error(entry: object) -> str:
    if not isinstance(entry, dict):
        raise _shape_error()
    path = entry.get("path")
    line = entry.get("line")
    message = entry.get("message")
    if not (isinstance(path, str) and isinstance(message, str)):
        raise _shape_error()
    if not isinstance(line, int) or isinstance(line, bool):
        raise _shape_error()
    return f"{sanitize_detail(path)}:{line}: {sanitize_detail(message)}"


def _parse_codeowners_errors(text: str) -> tuple[str, ...]:
    body = _load_json(text)
    if not isinstance(body, dict):
        raise _shape_error()
    entries = body.get("errors")
    if not isinstance(entries, list):
        raise _shape_error()
    return tuple(_describe_codeowners_error(entry) for entry in entries)


class GhCliGitHub:
    """`GitHubPort` over an injected `gh` runner, with one bounded retry on a short rate limit."""

    __slots__ = (
        "_env",
        "_max_output_bytes",
        "_max_wait_s",
        "_now",
        "_runner",
        "_sleeper",
        "_timeout_s",
        "_token",
    )

    def __init__(
        self,
        runner: GhRunner,
        *,
        token: str,
        env: Mapping[str, str],
        sleeper: Callable[[float], None] = time.sleep,
        now: Callable[[], float] = time.time,
        max_wait_s: float = DEFAULT_MAX_WAIT_S,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    ) -> None:
        if not token or not token.isprintable() or any(char.isspace() for char in token):
            raise ValueError("token must be a non-empty text without spaces")
        if max_wait_s < 0 or timeout_s <= 0 or max_output_bytes <= 0:
            raise ValueError("max_wait_s must be >= 0 and timeout_s and max_output_bytes > 0")
        self._runner = runner
        self._token = token
        self._env: Mapping[str, str] = MappingProxyType(dict(env))
        self._sleeper = sleeper
        self._now = now
        self._max_wait_s = max_wait_s
        self._timeout_s = timeout_s
        self._max_output_bytes = max_output_bytes

    def __repr__(self) -> str:
        return "GhCliGitHub()"

    def list_reviews(self, repo: str, number: int) -> tuple[Review, ...]:
        """Every review of pull request `number` of `repo`, oldest first, all pages joined."""
        _require_repo(repo)
        _require_number(number)
        endpoint = f"repos/{repo}/pulls/{number}/reviews?per_page=100"
        return _parse_reviews(self._call(("api", "--paginate", "--slurp", "--", endpoint)))

    def codeowners_errors(self, repo: str, ref: str) -> tuple[str, ...]:
        """The errors in the CODEOWNERS file of `repo` at commit `ref`, one line each."""
        _require_repo(repo)
        _require_commit(ref)
        endpoint = f"repos/{repo}/codeowners/errors?ref={ref}"
        return _parse_codeowners_errors(self._call(("api", "--", endpoint)))

    def _run(self, args: tuple[str, ...]) -> GhReply:
        env = MappingProxyType({**self._env, TOKEN_ENV_KEY: self._token})
        try:
            return self._runner(
                args,
                env=env,
                timeout_s=self._timeout_s,
                max_output_bytes=self._max_output_bytes,
            )
        except MarketError:
            raise
        except Exception as exc:
            # The text of a runner failure may hold the environment: only the class name is kept.
            raise GitHubApiError(f"gh api could not be run ({type(exc).__name__})") from None

    def _limit_error(self, reply: GhReply) -> GitHubRateLimited:
        wait = _wait_seconds(reply, self._now())
        return GitHubRateLimited(UNKNOWN_RETRY_AFTER_S if wait is None else wait)

    def _failure(self, reply: GhReply) -> GhCallFailed:
        text = reply.stderr if reply.stderr.strip() else reply.stdout
        return GhCallFailed(reply.returncode, text.replace(self._token, TOKEN_MASK))

    def _call(self, args: tuple[str, ...]) -> str:
        reply = self._run(args)
        if _is_rate_limited(reply):
            wait = _wait_seconds(reply, self._now())
            if wait is None or wait > self._max_wait_s:
                raise self._limit_error(reply)
            self._sleeper(wait)
            reply = self._run(args)
            if _is_rate_limited(reply):
                raise self._limit_error(reply)
        if reply.returncode != 0:
            raise self._failure(reply)
        if len(reply.stdout.encode("utf-8")) > self._max_output_bytes:
            raise GitHubApiError("gh api output is too large")
        return reply.stdout

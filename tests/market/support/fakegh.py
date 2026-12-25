"""Two fakes of the GitHub side: a scripted `gh` runner and a scripted `GitHubPort`.

`FakeGhRunner` is the `GhRunner` of the tests of `github.GhCliGitHub`: it returns the queued
replies in order, records every call (the argument list, a read-only copy of the environment, the
time limit and the output cap) and raises a queued exception where one was queued. A call with
nothing left to give raises `AssertionError`, so a retry loop that never stops cannot pass.

`FakeGitHub` is the `GitHubPort` of the tests of the checks that read GitHub (MK-017, MK-018):
it returns the reviews and CODEOWNERS errors it was given, or raises the exception it was given,
and records each call. It runs no process and opens no socket.
"""

import json
from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from yakiire.market.gh_port import Review
from yakiire.market.github import GhReply

__all__ = [
    "DEFAULT_COMMIT",
    "DEFAULT_TIME",
    "FakeGhRunner",
    "FakeGitHub",
    "RecordedCall",
    "failed_reply",
    "ok_reply",
    "review_item",
    "slurped",
]

DEFAULT_COMMIT: Final = "a" * 40
DEFAULT_TIME: Final = "2026-01-02T03:04:05Z"


def review_item(
    login: str = "alice",
    state: str = "APPROVED",
    commit_id: str = DEFAULT_COMMIT,
    submitted_at: str | None = DEFAULT_TIME,
) -> dict[str, object]:
    """One review object as the GitHub API spells it (the state upper case)."""
    return {
        "user": {"login": login},
        "state": state,
        "commit_id": commit_id,
        "submitted_at": submitted_at,
    }


def slurped(*pages: Sequence[object]) -> str:
    """The output of `gh api --paginate --slurp`: a JSON array holding one array per page."""
    return json.dumps([list(page) for page in pages])


def ok_reply(stdout: str) -> GhReply:
    return GhReply(returncode=0, stdout=stdout, stderr="")


def failed_reply(returncode: int = 1, stderr: str = "", stdout: str = "") -> GhReply:
    return GhReply(returncode=returncode, stdout=stdout, stderr=stderr)


@dataclass(frozen=True, slots=True)
class RecordedCall:
    """One call the fake runner saw."""

    args: tuple[str, ...]
    env: Mapping[str, str]
    timeout_s: float
    max_output_bytes: int


class FakeGhRunner:
    """A `GhRunner` that gives scripted replies and records what it was asked."""

    def __init__(self, replies: Iterable[GhReply | BaseException] = ()) -> None:
        self._replies: deque[GhReply | BaseException] = deque(replies)
        self.calls: list[RecordedCall] = []

    def queue(self, *replies: GhReply | BaseException) -> None:
        self._replies.extend(replies)

    def __call__(
        self,
        args: Sequence[str],
        *,
        env: Mapping[str, str],
        timeout_s: float,
        max_output_bytes: int,
    ) -> GhReply:
        self.calls.append(
            RecordedCall(tuple(args), MappingProxyType(dict(env)), timeout_s, max_output_bytes)
        )
        if not self._replies:
            raise AssertionError("FakeGhRunner has no scripted reply left")
        reply = self._replies.popleft()
        if isinstance(reply, BaseException):
            raise reply
        return reply


class FakeGitHub:
    """A `GitHubPort` with fixed answers; `raises` makes every call fail with that exception."""

    def __init__(
        self,
        *,
        reviews: Sequence[Review] = (),
        codeowners: Sequence[str] = (),
        raises: Exception | None = None,
    ) -> None:
        self._reviews = tuple(reviews)
        self._codeowners = tuple(codeowners)
        self._raises = raises
        self.review_calls: list[tuple[str, int]] = []
        self.codeowners_calls: list[str] = []
        self.codeowners_refs: list[str] = []

    def list_reviews(self, repo: str, number: int) -> tuple[Review, ...]:
        self.review_calls.append((repo, number))
        if self._raises is not None:
            raise self._raises
        return self._reviews

    def codeowners_errors(self, repo: str, ref: str) -> tuple[str, ...]:
        self.codeowners_calls.append(repo)
        self.codeowners_refs.append(ref)
        if self._raises is not None:
            raise self._raises
        return self._codeowners

"""The GitHub port of the marketplace CI: what MK-017 and MK-018 ask of GitHub.

This module is pure. It holds value types and one `Protocol` and nothing that runs: the real
adapter (a guarded later unit that talks to `gh` through the process runner) and the fakes of the
tests satisfy the shape, so the checks are written once against the port and tested without a
network.

- `Review` is one pull request review as the checks read it. The state is lower case, whatever
  the API spelled it, and an aware `submitted_at` orders the reviews of one reviewer.
- `GitHubPort.list_reviews(repo, number)` returns every review of a pull request in chronological
  order, paging inside the adapter, so the caller never sees a page boundary.
- `GitHubPort.codeowners_errors(repo, ref)` returns the problems GitHub reports for the CODEOWNERS
  file as it is at the commit `ref`; an empty tuple means the file is valid. The ref is required:
  without one GitHub reports on the default branch, not on what a pull request proposes.

`is_repo_slug` is the one check of an `owner/name` text. It is here, next to the port, because
every caller that hands a repository to the port (and so to a GitHub path) must have passed it.
"""

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Literal, Protocol, get_args, runtime_checkable

__all__ = [
    "MAX_OWNER_CHARS",
    "MAX_REPO_NAME_CHARS",
    "REVIEW_STATES",
    "GitHubPort",
    "Review",
    "ReviewState",
    "is_repo_slug",
]

MAX_OWNER_CHARS: Final = 39
MAX_REPO_NAME_CHARS: Final = 100

ReviewState = Literal["approved", "changes_requested", "commented", "dismissed", "pending"]
REVIEW_STATES: Final[tuple[str, ...]] = get_args(ReviewState)

_MK_OWNER: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?")
_MK_REPO_NAME: Final = re.compile(r"[A-Za-z0-9._-]+")
_DOT_NAMES: Final = frozenset({".", ".."})


def is_repo_slug(text: str) -> bool:
    """True when the text is exactly `owner/name` in the characters GitHub allows.

    A name of `.` or `..` is refused: it would climb out of the path the slug is placed in.
    """
    owner, slash, name = text.partition("/")
    return (
        bool(slash)
        and len(owner) <= MAX_OWNER_CHARS
        and _MK_OWNER.fullmatch(owner) is not None
        and len(name) <= MAX_REPO_NAME_CHARS
        and _MK_REPO_NAME.fullmatch(name) is not None
        and name not in _DOT_NAMES
    )


def _is_plain_token(text: object) -> bool:
    return (
        isinstance(text, str)
        and bool(text)
        and text.isprintable()
        and not any(char.isspace() for char in text)
    )


@dataclass(frozen=True, slots=True)
class Review:
    """One review of a pull request: who, what they decided, on which commit, and when."""

    login: str
    state: ReviewState
    commit_id: str
    submitted_at: datetime | None

    def __post_init__(self) -> None:
        if not _is_plain_token(self.login):
            raise ValueError("Review.login must be a non-empty text without spaces")
        if self.state not in REVIEW_STATES:
            raise ValueError("Review.state is not one of REVIEW_STATES")
        if not _is_plain_token(self.commit_id):
            raise ValueError("Review.commit_id must be a non-empty text without spaces")
        if self.submitted_at is not None and self.submitted_at.tzinfo is None:
            raise ValueError("Review.submitted_at must be timezone-aware")


@runtime_checkable
class GitHubPort(Protocol):
    """What the CI asks of GitHub; every failure is a `GitHubApiError` or `GitHubRateLimited`."""

    def list_reviews(self, repo: str, number: int) -> tuple[Review, ...]:
        """Every review of pull request `number` of `repo`, oldest first, all pages joined."""
        ...

    def codeowners_errors(self, repo: str, ref: str) -> tuple[str, ...]:
        """The errors in the CODEOWNERS file of `repo` at commit `ref`; empty when it is valid."""
        ...

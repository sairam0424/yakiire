"""The open-pull-request port of the tier moves: push the move branch by id, then `gh pr create`.

`GhCliPullRequests` implements `PullRequestPort` on top of an injected `GhRunner` (the seam of
`github.py`). This module starts no process, imports no networking module and not `core.proc`; the
real runner, the code that starts `gh`, is blocker B1 and is not built here. The tests pass a
scripted runner and ask `core.proc` only to vet the argument list, which starts nothing.

One call, one exact argument list (it is the `gh pr create` row of `core.proc`; the token is never
in it):

    pr create --repo <slug> --base <branch> --head <branch> --title <text> --body <text> [--draft]

`core.proc` refuses any option VALUE that starts with a hyphen, so a title or a body that starts
with one is refused here first, with a `PullRequestError` (exit code 2). A title or a body is also
refused when it is empty, too long (200 and 8000 characters), holds a NUL or cannot be encoded.
`repo` must pass `gh_port.is_repo_slug`, and `base` and `head` are branch names that pass
`validate_ref` (an object id and `HEAD` are not branch names). The token travels only in the
environment mapping handed to the runner, under `GH_TOKEN`, like `GhCliGitHub`.

`gh pr create` prints the URL of the new pull request as its only line of stdout. Anything else
(no URL, two lines, another host or another path) is a `PullRequestError` that does not repeat the
text. A non-zero reply is `PullRequestError('gh pr create failed (exit N)')`; its `detail` is the
sanitized first output line with the token masked and is never part of `str(error)`.

`open_move_pr` is the only code path that pushes a move. It checks everything it can (repository,
base and head) BEFORE the push, pushes `<commit>:refs/heads/<branch>` through `RemoteGit.push`
(never forced: a rejection, such as a branch that already exists at another commit, is a
`MoveError`; an input the remote port refuses stays a `GitRefusal`), and only then calls the port
once. If the port fails after the push, the branch stays on the remote; asking again pushes the same
commit again (a no-op) and opens the pull request. Nothing calls it without `--open-pr`, and the
command that passes that flag is not built in this milestone.
"""

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final, Protocol

from yakiire.market.errors import GitError, GitHubApiError, MarketError, sanitize_detail
from yakiire.market.gh_port import is_repo_slug
from yakiire.market.git_port import GitRefusal, validate_ref
from yakiire.market.github import TOKEN_ENV_KEY, TOKEN_MASK, GhReply, GhRunner
from yakiire.market.gittree import MoveError
from yakiire.market.remote_port import BRANCH_PREFIX, RemoteGit

__all__ = [
    "MAX_BODY_CHARS",
    "MAX_TITLE_CHARS",
    "MOVE_BODY_FIRST_LINE",
    "PR_MAX_OUTPUT_BYTES",
    "PR_TIMEOUT_S",
    "GhCliPullRequests",
    "PullRequestError",
    "PullRequestPort",
    "PushedMove",
    "open_move_pr",
]

PR_TIMEOUT_S: Final = 60.0
PR_MAX_OUTPUT_BYTES: Final = 65_536
MAX_TITLE_CHARS: Final = 200
MAX_BODY_CHARS: Final = 8_000
HEAD_NAME: Final = "HEAD"
# A fixed first line without a hyphen: a generated body can never trip the rule of `core.proc`.
MOVE_BODY_FIRST_LINE: Final = "Tier move prepared by yakiire."
MOVE_TITLE_PREFIX: Final = "Tier move "
MOVE_BODY_LAST_LINE: Final = "Review the evidence file in this change before merging."
NOT_A_REPO: Final = "repository is not an owner/name slug"
NO_URL: Final = "gh pr create did not print a pull request URL"
TOO_LARGE: Final = "gh pr create output is too large"
PUSH_FAILED: Final = "the move branch was not pushed (the remote refused it)"

_MK_OBJECT_ID: Final = re.compile(r"[0-9a-f]{40}")
_MK_PULL_URL: Final = re.compile(
    r"https://github\.com/[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}/pull/[0-9]{1,10}"
)


class PullRequestError(GitHubApiError):
    """A pull request could not be opened. Exit code 2.

    `detail` is the sanitized first output line of a failed `gh` call, token masked. It is never
    part of `str(error)`, which names a key or the verb and the exit status only.
    """

    def __init__(self, message: str, detail: str = "") -> None:
        super().__init__(message)
        self.detail = sanitize_detail(detail)


class PullRequestPort(Protocol):
    """What a move asks of GitHub once its branch is pushed: one pull request, by URL."""

    def open(
        self,
        repo: str,
        base: str,
        head: str,
        title: str,
        body: str,
        *,
        draft: bool = True,
    ) -> str:
        """Open a pull request of `head` into `base` in `repo` and return its URL."""
        ...


class PushedMove(Protocol):
    """The two read-only facts of a built tier move that publishing it needs."""

    @property
    def commit(self) -> str: ...

    @property
    def branch(self) -> str: ...


def _require_repo(repo: object) -> None:
    if not isinstance(repo, str) or not is_repo_slug(repo):
        raise PullRequestError(NOT_A_REPO)


def _require_branch(name: object, field: str) -> None:
    message = f"{field} is not a branch name"
    if not isinstance(name, str) or name == HEAD_NAME or _MK_OBJECT_ID.fullmatch(name):
        raise PullRequestError(message)
    try:
        validate_ref(name)
    except GitRefusal:
        raise PullRequestError(message) from None


def _is_encodable(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _require_text(text: object, limit: int, field: str) -> None:
    if (
        not isinstance(text, str)
        or not text.strip()
        or len(text) > limit
        or "\0" in text
        or not _is_encodable(text)
        or text.startswith("-")
    ):
        raise PullRequestError(f"{field} is empty, too long, not text or starts with a hyphen")


def _create_args(
    repo: str, base: str, head: str, title: str, body: str, *, draft: bool
) -> tuple[str, ...]:
    args = (
        "pr",
        "create",
        "--repo",
        repo,
        "--base",
        base,
        "--head",
        head,
        "--title",
        title,
        "--body",
        body,
    )
    return (*args, "--draft") if draft else args


def _pull_url(stdout: str) -> str:
    text = stdout.strip()
    if _MK_PULL_URL.fullmatch(text) is None:
        raise PullRequestError(NO_URL)
    return text


class GhCliPullRequests:
    """`PullRequestPort` over an injected `gh` runner."""

    __slots__ = ("_env", "_runner", "_token")

    def __init__(self, runner: GhRunner, *, token: str, env: Mapping[str, str]) -> None:
        if not token or not token.isprintable() or any(char.isspace() for char in token):
            raise ValueError("token must be a non-empty text without spaces")
        self._runner = runner
        self._token = token
        self._env: Mapping[str, str] = MappingProxyType(dict(env))

    def __repr__(self) -> str:
        return "GhCliPullRequests()"

    def open(
        self,
        repo: str,
        base: str,
        head: str,
        title: str,
        body: str,
        *,
        draft: bool = True,
    ) -> str:
        """Open the pull request and return its URL; every input is checked before `gh` runs."""
        _require_repo(repo)
        _require_branch(base, "base")
        _require_branch(head, "head")
        _require_text(title, MAX_TITLE_CHARS, "title")
        _require_text(body, MAX_BODY_CHARS, "body")
        reply = self._run(_create_args(repo, base, head, title, body, draft=draft))
        if reply.returncode != 0:
            raise self._failure(reply)
        if len(reply.stdout.encode("utf-8")) > PR_MAX_OUTPUT_BYTES:
            raise PullRequestError(TOO_LARGE)
        return _pull_url(reply.stdout)

    def _run(self, args: tuple[str, ...]) -> GhReply:
        env = MappingProxyType({**self._env, TOKEN_ENV_KEY: self._token})
        try:
            return self._runner(
                args, env=env, timeout_s=PR_TIMEOUT_S, max_output_bytes=PR_MAX_OUTPUT_BYTES
            )
        except MarketError:
            raise
        except Exception as exc:
            # The text of a runner failure may hold the environment: only the class name is kept.
            raise PullRequestError(
                f"gh pr create could not be run ({type(exc).__name__})"
            ) from None

    def _failure(self, reply: GhReply) -> PullRequestError:
        text = reply.stderr if reply.stderr.strip() else reply.stdout
        return PullRequestError(
            f"gh pr create failed (exit {reply.returncode})",
            text.replace(self._token, TOKEN_MASK),
        )


def _move_title(branch: str) -> str:
    return f"{MOVE_TITLE_PREFIX}{branch}"[:MAX_TITLE_CHARS]


def _move_body(move: PushedMove) -> str:
    lines = (
        MOVE_BODY_FIRST_LINE,
        "",
        f"Branch: {move.branch}",
        f"Commit: {move.commit}",
        "",
        MOVE_BODY_LAST_LINE,
    )
    return "\n".join(lines)


def _push_move(move: PushedMove, remote: RemoteGit, remote_name: str) -> None:
    refspec = f"{move.commit}:{BRANCH_PREFIX}{move.branch}"
    try:
        remote.push(remote_name, [refspec])
    except GitRefusal:
        raise
    except GitError as exc:
        raise MoveError(PUSH_FAILED) from exc


def open_move_pr(
    move: PushedMove,
    remote: RemoteGit,
    prs: PullRequestPort,
    *,
    remote_name: str,
    repo: str,
    base_branch: str,
    draft: bool = True,
) -> str:
    """Push the move branch by id, then open one pull request for it; return the URL.

    `PullRequestError` for a repository, base or head the port would refuse (before any push),
    `GitRefusal` for a remote or refspec the remote port refuses, `MoveError` when the push is
    rejected (the branch is never forced). Nothing is opened after a failed push.
    """
    _require_repo(repo)
    _require_branch(base_branch, "base")
    _require_branch(move.branch, "head")
    _push_move(move, remote, remote_name)
    title = _move_title(move.branch)
    return prs.open(repo, base_branch, move.branch, title, _move_body(move), draft=draft)

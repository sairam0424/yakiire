"""The remote port of the marketplace: the git operations that touch another repository.

M1 and M2 never push or fetch, so `git_port` has no such operation. This module is the port of the
release step (milestone M3): `RemoteGit` names the three calls it needs, `GitRun` is the one thing
`gitremote.GitRemote` is built on, and the validators and refspec constants say what may reach a
remote. The module is pure: it starts no process and imports only the standard library and
`yakiire.market`.

What may be asked of a remote, and what is refused with a `GitRefusal` before any process exists
(the text is the kind of the input and the word "refused", never the input; contract C5):

- a remote is a name (`[A-Za-z0-9._-]{1,64}`, not starting with `-` or `.`), an `https://` or
  `ssh://` URL, or an scp-like `user@host:path`. A URL holds no user password (`user:secret@`),
  no whitespace, no control character, no `::` (the `ext::` and `transport::` forms) and its host
  does not start with `-` (an option in disguise);
- a pushed refspec is `<40hex>:refs/heads/<name>` (a branch moves to a commit) or
  `refs/tags/<tag>:refs/tags/<tag>` (a release tag keeps its name). A refspec that starts with `+`
  (force) or `:` (delete), a short id, a name that `validate_ref` refuses, a tag that
  `validate_tag_name` refuses, or a source and destination that differ for a tag, never leaves;
- a fetched refspec is `refs/heads/<n>:refs/heads/<n>` (a fresh temporary repository) or
  `refs/heads/<n>:refs/yakiire/<m>` (PROPOSAL d: the tip of a re-plan lands in
  `refs/yakiire/release-tip`, never in a branch of the owner's repository);
- the ref of a head lookup is a full `refs/heads/...` or `refs/tags/...` name.

Real transport is out of reach of the tests (blocker B4: `core.proc` pins `GIT_ALLOW_PROTOCOL` to
`https:ssh`), so the tests of the adapter prove the argument lists, and `tests/market/support/
fakeremote.py` stands in for the network.
"""

import re
from collections.abc import Mapping, Sequence
from typing import Final, Protocol

from yakiire.market.git_port import GitRefusal, validate_ref, validate_tag_name

__all__ = [
    "BRANCH_PREFIX",
    "RELEASE_REF",
    "SYNC_FETCH_REFSPEC",
    "TAG_PREFIX",
    "TIP_FETCH_REFSPEC",
    "TIP_REF",
    "GitRun",
    "RemoteGit",
    "validate_fetch_refspec",
    "validate_head_ref",
    "validate_push_refspec",
    "validate_push_refspecs",
    "validate_remote",
]

BRANCH_PREFIX: Final = "refs/heads/"
TAG_PREFIX: Final = "refs/tags/"
SCRATCH_PREFIX: Final = "refs/yakiire/"
RELEASE_REF: Final = "refs/heads/release"
TIP_REF: Final = "refs/yakiire/release-tip"
# Into a fresh temporary repository (sync) and into a private ref of the owner's one (re-plan).
SYNC_FETCH_REFSPEC: Final = f"{RELEASE_REF}:{RELEASE_REF}"
TIP_FETCH_REFSPEC: Final = f"{RELEASE_REF}:{TIP_REF}"

MAX_REMOTE_NAME_CHARS: Final = 64
MAX_REMOTE_URL_CHARS: Final = 512
REMOTE_REFUSED: Final = "remote refused"
REFSPEC_REFUSED: Final = "refspec refused"
HEAD_REF_REFUSED: Final = "ref refused"

_MK_OBJECT_ID: Final = re.compile(r"[0-9a-f]{40}")
_MK_REMOTE_NAME: Final = re.compile(rf"[A-Za-z0-9_][A-Za-z0-9._-]{{0,{MAX_REMOTE_NAME_CHARS - 1}}}")
_MK_HOST: Final = r"[A-Za-z0-9][A-Za-z0-9.-]*"
_MK_USER: Final = r"[A-Za-z0-9_][A-Za-z0-9._~%+-]*"
_MK_REMOTE_URL: Final = re.compile(
    rf"(?:https|ssh)://(?:{_MK_USER}@)?{_MK_HOST}(?::[0-9]{{1,5}})?(?:/[A-Za-z0-9._~%+=,@-]*)*"
)
_MK_SCP_LIKE: Final = re.compile(rf"{_MK_USER}@{_MK_HOST}:[A-Za-z0-9._~%+=,@/-]+")


class GitRun(Protocol):
    """What `gitremote.GitRemote` runs git with: `market.gitexec.GitExec` satisfies it.

    A failed call raises `GitError`; its stdout is lost on a non-zero exit and only the first
    sanitized stderr line survives, so no caller classifies a failure by what git printed.
    """

    def run(
        self,
        args: Sequence[str],
        *,
        stdin: bytes | None = None,
        env_extra: Mapping[str, str] | None = None,
    ) -> bytes:
        """Run git with these arguments and return its stdout."""
        ...


class RemoteGit(Protocol):
    """The three git operations that reach a remote; no force, no delete, no clone.

    A hostile remote or refspec is refused with `GitRefusal` before any process, and a failed git
    call is a `GitError`. `push` does not classify a failure: a caller that needs to tell a lost
    race from an outage asks `remote_head` afterwards.
    """

    def remote_head(self, remote: str, ref: str) -> str | None:
        """The 40-hex id the remote holds at exactly this ref, or None when it holds none."""
        ...

    def push(self, remote: str, refspecs: Sequence[str]) -> None:
        """Push the refspecs in one atomic call: every ref moves forward or none does."""
        ...

    def fetch(self, remote: str, refspec: str) -> None:
        """Fetch one ref (no tags) into the repository the call is bound to."""
        ...


def validate_remote(remote: str) -> str:
    """The remote when it is a safe name, URL or scp-like address; else `GitRefusal`.

    The three forms are allow-lists, so whitespace, control characters, `::`, a leading `-` and a
    password in the URL are refused without a rule of their own.
    """
    if len(remote) <= MAX_REMOTE_URL_CHARS and (
        _MK_REMOTE_NAME.fullmatch(remote)
        or _MK_REMOTE_URL.fullmatch(remote)
        or _MK_SCP_LIKE.fullmatch(remote)
    ):
        return remote
    raise GitRefusal(REMOTE_REFUSED)


def _checked_ref(ref: str, prefix: str, message: str) -> str:
    """The ref when it starts with `prefix`, has a name after it and `validate_ref` accepts it."""
    if not ref.startswith(prefix) or ref == prefix:
        raise GitRefusal(message)
    try:
        return validate_ref(ref)
    except GitRefusal:
        raise GitRefusal(message) from None


def validate_head_ref(ref: str) -> str:
    """The ref of a head lookup: a full `refs/heads/...` or `refs/tags/...` name; else refused."""
    prefix = BRANCH_PREFIX if ref.startswith(BRANCH_PREFIX) else TAG_PREFIX
    return _checked_ref(ref, prefix, HEAD_REF_REFUSED)


def _split_refspec(refspec: str) -> tuple[str, str]:
    source, colon, destination = refspec.partition(":")
    if not colon or not source or not destination or ":" in destination:
        raise GitRefusal(REFSPEC_REFUSED)
    return source, destination


def validate_push_refspec(refspec: str) -> str:
    """The refspec when it is `<40hex>:refs/heads/<name>` or `refs/tags/<tag>:refs/tags/<tag>`.

    Both sides must pass the validators of `git_port`; a forced (`+`), a deleting (`:`) and every
    other shape is refused.
    """
    source, destination = _split_refspec(refspec)
    if _MK_OBJECT_ID.fullmatch(source):
        _checked_ref(destination, BRANCH_PREFIX, REFSPEC_REFUSED)
        return refspec
    if source == destination and source.startswith(TAG_PREFIX):
        try:
            validate_tag_name(source.removeprefix(TAG_PREFIX))
        except GitRefusal:
            raise GitRefusal(REFSPEC_REFUSED) from None
        return refspec
    raise GitRefusal(REFSPEC_REFUSED)


def validate_push_refspecs(refspecs: Sequence[str]) -> tuple[str, ...]:
    """Every refspec of one push, checked; at least one, and not one bare string.

    `git push -- <remote>` with no refspec pushes by the repository's own configuration, which is
    never what the release step means, and a string is a sequence of one-character refspecs.
    """
    if isinstance(refspecs, str) or not refspecs:
        raise GitRefusal(REFSPEC_REFUSED)
    return tuple(validate_push_refspec(spec) for spec in refspecs)


def validate_fetch_refspec(refspec: str) -> str:
    """The refspec when it fetches `refs/heads/<n>` into itself or into `refs/yakiire/<m>`."""
    source, destination = _split_refspec(refspec)
    _checked_ref(source, BRANCH_PREFIX, REFSPEC_REFUSED)
    if destination != source:
        _checked_ref(destination, SCRATCH_PREFIX, REFSPEC_REFUSED)
    return refspec

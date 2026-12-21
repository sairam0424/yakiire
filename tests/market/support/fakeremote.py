"""An in-memory remote that implements `RemoteGit`, for the tests of the release step (M3-U06).

Real transport is out of reach of the tests (blocker B4: `core.proc` pins `GIT_ALLOW_PROTOCOL` to
`https:ssh`, so a push or fetch to a local repository is refused by git), so this fake stands in
for the network. It keeps one ref map and applies the rules a real server applies to a fast-forward
only client:

- a branch moves to a commit when it does not exist, is at that commit already, or the injected
  `is_ancestor(old, new)` says the old tip is an ancestor of the new commit; anything else is a
  non-fast-forward and is rejected;
- a tag is created, or already there at the same commit; a tag at another commit is rejected (a
  tag is never moved), and a tag the client does not have locally (`local_tags`) is an error;
- a push is atomic: every refspec is applied or none is, and a rejection raises
  `GitError('push', 1, 'rejected')`, the only thing the real runner would report as well;
- `before_push` runs at the start of every push and may move a tip with `set_ref`, which is how a
  test makes another pusher win between a plan and the push;
- `on_fetch(local_ref, tip)` runs on every successful fetch, so a test can build the other
  pusher's commit in its local repository with `gitrepo.commit_files` (ids are deterministic).

Inputs are checked by the same validators as the real adapter, so a hostile remote or refspec is a
`GitRefusal` here too. State is replaced, never changed in place: `refs`, `fetched`, `push_log` and
`pushed_refspecs` return copies. `ancestors` and `ancestry_of` walk real commits with
`cat-file -p -- <sha>` (no `rev-list`: it has no argument row) for a test that wants real history.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from yakiire.market.errors import GitError
from yakiire.market.git_port import validate_ref
from yakiire.market.remote_port import (
    TAG_PREFIX,
    GitRun,
    validate_fetch_refspec,
    validate_head_ref,
    validate_push_refspecs,
    validate_remote,
)

__all__ = ["FakeRemote", "IsAncestor", "PushCall", "ancestors", "ancestry_of", "parents_of"]

type IsAncestor = Callable[[str, str], bool]

NOT_FOUND_EXIT: int = 128
REJECTED_EXIT: int = 1
PARENT_PREFIX: str = "parent "
MAX_WALK_COMMITS: int = 10_000


@dataclass(frozen=True, slots=True)
class PushCall:
    """One call of `push`: the remote, the refspecs in order and whether the push was accepted."""

    remote: str
    refspecs: tuple[str, ...]
    accepted: bool


def _same_commit_only(old: str, new: str) -> bool:
    return old == new


class FakeRemote:
    """One remote repository in memory; see the module text for the rules it applies."""

    __slots__ = (
        "_before_push",
        "_fetched",
        "_is_ancestor",
        "_local_tags",
        "_on_fetch",
        "_push_log",
        "_refs",
    )

    def __init__(
        self,
        refs: Mapping[str, str] | None = None,
        *,
        local_tags: Mapping[str, str] | None = None,
        is_ancestor: IsAncestor | None = None,
        before_push: Callable[["FakeRemote"], None] | None = None,
        on_fetch: Callable[[str, str], None] | None = None,
    ) -> None:
        self._refs: dict[str, str] = dict(refs or {})
        self._local_tags: dict[str, str] = dict(local_tags or {})
        self._is_ancestor: IsAncestor = is_ancestor or _same_commit_only
        self._before_push = before_push
        self._on_fetch = on_fetch
        self._fetched: dict[str, str] = {}
        self._push_log: tuple[PushCall, ...] = ()

    @property
    def refs(self) -> dict[str, str]:
        """A copy of the ref map: full ref name -> 40-hex id."""
        return dict(self._refs)

    @property
    def fetched(self) -> dict[str, str]:
        """A copy of what fetches wrote on the client side: local ref -> the fetched tip."""
        return dict(self._fetched)

    @property
    def push_log(self) -> tuple[PushCall, ...]:
        """Every call of `push` in order, rejected ones included."""
        return self._push_log

    @property
    def pushed_refspecs(self) -> tuple[str, ...]:
        """The refspecs of the accepted pushes, flat and in order."""
        return tuple(spec for call in self._push_log if call.accepted for spec in call.refspecs)

    def set_ref(self, ref: str, commit: str) -> None:
        """Move a ref as another pusher would (a hook of a test calls this)."""
        self._refs = {**self._refs, ref: commit}

    def remote_head(self, remote: str, ref: str) -> str | None:
        validate_remote(remote)
        validate_head_ref(ref)
        return self._refs.get(ref)

    def push(self, remote: str, refspecs: Sequence[str]) -> None:
        validate_remote(remote)
        specs = validate_push_refspecs(refspecs)
        if self._before_push is not None:
            self._before_push(self)
        updated = dict(self._refs)
        try:
            for spec in specs:
                self._apply(updated, spec)
        except GitError:
            self._push_log = (*self._push_log, PushCall(remote, specs, accepted=False))
            raise
        self._refs = updated
        self._push_log = (*self._push_log, PushCall(remote, specs, accepted=True))

    def fetch(self, remote: str, refspec: str) -> None:
        validate_remote(remote)
        validate_fetch_refspec(refspec)
        source, _, destination = refspec.partition(":")
        tip = self._refs.get(source)
        if tip is None:
            raise GitError("fetch", NOT_FOUND_EXIT, "couldn't find remote ref")
        if self._on_fetch is not None:
            self._on_fetch(destination, tip)
        self._fetched = {**self._fetched, destination: tip}

    def _apply(self, updated: dict[str, str], spec: str) -> None:
        """Apply one refspec to the working copy of the ref map, or raise the rejection."""
        source, _, destination = spec.partition(":")
        current = updated.get(destination)
        if source.startswith(TAG_PREFIX):
            commit = self._local_tags.get(source)
            if commit is None:
                raise GitError("push", REJECTED_EXIT, "src refspec does not match any")
            if current is not None and current != commit:
                raise GitError("push", REJECTED_EXIT, "rejected")
            updated[destination] = commit
            return
        if current is not None and not self._is_ancestor(current, source):
            raise GitError("push", REJECTED_EXIT, "rejected")
        updated[destination] = source


def parents_of(run: GitRun, commit: str) -> tuple[str, ...]:
    """The parent ids in the header of a commit, from `cat-file -p -- <commit>`."""
    text = run.run(["cat-file", "-p", "--", validate_ref(commit)]).decode("utf-8", "replace")
    header = text.partition("\n\n")[0]
    return tuple(
        line.removeprefix(PARENT_PREFIX)
        for line in header.splitlines()
        if line.startswith(PARENT_PREFIX)
    )


def ancestors(run: GitRun, tip: str, *, limit: int = MAX_WALK_COMMITS) -> frozenset[str]:
    """Every commit reachable from `tip`, `tip` included; more than `limit` is an error."""
    seen: set[str] = set()
    pending = [tip]
    while pending:
        commit = pending.pop()
        if commit in seen:
            continue
        if len(seen) >= limit:
            raise ValueError("the history is longer than the walk limit")
        seen.add(commit)
        pending.extend(parents_of(run, commit))
    return frozenset(seen)


def ancestry_of(run: GitRun) -> IsAncestor:
    """The `is_ancestor(old, new)` predicate of a repository: `old` is reachable from `new`."""

    def is_ancestor(old: str, new: str) -> bool:
        return old in ancestors(run, new)

    return is_ancestor

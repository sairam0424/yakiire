"""Publish a release: classify a refused push, re-plan on a new tip, resume, never rewind (S02 5.9).

`publish_release` is the loop over `prepare_release` and `push_release`. The release branch is
fast-forward only, so a push is lost to another pusher, never forced. Each attempt starts with one
question to the remote, `remote_head(release)`, and then does exactly one of three things:

1. The tip is the plan's `previous_release_commit` (none for a first release): prepare the commit
   and push once. An accepted push ends the loop with `ReleaseResult(noop=False)`.
2. The tip is another commit: fetch it into `refs/yakiire/release-tip` (PROPOSAL d, never a branch
   of the owner's repository) and read its `index.json`. If that index was built from the plan's
   own source commit the release is published already (a run whose answer was lost, or a second
   run of the same release): `ReleaseResult(noop=True)` with the tip as `release_commit`, and
   nothing is pushed. Otherwise the plan is rebuilt on the fetched tip with `plan_release` (the
   same marketplace bytes, the fetched tip as `previous_release_commit`) and the attempt is spent.
3. The push failed with a `GitError`. The error is classified WITHOUT git's text (`GitExec` keeps
   only one sanitized stderr line, and no wording is a contract): the remote is asked for the tip
   again. The tip the attempt was built on means no race, so a protected branch, a hook or a tag
   refusal surfaces as the `GitError` it is and is not retried. Another tip means the push lost
   a race: the plan is rebuilt on that tip as in step 2 and the attempt is spent. A `GitRefusal`
   (a hostile value refused before any process) is never classified and never retried.

After `max_attempts` attempts (3 by default) without success the result is `ReleaseConflict`
(nothing was published by this call). No attempt ever pushes a `+` (force) or `:` (delete) refspec;
the refspecs are those of `prepare_release`, which `validate_push_refspec` checks again.

`created_tags` of the result lists every tag this CALL created, over all attempts, in order; a
tag made by attempt 1 is not made again by attempt 2 and still counts.

Two refusals keep a re-plan from damaging the marketplace (PROPOSALS, `ReleaseConflict`, nothing
pushed, no hash in the message):

- The source commit of the release a plan follows (the fetched tip of a re-plan, or the plan's own
  `previous_release_commit` on the first push) must be the plan's source commit or one of its
  ancestors. Otherwise a plan made from an older commit (a manual re-run of yesterday's workflow)
  would still be a fast-forward of the release branch while it rewound the marketplace: newer
  versions would become retirements and tier moves would be reversed with no evidence. The check
  runs before anything is prepared or pushed, on the first push as much as on a re-plan (a
  security review found the first push unguarded). The ancestry is a breadth-first walk over
  `cat-file -p -- <sha>` parent lines through the `GitRun` port, at most `MAX_ANCESTRY_WALK`
  commits (the port has no `merge-base` or `rev-list` row), so a history that is longer than the
  bound is refused, not trusted. Without `run` the walk is impossible and any later release is
  refused; a first release has nothing to rewind and needs no `run`.
- A plan that has a `previous_release_commit` while the remote holds no release branch (it was
  deleted) is refused: the plan's premise is gone and a first release must be planned again.

`max_attempts` below 1 is a `ReleasePlanError`. The module is pure: standard library and
`yakiire.market` only; git is reached through the ports.
"""

from collections import deque
from dataclasses import dataclass
from typing import Final

from yakiire.market.errors import GitError, ReleaseConflict
from yakiire.market.git_port import GitRefusal, GitRunner, Identity, validate_ref
from yakiire.market.index_read import read_release_index
from yakiire.market.release import ReleasePlan, ReleasePlanError, plan_release
from yakiire.market.release_publish import (
    RELEASE_BRANCH_REF,
    PreparedRelease,
    prepare_release,
    push_release,
)
from yakiire.market.remote_port import TIP_FETCH_REFSPEC, TIP_REF, GitRun, RemoteGit

__all__ = [
    "DEFAULT_MAX_ATTEMPTS",
    "MAX_ANCESTRY_WALK",
    "ReleaseResult",
    "publish_release",
]

DEFAULT_MAX_ATTEMPTS: Final = 3
MAX_ANCESTRY_WALK: Final = 2000
DEFAULT_REMOTE: Final = "origin"

_PARENT_PREFIX: Final = "parent "
_MOVED: Final = "the release branch kept moving, nothing was published"
_GONE: Final = "the release branch is gone from the remote"
_NOT_NEWER: Final = "the release branch holds a source that is not in the history of this release"
_WALK_LIMIT: Final = f"the history walk stopped after {MAX_ANCESTRY_WALK} commits"
_NO_RUNNER: Final = "a re-plan needs a git runner to check the release history"
_ATTEMPTS: Final = "max_attempts must be at least 1"


@dataclass(frozen=True, slots=True)
class ReleaseResult:
    """The outcome of `publish_release`.

    `release_commit` is the commit the remote holds at the release branch (this call's own, or the
    one that was there already when `noop`); `created_tags` are the tags this call created;
    `attempts` is the number of the attempt that ended the loop; `noop` is True when nothing was
    pushed because the release was published already.
    """

    release_commit: str
    created_tags: tuple[str, ...]
    attempts: int
    noop: bool


@dataclass(frozen=True, slots=True)
class _Ports:
    git: GitRunner
    remote: RemoteGit
    run: GitRun | None
    remote_name: str
    identity: Identity


@dataclass(frozen=True, slots=True)
class _AlreadyPublished:
    commit: str


@dataclass(frozen=True, slots=True)
class _Pushed:
    """One push: the prepared release, whether the remote took it, and the tip seen afterwards."""

    prepared: PreparedRelease
    accepted: bool
    tip_after: str | None


# --- ancestry ---------------------------------------------------------------------------------


def _parents(run: GitRun, commit: str) -> tuple[str, ...]:
    """The parent ids in the header of a commit, from `cat-file -p -- <commit>`."""
    raw = run.run(["cat-file", "-p", "--", validate_ref(commit)])
    header = raw.decode("utf-8", errors="replace").partition("\n\n")[0]
    return tuple(
        line.removeprefix(_PARENT_PREFIX)
        for line in header.splitlines()
        if line.startswith(_PARENT_PREFIX)
    )


def _reaches(run: GitRun, start: str, wanted: str) -> bool:
    """True when `wanted` is `start` or one of its ancestors, reading at most the walk bound.

    Breadth first, so an ancestor a few commits back is found after a few reads. A history that
    is longer than the bound is `ReleaseConflict`: "not found yet" is never read as "not there".
    """
    seen = {start}
    queue = deque([start])
    reads = 0
    while queue:
        commit = queue.popleft()
        if commit == wanted:
            return True
        if reads >= MAX_ANCESTRY_WALK:
            raise ReleaseConflict(_WALK_LIMIT)
        reads += 1
        for parent in _parents(run, commit):
            if parent not in seen:
                seen.add(parent)
                queue.append(parent)
    return False


def _require_history(run: GitRun | None, tip_source: str, own_source: str) -> None:
    if run is None:
        raise ReleaseConflict(_NO_RUNNER)
    if not _reaches(run, own_source, tip_source):
        raise ReleaseConflict(_NOT_NEWER)


# --- one attempt ------------------------------------------------------------------------------


def _require_forward(plan: ReleasePlan, ports: _Ports) -> None:
    """A later release is built from the source of the release it follows, or from a descendant.

    A first release (no previous commit) has nothing to rewind. The previous index is read from
    the commit the plan itself names, which the plan was built from, so it is local.
    """
    if plan.previous_release_commit is None:
        return
    previous = read_release_index(ports.git, plan.previous_release_commit)
    _require_history(ports.run, previous.source_commit, plan.source_commit)


def _follow(plan: ReleasePlan, tip: str | None, ports: _Ports) -> ReleasePlan | _AlreadyPublished:
    """Fetch the release tip, then say it is ours already or rebuild the plan on it."""
    if tip is None:
        raise ReleaseConflict(_GONE)
    ports.remote.fetch(ports.remote_name, TIP_FETCH_REFSPEC)
    fetched = ports.git.rev_parse(TIP_REF)
    index = read_release_index(ports.git, fetched)
    if index.source_commit == plan.source_commit:
        return _AlreadyPublished(fetched)
    _require_history(ports.run, index.source_commit, plan.source_commit)
    return plan_release(
        index,
        plan.head,
        ports.git,
        marketplace_bytes=plan.marketplace_bytes,
        previous_release_commit=fetched,
    )


def _push_once(plan: ReleasePlan, tip: str | None, ports: _Ports) -> _Pushed:
    """Prepare and push; a `GitError` is a lost race only when the tip is no longer `tip`."""
    prepared = prepare_release(plan, ports.git, identity=ports.identity)
    try:
        push_release(prepared, ports.remote, remote_name=ports.remote_name)
    except GitRefusal:
        raise
    except GitError:
        after = ports.remote.remote_head(ports.remote_name, RELEASE_BRANCH_REF)
        if after == tip:
            raise
        return _Pushed(prepared, accepted=False, tip_after=after)
    return _Pushed(prepared, accepted=True, tip_after=tip)


def _merged(created: tuple[str, ...], new: tuple[str, ...]) -> tuple[str, ...]:
    return created + tuple(name for name in new if name not in created)


def publish_release(
    plan: ReleasePlan,
    git: GitRunner,
    remote: RemoteGit,
    *,
    identity: Identity,
    remote_name: str = DEFAULT_REMOTE,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    run: GitRun | None = None,
) -> ReleaseResult:
    """Publish the plan, re-planning on a moved release branch, up to `max_attempts` attempts.

    `ReleaseConflict` when every attempt was spent, when the fetched tip is not built from an
    ancestor of the plan's source commit (or the history cannot be walked), and when the branch
    is gone; the `GitError` of a push that was not a lost race is re-raised as it is. `run` is the
    `GitRun` of the same repository as `git`, needed only when a re-plan happens (PROPOSAL e).
    """
    if max_attempts < 1:
        raise ReleasePlanError(_ATTEMPTS)
    ports = _Ports(git, remote, run, remote_name, identity)
    current = plan
    created: tuple[str, ...] = ()
    for attempt in range(1, max_attempts + 1):
        tip = remote.remote_head(remote_name, RELEASE_BRANCH_REF)
        if tip == current.previous_release_commit:
            _require_forward(current, ports)
            pushed = _push_once(current, tip, ports)
            created = _merged(created, pushed.prepared.created_tags)
            if pushed.accepted:
                return ReleaseResult(pushed.prepared.commit, created, attempt, noop=False)
            if attempt == max_attempts:
                break
            tip = pushed.tip_after
        followed = _follow(current, tip, ports)
        if isinstance(followed, _AlreadyPublished):
            return ReleaseResult(followed.commit, created, attempt, noop=True)
        current = followed
    raise ReleaseConflict(_MOVED)

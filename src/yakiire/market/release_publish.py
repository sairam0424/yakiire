"""Prepare and push a release: tags, the two-file tree, the release commit, one atomic push.

`prepare_release` is the LOCAL half of S02 5.9 and uses only calls that `GitRunner` already has.
It never reads the network and never moves a branch; the release commit exists as an object only
(blocker B2: `core.proc` has no row for `update-ref` or `branch`, so no local branch is created and
the commit is published by id). `push_release` is the remote half: one `RemoteGit.push`.

The steps of `prepare_release(plan, git, *, identity)`, in this order:

0. Every tag of the plan is asked for again. A tag that does not exist is to be created, a tag at
   the source commit is skipped (an interrupted release resumes), a tag at another commit is a
   `ReleaseConflict`. The check covers all tags BEFORE the first one is created, so a conflict
   leaves nothing behind.
1. The missing tags are created, lightweight, never forced.
2. The tree is the tree of the source commit plus exactly two blobs, `.yakiire/index.json` and
   `.claude-plugin/marketplace.json`, written through the temporary index file of the runner; every
   other path keeps the object id it has on the source commit.
3. The commit has the parents `[previous release, source]` (`[source]` for a first release), the
   message of the plan, the given identity, and `generated_at` of the plan as author and committer
   time, never the clock. The same plan therefore always gives the same commit id, so a run killed
   after step 1 or 2 and run again ends at the same commit as an uninterrupted run.

`PreparedRelease` lists the tags that THIS call created, the refspec of every tag of the plan
(tags that already existed are pushed again, which a remote accepts when they are at the same
commit) and the refspec of the release branch `<commit>:refs/heads/release`. No refspec starts
with `+` (force) or `:` (delete), the push is fast-forward only and atomic, and no other branch
(the ref `experiments` included) is ever named. `push_release` neither catches nor classifies a
failure: a refused or lost push is a `GitError` for the caller (M3-U09B).

No GitHub Release object is created here. Messages name a tag or a field, never a hash or a path.

The module is pure: standard library and `yakiire.market` only; git is reached through the ports.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from yakiire.core import clock
from yakiire.market.errors import ReleaseConflict
from yakiire.market.git_port import GitRunner, Identity, TreeFile
from yakiire.market.index_read import INDEX_PATH, MARKETPLACE_PATH
from yakiire.market.release import ReleasePlan, ReleasePlanError
from yakiire.market.remote_port import (
    RELEASE_REF,
    TAG_PREFIX,
    RemoteGit,
    validate_push_refspec,
)

__all__ = [
    "RELEASE_BRANCH_REF",
    "PreparedRelease",
    "prepare_release",
    "push_release",
]

RELEASE_BRANCH_REF: Final = RELEASE_REF
DEFAULT_REMOTE_NAME: Final = "origin"
MS_PER_SECOND: Final = 1000


@dataclass(frozen=True, slots=True)
class PreparedRelease:
    """A release that exists locally: its commit and tree, the tags this call created, the refspecs.

    `tag_refspecs` holds one `refs/tags/<tag>:refs/tags/<tag>` per tag of the plan, created now or
    earlier; `release_refspec` is `<commit>:refs/heads/release`.
    """

    commit: str
    tree: str
    created_tags: tuple[str, ...]
    tag_refspecs: tuple[str, ...]
    release_refspec: str


def _commit_time(generated_at: str) -> datetime:
    """The commit time of the release: `generated_at` of the plan as an aware UTC datetime."""
    try:
        milliseconds = clock.parse_utc(generated_at)
    except ValueError:
        raise ReleasePlanError("generated_at is not a UTC timestamp") from None
    return datetime.fromtimestamp(milliseconds // MS_PER_SECOND, tz=UTC)


def _tag_refspec(name: str) -> str:
    return validate_push_refspec(f"{TAG_PREFIX}{name}:{TAG_PREFIX}{name}")


def _tags_to_create(plan: ReleasePlan, git: GitRunner) -> tuple[str, ...]:
    """The tags of the plan that do not exist yet; a tag at another commit is a conflict.

    Nothing is created here: the whole list is checked before the first tag is written.
    """
    missing: list[str] = []
    clashes: list[str] = []
    for action in plan.tags:
        if action.commit != plan.source_commit:
            raise ReleasePlanError("a tag of the plan does not point at the source commit")
        at = git.tag_commit(action.name)
        if at is None:
            missing.append(action.name)
        elif at != plan.source_commit:
            clashes.append(action.name)
    if clashes:
        raise ReleaseConflict(f"tags already point at another commit: {', '.join(clashes)}")
    return tuple(missing)


def prepare_release(plan: ReleasePlan, git: GitRunner, *, identity: Identity) -> PreparedRelease:
    """Create the missing tags and the release commit of the plan; push nothing.

    `ReleaseConflict` when a tag is at another commit (no tag was created), `ReleasePlanError` for
    a plan that does not fit together, `GitError` when git fails, `GitRefusal` for a hostile value.
    Running it again after a failure gives the same commit.
    """
    when = _commit_time(plan.generated_at)
    tag_refspecs = tuple(_tag_refspec(action.name) for action in plan.tags)
    created = _tags_to_create(plan, git)
    for name in created:
        git.create_tag(name, plan.source_commit)
    files = {
        INDEX_PATH: TreeFile(plan.index_bytes),
        MARKETPLACE_PATH: TreeFile(plan.marketplace_bytes),
    }
    tree = git.write_tree(files, base_tree=plan.source_commit)
    parents = [plan.source_commit]
    if plan.previous_release_commit is not None:
        parents.insert(0, plan.previous_release_commit)
    commit = git.commit_tree(tree, parents, plan.message, identity=identity, when=when)
    return PreparedRelease(
        commit=commit,
        tree=tree,
        created_tags=created,
        tag_refspecs=tag_refspecs,
        release_refspec=f"{commit}:{RELEASE_BRANCH_REF}",
    )


def push_release(
    prepared: PreparedRelease, remote: RemoteGit, *, remote_name: str = DEFAULT_REMOTE_NAME
) -> None:
    """Push every tag and the release branch in ONE atomic, fast-forward only call.

    The tags come first, the release refspec last. A failure is not caught and not classified.
    """
    remote.push(remote_name, [*prepared.tag_refspecs, prepared.release_refspec])

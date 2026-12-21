"""push_release: which refs the one atomic push names, and what it never names.

What is pinned here, against this file's own copy of the unit text (S02 5.9):

- One `push` call carries the tag refspecs in order and then the release refspec; a branch the
  remote has besides the release (`refs/heads/experiments`) keeps its tip, and no refspec of any
  push call names it.
- Every refspec has one of the two allowed shapes; none starts with `+` (force) or `:` (delete),
  and a hostile refspec in a prepared release is refused by the remote port before anything moves.
- The push is atomic and fast-forward only: a release branch that moved on the remote, or a tag
  that is already there at another commit, rejects the whole push (`GitError`, which `push_release`
  neither catches nor classifies) and no ref changes. A resume, where every ref is already at the
  prepared value, is accepted.
- A release prepared through the in-memory git (`FakeGit`) pushes the same way, end to end.

The remote is `tests/market/support/fakeremote.FakeRemote`: real transport is out of reach of the
tests (blocker B4). No process is started here.

Mutation check, each turns the named tests red: a `+` in front of a refspec (the shape test), the
experiments ref added to the refspecs (the experiments test), the tags pushed in a second call (the
single call test), an error caught in `push_release` (the rejection tests).
"""

from typing import Final

import pytest

from tests.market.support import fixtures, m3world
from tests.market.support.fakegit import FakeGit
from tests.market.support.fakeremote import FakeRemote
from yakiire.market.errors import GitError
from yakiire.market.git_port import GitRefusal, Identity
from yakiire.market.release import plan_release
from yakiire.market.release_publish import (
    RELEASE_BRANCH_REF,
    PreparedRelease,
    prepare_release,
    push_release,
)

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

COMMIT: Final = "ab" * 20
OLD_RELEASE: Final = "cd" * 20
SOURCE: Final = "ef" * 20
EXPERIMENTS_REF: Final = "refs/heads/experiments"
EXPERIMENTS_TIP: Final = "12" * 20
TAGS: Final = ("data-analyst--v0.3.0", "pr-tools--v1.0.0")
IDENTITY: Final = Identity("Market Test", "market-test@example.invalid")


def tag_refspec(name: str) -> str:
    return f"refs/tags/{name}:refs/tags/{name}"


def prepared(
    tags: tuple[str, ...] = TAGS, commit: str = COMMIT, *, refspecs: tuple[str, ...] | None = None
) -> PreparedRelease:
    return PreparedRelease(
        commit=commit,
        tree="34" * 20,
        created_tags=tags,
        tag_refspecs=refspecs if refspecs is not None else tuple(tag_refspec(n) for n in tags),
        release_refspec=f"{commit}:{RELEASE_BRANCH_REF}",
    )


def local_tags(names: tuple[str, ...] = TAGS) -> dict[str, str]:
    return {f"refs/tags/{name}": SOURCE for name in names}


def remote_with_experiments(**more: str) -> FakeRemote:
    refs = {EXPERIMENTS_REF: EXPERIMENTS_TIP, **more}
    return FakeRemote(refs, local_tags=local_tags())


# --- what is pushed ----------------------------------------------------------------------------


def test_one_push_carries_the_tags_then_the_release_and_leaves_experiments_alone() -> None:
    remote = remote_with_experiments()
    push_release(prepared(), remote)
    assert len(remote.push_log) == 1
    assert remote.push_log[0].refspecs == (
        tag_refspec(TAGS[0]),
        tag_refspec(TAGS[1]),
        f"{COMMIT}:refs/heads/release",
    )
    assert remote.refs[EXPERIMENTS_REF] == EXPERIMENTS_TIP
    assert remote.refs["refs/heads/release"] == COMMIT
    assert remote.refs["refs/tags/pr-tools--v1.0.0"] == SOURCE
    assert not any("experiments" in spec for spec in remote.pushed_refspecs)


def test_only_tag_refspecs_and_the_release_refspec_are_pushed() -> None:
    remote = remote_with_experiments()
    release = prepared()
    push_release(release, remote)
    for spec in remote.pushed_refspecs:
        assert spec == release.release_refspec or (
            spec.startswith("refs/tags/") and spec.partition(":")[0] == spec.partition(":")[2]
        )
    assert release.release_refspec.endswith(":refs/heads/release")


def test_no_refspec_starts_with_a_plus_or_a_colon() -> None:
    remote = remote_with_experiments()
    push_release(prepared(), remote)
    assert remote.pushed_refspecs
    assert all(spec[0] not in "+:" for spec in remote.pushed_refspecs)


def test_a_release_without_new_tags_pushes_the_release_refspec_alone() -> None:
    remote = remote_with_experiments()
    push_release(prepared(()), remote)
    assert remote.pushed_refspecs == (f"{COMMIT}:refs/heads/release",)


def test_the_remote_name_defaults_to_origin_and_can_be_given() -> None:
    remote = remote_with_experiments()
    push_release(prepared(), remote)
    push_release(prepared(), remote, remote_name="upstream")
    assert [call.remote for call in remote.push_log] == ["origin", "upstream"]


def test_a_forced_or_deleting_refspec_is_refused_before_anything_moves() -> None:
    for hostile in (f"+{COMMIT}:refs/heads/release", ":refs/heads/release"):
        remote = remote_with_experiments()
        release = prepared((), refspecs=(hostile,))
        with pytest.raises(GitRefusal):
            push_release(release, remote)
        assert remote.push_log == ()
        assert remote.refs == {EXPERIMENTS_REF: EXPERIMENTS_TIP}


# --- rejection and resume ----------------------------------------------------------------------


def test_a_release_branch_that_moved_rejects_the_whole_push_and_changes_nothing() -> None:
    remote = remote_with_experiments(**{"refs/heads/release": OLD_RELEASE})
    before = remote.refs
    with pytest.raises(GitError):
        push_release(prepared(), remote)
    assert remote.refs == before
    assert remote.push_log[0].accepted is False
    assert remote.pushed_refspecs == ()


def test_a_tag_that_is_already_there_at_another_commit_rejects_the_whole_push() -> None:
    remote = remote_with_experiments(**{"refs/tags/pr-tools--v1.0.0": "99" * 20})
    before = remote.refs
    with pytest.raises(GitError):
        push_release(prepared(), remote)
    assert remote.refs == before
    assert "refs/heads/release" not in remote.refs


def test_a_push_that_already_happened_is_accepted_again() -> None:
    remote = remote_with_experiments()
    push_release(prepared(), remote)
    push_release(prepared(), remote)
    assert [call.accepted for call in remote.push_log] == [True, True]
    assert remote.refs["refs/heads/release"] == COMMIT


# --- through the in-memory git -----------------------------------------------------------------


def test_a_release_prepared_in_memory_pushes_end_to_end() -> None:
    git = FakeGit.from_files({"README.md": b"readme\n"})
    source = git.rev_parse("main")
    head = m3world.make_index(source_commit=source)
    plan = plan_release(None, head, git, marketplace_bytes=b'{"name": "acme-skills"}\n')
    release = prepare_release(plan, git, identity=IDENTITY)
    remote = FakeRemote(
        {EXPERIMENTS_REF: EXPERIMENTS_TIP},
        local_tags={f"refs/tags/{name}": source for name in TAGS},
    )
    push_release(release, remote)
    assert release.created_tags == TAGS
    assert remote.refs["refs/heads/release"] == release.commit
    assert remote.refs[EXPERIMENTS_REF] == EXPERIMENTS_TIP
    assert remote.pushed_refspecs == (*release.tag_refspecs, release.release_refspec)

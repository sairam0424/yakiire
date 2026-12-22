"""publish_release: the retry loop, the classification of a refused push, resume and no rewind.

What is pinned here, against this file's own copy of the unit text (S02 5.9, critic note on the
re-plan loop). Every scenario runs on a real temporary repository (`support/releaserig.py`) with
the in-memory `FakeRemote` standing in for the network (blocker B4):

- A tip that is the plan's previous release is pushed once; a first release goes to an empty remote.
- A tip that moved BEFORE the precheck is fetched into `refs/yakiire/release-tip`, the plan is
  rebuilt on it and the release succeeds on attempt 2 with the parents `[new tip, source]`.
- A tip that moved DURING the push rejects the push; the loop asks the remote for the tip again,
  rebuilds the plan on it and succeeds on attempt 2. Four rejections in a row end in
  `ReleaseConflict` after exactly 3 pushes and no push is made with a stale plan.
- A push that fails while the tip is unchanged (a tag the remote holds at another commit) is the
  `GitError` it is, raised after one push. The classification never reads git's text: the same
  tip movement with other error texts is still a lost race, and a `GitRefusal` is never retried.
- A tip built from the plan's own source commit is a release that exists (a lost answer, a second
  run): `noop`, zero pushes. A tip built from a source that is not an ancestor of the plan's (a
  re-run of an old workflow, a diverged commit, a history longer than the walk bound, no runner to
  walk with) is `ReleaseConflict`, and so is a release branch that has disappeared.
- No push of any scenario names a `+` or `:` refspec or a branch other than the release.

Mutation check, each turns the named tests red: no attempt limit (the four-rejections and the
max-attempts tests), every push error treated as a rejection (the unchanged-tip and the refusal
tests), no re-plan (the two moved-tip tests), no already-published check (the noop tests),
classification by the error text (the text and the unchanged-tip tests), a re-plan on the old
previous release (the parent assertions), no ancestry check (the newer-source tests).
"""

import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, m3env, releaserig
from tests.market.support.fakeremote import FakeRemote
from tests.market.support.releaserig import IDENTITY, MARKET, OUR_TAG, Rig
from yakiire.market.errors import GitError, ReleaseConflict
from yakiire.market.git_port import GitRefusal
from yakiire.market.release import ReleasePlan, ReleasePlanError, plan_release
from yakiire.market.release_retry import (
    DEFAULT_MAX_ATTEMPTS,
    MAX_ANCESTRY_WALK,
    publish_release,
)
from yakiire.market.remote_port import RELEASE_REF, TIP_REF

no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = [pytest.mark.usefixtures("no_network", "clean_git_env"), pytest.mark.git]

COMMIT_ID: Final = re.compile(r"[0-9a-f]{40}")
OTHER_TAG_COMMIT: Final = "ab" * 20


class MoveTip:
    """A `before_push` hook: at push number k the release branch moves to `tips[k-1]`, if any."""

    def __init__(self, tips: Sequence[str]) -> None:
        self._tips = tuple(tips)
        self.calls = 0

    def __call__(self, remote: FakeRemote) -> None:
        self.calls += 1
        if self.calls <= len(self._tips):
            remote.set_ref(RELEASE_REF, self._tips[self.calls - 1])


class RacingRemote:
    """A remote whose first push loses a race and fails with a chosen error, whatever its text."""

    def __init__(self, inner: FakeRemote, error: GitError, new_tip: str) -> None:
        self._inner = inner
        self._error = error
        self._new_tip = new_tip
        self.pushes = 0

    def remote_head(self, remote: str, ref: str) -> str | None:
        return self._inner.remote_head(remote, ref)

    def fetch(self, remote: str, refspec: str) -> None:
        self._inner.fetch(remote, refspec)

    def push(self, remote: str, refspecs: Sequence[str]) -> None:
        self.pushes += 1
        if self.pushes == 1:
            self._inner.set_ref(RELEASE_REF, self._new_tip)
            raise self._error
        self._inner.push(remote, refspecs)


class EndlessLog:
    """A `GitRun` whose every commit has one more parent: a history no walk bound can cover."""

    def __init__(self) -> None:
        self.reads = 0

    def run(
        self,
        args: Sequence[str],
        *,
        stdin: bytes | None = None,
        env_extra: Mapping[str, str] | None = None,
    ) -> bytes:
        assert list(args[:3]) == ["cat-file", "-p", "--"]
        self.reads += 1
        parent = f"{int(args[3], 16) + 1:040x}"
        header = f"tree {'0' * 40}\nparent {parent}\nauthor a <a@example.invalid> 1 +0000"
        return f"{header}\n\nx\n".encode()


def first_plan(rig: Rig, source: str) -> ReleasePlan:
    """A first-release plan: made before another pusher published, so it names no previous."""
    return plan_release(None, releaserig.ours_index(source), rig.git, marketplace_bytes=MARKET)


def plan_on(rig: Rig, number: int, tip: str, source: str) -> ReleasePlan:
    """The plan of `source` on top of foreign release `number`, which is the commit `tip`."""
    return plan_release(
        rig.theirs(number),
        releaserig.ours_index(source),
        rig.git,
        marketplace_bytes=MARKET,
        previous_release_commit=tip,
    )


def assert_only_fast_forward_refspecs(remote: FakeRemote) -> None:
    for call in remote.push_log:
        for spec in call.refspecs:
            source, _, destination = spec.partition(":")
            assert not spec.startswith(("+", ":"))
            assert destination == RELEASE_REF or (
                destination == source and source.startswith("refs/tags/")
            )


def pushed_commit(call_refspecs: tuple[str, ...]) -> str:
    return call_refspecs[-1].partition(":")[0]


# --- the first attempt ------------------------------------------------------------------------


def test_a_first_release_on_an_empty_remote_is_pushed_once(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 1)
    plan = first_plan(rig, rig.mains[0])
    remote = rig.remote({}, plan)
    result = publish_release(plan, rig.git, remote, identity=IDENTITY)
    assert (result.attempts, result.noop) == (1, False)
    assert result.created_tags == (OUR_TAG,)
    assert remote.refs == {
        RELEASE_REF: result.release_commit,
        f"refs/tags/{OUR_TAG}": rig.mains[0],
    }
    assert rig.parents(result.release_commit) == [rig.mains[0]]
    assert rig.git.tag_commit(OUR_TAG) == rig.mains[0]
    assert len(remote.push_log) == 1
    assert remote.fetched == {}
    assert_only_fast_forward_refspecs(remote)


def test_a_later_release_on_the_expected_tip_is_pushed_once(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 2)
    (first,) = rig.chain(1)
    plan = plan_on(rig, 1, first, rig.mains[1])
    remote = rig.remote({RELEASE_REF: first}, plan)
    result = publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert (result.attempts, result.noop) == (1, False)
    assert rig.parents(result.release_commit) == [first, rig.mains[1]]
    assert remote.refs[RELEASE_REF] == result.release_commit
    assert remote.fetched == {}


# --- a tip that moved -------------------------------------------------------------------------


def test_a_tip_that_moved_before_the_precheck_is_fetched_and_the_plan_rebuilt(
    tmp_path: Path,
) -> None:
    rig = releaserig.make_rig(tmp_path, 3)
    (first,) = rig.chain(1)
    plan = first_plan(rig, rig.mains[2])
    remote = rig.remote({RELEASE_REF: first}, plan)
    result = publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert (result.attempts, result.noop) == (2, False)
    assert result.created_tags == (OUR_TAG,)
    assert rig.parents(result.release_commit) == [first, rig.mains[2]]
    assert remote.refs[RELEASE_REF] == result.release_commit
    assert remote.fetched == {TIP_REF: first}
    assert rig.git.rev_parse(TIP_REF) == first
    assert [call.accepted for call in remote.push_log] == [True]
    assert_only_fast_forward_refspecs(remote)


def test_a_tip_that_moved_during_the_push_rejects_it_and_the_plan_is_rebuilt(
    tmp_path: Path,
) -> None:
    rig = releaserig.make_rig(tmp_path, 4)
    first, second = rig.chain(2)
    plan = plan_on(rig, 1, first, rig.mains[3])
    hook = MoveTip([second])
    remote = rig.remote({RELEASE_REF: first}, plan, before_push=hook)
    result = publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert (result.attempts, result.noop) == (2, False)
    assert result.created_tags == (OUR_TAG,)
    assert [call.accepted for call in remote.push_log] == [False, True]
    rejected = pushed_commit(remote.push_log[0].refspecs)
    assert rig.parents(rejected) == [first, rig.mains[3]]
    assert rig.parents(result.release_commit) == [second, rig.mains[3]]
    assert remote.refs[RELEASE_REF] == result.release_commit
    assert remote.fetched == {TIP_REF: second}
    assert_only_fast_forward_refspecs(remote)


def test_four_rejections_in_a_row_end_in_a_conflict_after_exactly_three_pushes(
    tmp_path: Path,
) -> None:
    rig = releaserig.make_rig(tmp_path, 6)
    first, second, third, fourth, fifth = rig.chain(5)
    plan = plan_on(rig, 1, first, rig.mains[5])
    hook = MoveTip([second, third, fourth, fifth])
    remote = rig.remote({RELEASE_REF: first}, plan, before_push=hook)
    with pytest.raises(ReleaseConflict) as raised:
        publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert DEFAULT_MAX_ATTEMPTS == 3
    assert hook.calls == 3
    assert [call.accepted for call in remote.push_log] == [False, False, False]
    assert remote.refs[RELEASE_REF] == fourth
    assert remote.fetched == {TIP_REF: third}
    assert COMMIT_ID.search(str(raised.value)) is None
    assert_only_fast_forward_refspecs(remote)


def test_a_replan_is_an_attempt_and_one_attempt_is_not_enough_to_push(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 3)
    (first,) = rig.chain(1)
    plan = first_plan(rig, rig.mains[2])
    remote = rig.remote({RELEASE_REF: first}, plan)
    with pytest.raises(ReleaseConflict):
        publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run, max_attempts=1)
    assert remote.push_log == ()
    assert remote.refs[RELEASE_REF] == first


def test_two_attempts_are_enough_for_one_replan_and_one_push(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 3)
    (first,) = rig.chain(1)
    plan = first_plan(rig, rig.mains[2])
    remote = rig.remote({RELEASE_REF: first}, plan)
    result = publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run, max_attempts=2)
    assert result.attempts == 2
    assert len(remote.push_log) == 1


@pytest.mark.parametrize("attempts", [0, -1])
def test_fewer_than_one_attempt_is_refused(tmp_path: Path, attempts: int) -> None:
    rig = releaserig.make_rig(tmp_path, 1)
    plan = first_plan(rig, rig.mains[0])
    remote = rig.remote({}, plan)
    with pytest.raises(ReleasePlanError):
        publish_release(plan, rig.git, remote, identity=IDENTITY, max_attempts=attempts)
    assert remote.push_log == ()


# --- the classification of a failed push ------------------------------------------------------


def test_a_push_refused_at_an_unchanged_tip_is_raised_and_not_retried(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 2)
    (first,) = rig.chain(1)
    plan = plan_on(rig, 1, first, rig.mains[1])
    refs = {RELEASE_REF: first, f"refs/tags/{OUR_TAG}": OTHER_TAG_COMMIT}
    remote = rig.remote(refs, plan)
    with pytest.raises(GitError) as raised:
        publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert type(raised.value) is GitError
    assert len(remote.push_log) == 1
    assert remote.refs[RELEASE_REF] == first
    assert remote.fetched == {}


@pytest.mark.parametrize("detail", ["hook declined", "", "remote: error: GH006 protected branch"])
def test_a_lost_race_is_told_by_the_tip_and_not_by_the_text_of_the_error(
    tmp_path: Path, detail: str
) -> None:
    rig = releaserig.make_rig(tmp_path, 4)
    first, second = rig.chain(2)
    plan = plan_on(rig, 1, first, rig.mains[3])
    racing = RacingRemote(
        rig.remote({RELEASE_REF: first}, plan), GitError("push", 1, detail), second
    )
    result = publish_release(plan, rig.git, racing, identity=IDENTITY, run=rig.run)
    assert (result.attempts, racing.pushes) == (2, 2)
    assert rig.parents(result.release_commit) == [second, rig.mains[3]]


def test_a_refusal_is_never_retried_even_when_the_tip_moved(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 4)
    first, second = rig.chain(2)
    plan = plan_on(rig, 1, first, rig.mains[3])
    racing = RacingRemote(
        rig.remote({RELEASE_REF: first}, plan), GitRefusal("refspec refused"), second
    )
    with pytest.raises(GitRefusal):
        publish_release(plan, rig.git, racing, identity=IDENTITY, run=rig.run)
    assert racing.pushes == 1


# --- resume ------------------------------------------------------------------------------------


def test_a_release_that_is_already_published_is_a_noop_with_zero_pushes(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 3)
    (first,) = rig.chain(1)
    plan = plan_on(rig, 1, first, rig.mains[2])
    ours = rig.foreign_release(rig.mains[2], releaserig.ours_index(rig.mains[2]), first)
    remote = rig.remote({RELEASE_REF: ours}, plan)
    result = publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert (result.release_commit, result.attempts, result.noop) == (ours, 1, True)
    assert result.created_tags == ()
    assert remote.push_log == ()
    assert remote.fetched == {TIP_REF: ours}


def test_a_rerun_after_a_lost_answer_is_a_noop(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 2)
    (first,) = rig.chain(1)
    plan = plan_on(rig, 1, first, rig.mains[1])
    remote = rig.remote({RELEASE_REF: first}, plan)
    published = publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    again = publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert (again.release_commit, again.noop, again.attempts) == (published.release_commit, True, 1)
    assert again.created_tags == ()
    assert len(remote.push_log) == 1
    assert remote.refs[RELEASE_REF] == published.release_commit


# --- no rewind ---------------------------------------------------------------------------------


def assert_nothing_prepared_or_pushed(rig: Rig, remote: FakeRemote, tip: str) -> None:
    assert remote.push_log == ()
    assert remote.fetched == {}
    assert remote.refs[RELEASE_REF] == tip
    assert rig.git.tag_commit(OUR_TAG) is None


@pytest.mark.parametrize("kind", ["older", "diverged"])
def test_a_plan_whose_source_does_not_descend_from_the_release_it_follows_is_refused_at_once(
    tmp_path: Path, kind: str
) -> None:
    rig = releaserig.make_rig(tmp_path, 5)
    tip_source = rig.mains[4]
    tip = rig.foreign_release(tip_source, releaserig.ours_index(tip_source), None)
    own = rig.mains[2] if kind == "older" else rig.side_commit()
    plan = plan_release(
        releaserig.ours_index(tip_source),
        releaserig.ours_index(own),
        rig.git,
        marketplace_bytes=MARKET,
        previous_release_commit=tip,
    )
    remote = rig.remote({RELEASE_REF: tip}, plan)
    with pytest.raises(ReleaseConflict) as raised:
        publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert COMMIT_ID.search(str(raised.value)) is None
    assert_nothing_prepared_or_pushed(rig, remote, tip)


def test_a_later_release_without_a_runner_is_refused_before_anything_is_prepared(
    tmp_path: Path,
) -> None:
    rig = releaserig.make_rig(tmp_path, 2)
    (first,) = rig.chain(1)
    plan = plan_on(rig, 1, first, rig.mains[1])
    remote = rig.remote({RELEASE_REF: first}, plan)
    with pytest.raises(ReleaseConflict):
        publish_release(plan, rig.git, remote, identity=IDENTITY)
    assert_nothing_prepared_or_pushed(rig, remote, first)


@pytest.mark.parametrize("kind", ["newer", "diverged"])
def test_a_tip_built_from_a_source_that_is_not_an_ancestor_is_refused(
    tmp_path: Path, kind: str
) -> None:
    rig = releaserig.make_rig(tmp_path, 5)
    plan = first_plan(rig, rig.mains[2])
    other = rig.mains[4] if kind == "newer" else rig.side_commit()
    tip = rig.foreign_release(other, releaserig.ours_index(other), None)
    remote = rig.remote({RELEASE_REF: tip}, plan)
    with pytest.raises(ReleaseConflict) as raised:
        publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert remote.push_log == ()
    assert remote.refs[RELEASE_REF] == tip
    assert COMMIT_ID.search(str(raised.value)) is None


def test_a_tip_built_from_an_older_ancestor_is_followed(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 5)
    first, second = rig.chain(2)
    plan = first_plan(rig, rig.mains[4])
    remote = rig.remote({RELEASE_REF: second}, plan)
    result = publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert rig.parents(result.release_commit) == [second, rig.mains[4]]
    assert first != second


def test_a_replan_without_a_runner_is_refused_and_nothing_is_pushed(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 3)
    (first,) = rig.chain(1)
    plan = first_plan(rig, rig.mains[2])
    remote = rig.remote({RELEASE_REF: first}, plan)
    with pytest.raises(ReleaseConflict):
        publish_release(plan, rig.git, remote, identity=IDENTITY)
    assert remote.push_log == ()


def test_a_history_longer_than_the_walk_bound_is_refused_not_trusted(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 2)
    (first,) = rig.chain(1)
    plan = first_plan(rig, rig.mains[1])
    remote = rig.remote({RELEASE_REF: first}, plan)
    endless = EndlessLog()
    with pytest.raises(ReleaseConflict, match="walk"):
        publish_release(plan, rig.git, remote, identity=IDENTITY, run=endless)
    assert endless.reads == MAX_ANCESTRY_WALK
    assert remote.push_log == ()


def test_a_release_branch_that_disappeared_is_refused(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path, 2)
    (first,) = rig.chain(1)
    plan = plan_on(rig, 1, first, rig.mains[1])
    remote = rig.remote({}, plan)
    with pytest.raises(ReleaseConflict):
        publish_release(plan, rig.git, remote, identity=IDENTITY, run=rig.run)
    assert remote.push_log == ()
    assert remote.fetched == {}

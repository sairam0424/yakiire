"""prepare_release on real temporary repositories: tags, the two-file tree and the release commit.

What is pinned here, against this file's own copy of the unit text (S02 5.9):

- The tree of a first release is the tree of the source commit plus exactly the two generated
  paths: every other path keeps its mode and object id, the two blobs hold the plan's bytes (a
  stale marketplace file of the source is replaced), the parents are `[source]` and every tag of
  the plan points at the source commit.
- A second release has the parents `[previous release, source]` and creates only its own new tag.
- A run killed after the tags were created (the commit step raises) and run again ends at the very
  commit of an uninterrupted run in another repository, and creates no tag the second time.
- A tag at another commit is a `ReleaseConflict` and no tag of the plan was created, even one that
  sorts before the clashing tag; a tag of the plan at a commit other than the source, a hostile tag
  name and a `generated_at` that is no timestamp are refused before any tag is created.
- The commit time (author and committer) is `generated_at` of the plan, never the clock, and the
  message is `plan.message`, whose index digest is the digest of the committed `index.json`.

Git is started by `core.proc` alone; the repositories are bare ones under a private HOME built by
`tests/market/support/gitrepo.py`.

Mutation check, each turns the named tests red: the tags created before the conflict check (the
conflict test), the previous release dropped from the parents (the second release test), the wall
clock used for the commit (the commit time test), `write_tree` without `base_tree` (the first
release test).
"""

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, gitrepo, m3env, m3world
from yakiire.market.errors import GitError, ReleaseConflict, exit_code_of
from yakiire.market.git_port import GitRefusal, Identity
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.index_read import INDEX_PATH, MARKETPLACE_PATH
from yakiire.market.release import ReleasePlan, ReleasePlanError, TagAction, plan_release
from yakiire.market.release_publish import RELEASE_BRANCH_REF, prepare_release

no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = [pytest.mark.usefixtures("no_network", "clean_git_env"), pytest.mark.git]

SOURCE_TIME: Final = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
OLD_GENERATED_AT: Final = "2001-09-09T01:46:40Z"
OLD_GENERATED_EPOCH: Final = int(datetime(2001, 9, 9, 1, 46, 40, tzinfo=UTC).timestamp())
MARKET: Final = b'{"name": "acme-skills", "plugins": []}\n'
MARKET_LATER: Final = b'{"name": "acme-skills", "plugins": [1]}\n'
IDENTITY: Final = Identity(gitrepo.AUTHOR_NAME, gitrepo.AUTHOR_EMAIL)
SCRIPT: Final = "plugins/core/pr-tools/skills/demo/run.sh"
SOURCE_FILES: Final = {
    "README.md": b"readme\n",
    "plugins/core/pr-tools/skills/demo/SKILL.md": b"---\nname: demo\n---\n",
    SCRIPT: b"#!/bin/sh\necho run\n",
    MARKETPLACE_PATH: b'{"stale": true}\n',
}
FIRST_TAGS: Final = ("data-analyst--v0.3.0", "pr-tools--v1.0.0")
COMMITTER: Final = re.compile(r"^committer .* (\d+) \+0000$", re.MULTILINE)
AUTHOR: Final = re.compile(r"^author .* (\d+) \+0000$", re.MULTILINE)


class Killed(RuntimeError):
    """The simulated death of the process between two steps of the release."""


class KilledAtCommit(SubprocessGit):
    """A real runner whose commit step dies, as a process killed after the tags and the tree."""

    def commit_tree(
        self,
        tree: str,
        parents: Sequence[str],
        message: str,
        *,
        identity: Identity,
        when: datetime,
    ) -> str:
        raise Killed


@dataclass(frozen=True, slots=True)
class World:
    repo: gitrepo.Repo
    source: str
    git: SubprocessGit


def make_world(tmp_path: Path, name: str = "repo") -> World:
    repo = gitrepo.make_repo(tmp_path, name)
    source = gitrepo.commit_files(
        repo, SOURCE_FILES, "source", SOURCE_TIME, branch=None, executable={SCRIPT}
    )
    return World(repo, source, SubprocessGit(repo.git_dir, env=repo.env))


@pytest.fixture
def world(tmp_path: Path) -> World:
    return make_world(tmp_path)


def first_plan(world: World, generated_at: str = m3world.DEFAULT_GENERATED_AT) -> ReleasePlan:
    head = m3world.make_index(source_commit=world.source, generated_at=generated_at)
    return plan_release(None, head, world.git, marketplace_bytes=MARKET)


def entries(world: World, ref: str) -> dict[str, tuple[str, str]]:
    return {entry.path: (entry.mode, entry.oid) for entry in world.git.ls_tree(ref)}


def commit_text(world: World, commit: str) -> str:
    return gitrepo.git_ok(world.repo, ["cat-file", "-p", "--", commit]).decode("utf-8")


def parents_of(text: str) -> list[str]:
    header = text.partition("\n\n")[0]
    return [
        line.removeprefix("parent ") for line in header.splitlines() if line.startswith("parent ")
    ]


def tag_commits(world: World, names: tuple[str, ...]) -> dict[str, str | None]:
    return {name: world.git.tag_commit(name) for name in names}


# --- the first release -------------------------------------------------------------------------


def test_the_first_release_tree_is_the_source_tree_plus_exactly_two_files(world: World) -> None:
    plan = first_plan(world)
    prepared = prepare_release(plan, world.git, identity=IDENTITY)
    before = entries(world, world.source)
    after = entries(world, prepared.commit)
    changed = {path for path in before.keys() | after.keys() if before.get(path) != after.get(path)}
    assert changed == {INDEX_PATH, MARKETPLACE_PATH}
    assert after[INDEX_PATH][1] == gitrepo.oid_of("blob", plan.index_bytes)
    assert after[MARKETPLACE_PATH][1] == gitrepo.oid_of("blob", plan.marketplace_bytes)
    assert len(after) == len(before) + 1
    assert after[SCRIPT] == before[SCRIPT]
    assert after[SCRIPT][0] == gitrepo.EXECUTABLE_MODE
    shown = world.git.show(prepared.commit, MARKETPLACE_PATH, max_bytes=1024)
    assert shown == MARKET


def test_the_first_release_has_the_source_as_its_only_parent_and_tags_the_source(
    world: World,
) -> None:
    plan = first_plan(world)
    prepared = prepare_release(plan, world.git, identity=IDENTITY)
    text = commit_text(world, prepared.commit)
    assert parents_of(text) == [world.source]
    assert f"tree {prepared.tree}\n" in text
    assert tag_commits(world, FIRST_TAGS) == {name: world.source for name in FIRST_TAGS}
    assert prepared.created_tags == FIRST_TAGS
    assert prepared.tag_refspecs == tuple(
        f"refs/tags/{name}:refs/tags/{name}" for name in FIRST_TAGS
    )
    assert prepared.release_refspec == f"{prepared.commit}:{RELEASE_BRANCH_REF}"
    assert RELEASE_BRANCH_REF == "refs/heads/release"


def test_the_commit_message_is_the_plan_message_and_names_the_committed_index(
    world: World,
) -> None:
    plan = first_plan(world)
    prepared = prepare_release(plan, world.git, identity=IDENTITY)
    message = commit_text(world, prepared.commit).partition("\n\n")[2]
    assert message == plan.message + "\n"
    committed = world.git.show(prepared.commit, INDEX_PATH, max_bytes=1_000_000)
    digest = hashlib.sha256(committed).hexdigest()
    assert message.strip() == f"release {world.source} index {digest}"


def test_the_commit_time_is_generated_at_and_not_the_wall_clock(world: World) -> None:
    plan = first_plan(world, OLD_GENERATED_AT)
    prepared = prepare_release(plan, world.git, identity=IDENTITY)
    text = commit_text(world, prepared.commit)
    committer = COMMITTER.search(text)
    author = AUTHOR.search(text)
    assert committer is not None and author is not None
    assert int(committer.group(1)) == OLD_GENERATED_EPOCH
    assert int(author.group(1)) == OLD_GENERATED_EPOCH
    assert f"{IDENTITY.name} <{IDENTITY.email}>" in text


def test_the_same_plan_twice_gives_the_same_commit_and_creates_no_tag_again(world: World) -> None:
    plan = first_plan(world)
    first = prepare_release(plan, world.git, identity=IDENTITY)
    second = prepare_release(plan, world.git, identity=IDENTITY)
    assert second.commit == first.commit
    assert second.tree == first.tree
    assert second.created_tags == ()
    assert second.tag_refspecs == first.tag_refspecs


# --- the second release ------------------------------------------------------------------------


def test_a_second_release_has_the_previous_release_and_the_source_as_parents(
    world: World,
) -> None:
    plan_one = first_plan(world)
    one = prepare_release(plan_one, world.git, identity=IDENTITY)
    later = SOURCE_TIME + timedelta(days=1)
    second_files = {**SOURCE_FILES, "README.md": b"two\n"}
    source_two = gitrepo.commit_files(
        world.repo, second_files, "second", later, [world.source], branch=None, executable={SCRIPT}
    )
    bumped = m3world.make_plugin("pr-tools", version="1.1.0", tier=m3world.pr_tools().tier)
    head = m3world.make_index(plugins=(bumped, m3world.data_analyst()), source_commit=source_two)
    plan_two = plan_release(
        plan_one.head,
        head,
        world.git,
        marketplace_bytes=MARKET_LATER,
        previous_release_commit=one.commit,
    )
    two = prepare_release(plan_two, world.git, identity=IDENTITY)
    assert parents_of(commit_text(world, two.commit)) == [one.commit, source_two]
    assert two.created_tags == ("pr-tools--v1.1.0",)
    assert two.tag_refspecs == ("refs/tags/pr-tools--v1.1.0:refs/tags/pr-tools--v1.1.0",)
    assert world.git.tag_commit("pr-tools--v1.1.0") == source_two
    assert world.git.tag_commit("pr-tools--v1.0.0") == world.source
    after = entries(world, two.commit)
    assert after["README.md"][1] == gitrepo.oid_of("blob", b"two\n")
    assert world.git.show(two.commit, MARKETPLACE_PATH, max_bytes=1024) == MARKET_LATER


# --- an interrupted run ------------------------------------------------------------------------


def test_a_run_killed_after_the_tags_resumes_to_the_commit_of_an_uninterrupted_run(
    tmp_path: Path,
) -> None:
    killed = make_world(tmp_path, "killed")
    clean = make_world(tmp_path, "clean")
    assert killed.source == clean.source
    plan = first_plan(killed)
    dying = KilledAtCommit(killed.repo.git_dir, env=killed.repo.env)
    with pytest.raises(Killed):
        prepare_release(plan, dying, identity=IDENTITY)
    assert tag_commits(killed, FIRST_TAGS) == {name: killed.source for name in FIRST_TAGS}
    resumed = prepare_release(plan, killed.git, identity=IDENTITY)
    uninterrupted = prepare_release(first_plan(clean), clean.git, identity=IDENTITY)
    assert resumed.commit == uninterrupted.commit
    assert resumed.tree == uninterrupted.tree
    assert resumed.created_tags == ()
    assert uninterrupted.created_tags == FIRST_TAGS
    assert resumed.tag_refspecs == uninterrupted.tag_refspecs
    assert resumed.release_refspec == uninterrupted.release_refspec


# --- refusals before any tag -------------------------------------------------------------------


def test_a_tag_at_another_commit_is_a_conflict_and_no_tag_is_created(world: World) -> None:
    plan = first_plan(world)
    other = gitrepo.commit_files(
        world.repo, {"x.txt": b"x\n"}, "other", SOURCE_TIME + timedelta(days=2), branch=None
    )
    world.git.create_tag("pr-tools--v1.0.0", other)
    with pytest.raises(ReleaseConflict) as caught:
        prepare_release(plan, world.git, identity=IDENTITY)
    assert "pr-tools--v1.0.0" in str(caught.value)
    assert other not in str(caught.value)
    assert exit_code_of(caught.value) == 2
    assert world.git.tag_commit("data-analyst--v0.3.0") is None
    assert world.git.tag_commit("pr-tools--v1.0.0") == other


def test_a_tag_of_the_plan_at_a_commit_other_than_the_source_is_refused_first(
    world: World,
) -> None:
    plan = first_plan(world)
    foreign = (
        TagAction("data-analyst--v0.3.0", world.source, False),
        TagAction("zz--v1.0.0", "ab" * 20, False),
    )
    with pytest.raises(ReleasePlanError):
        prepare_release(replace(plan, tags=foreign), world.git, identity=IDENTITY)
    assert tag_commits(world, ("data-analyst--v0.3.0", "zz--v1.0.0")) == {
        "data-analyst--v0.3.0": None,
        "zz--v1.0.0": None,
    }


def test_a_hostile_tag_name_is_refused_before_any_tag_is_created(world: World) -> None:
    plan = first_plan(world)
    hostile = (
        TagAction("data-analyst--v0.3.0", world.source, False),
        TagAction("-evil", world.source, False),
    )
    with pytest.raises(GitRefusal):
        prepare_release(replace(plan, tags=hostile), world.git, identity=IDENTITY)
    assert world.git.tag_commit("data-analyst--v0.3.0") is None


def test_a_generated_at_that_is_no_timestamp_is_refused_before_any_tag(world: World) -> None:
    plan = first_plan(world)
    with pytest.raises(ReleasePlanError):
        prepare_release(replace(plan, generated_at="yesterday"), world.git, identity=IDENTITY)
    assert tag_commits(world, FIRST_TAGS) == {name: None for name in FIRST_TAGS}


def test_a_failed_git_call_is_a_git_error_with_no_hash_in_its_text(world: World) -> None:
    plan = first_plan(world)
    absent = replace(plan, source_commit="ab" * 20)
    with pytest.raises(GitError) as caught:
        prepare_release(replace(absent, tags=()), world.git, identity=IDENTITY)
    assert "ab" * 20 not in str(caught.value)

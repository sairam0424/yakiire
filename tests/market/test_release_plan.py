"""The release plan: new versions, tags, tier moves, retirements and plan-time conflicts.

What is pinned here, against this file's own copy of the unit text (S02 5.9, OD-W2-30):

- A first release (no previous index) lists every version of the head, sorted, and one tag per
  version, in the same order, each at the source commit and not yet created. A second release
  lists only the bumped plugin: an unchanged plugin gets no tag, also when its old tag points at an
  older commit.
- A plugin whose tier differs is a `TierChange` (also at an unchanged version, and then it is no
  new version); a name that the head no longer has is a retirement; both lists are sorted.
- The same `(name, version)` with another content hash is a `VersionContentConflict` at plan time,
  and its text names the plugin and the version, never a hash.
- A tag that exists at the source commit is `exists=True` (an interrupted release resumes); a tag at
  another commit is a `ReleaseConflict` and no other tag has been created. Planning writes nothing.
- `previous_release_commit` is `None` exactly when there is no previous index; it must be 40 hex;
  the previous index must belong to the same marketplace; the marketplace bytes must not be empty.
- A source commit that git does not know is a `GitError`, one that does not resolve to itself is a
  `ReleasePlanError`.
- The plan is deterministic, its digest is the SHA-256 of its own index bytes, and its message is
  `release <source commit> index <digest>`.

The repositories are real bare ones, built with plumbing only under a private HOME by
`tests/market/support/gitrepo.py`; git is started by `core.proc` alone.

Mutation check, each turns the named tests red: the tag compared with the previous release commit
(resume test), the content check skipped (conflict test), an unchanged version listed (second
release test), a tag at the source commit refused (resume test), the tags in reverse (first release
test), a previous release commit accepted without a previous index (mismatch test).
"""

import hashlib
import re
from dataclasses import FrozenInstanceError, dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, gitrepo, m3env, m3world
from tests.market.support.fakegit import FakeGit
from yakiire.market.errors import GitError, ReleaseConflict, VersionContentConflict, exit_code_of
from yakiire.market.git_port import GitRunner
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.index import MarketIndex, index_to_bytes
from yakiire.market.index_read import release_message
from yakiire.market.release import (
    ReleasePlan,
    ReleasePlanError,
    TagAction,
    TierChange,
    plan_release,
)

no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = [pytest.mark.usefixtures("no_network", "clean_git_env"), pytest.mark.git]

BASE_TIME: Final = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
MARKET: Final = b'{"name": "acme-skills"}\n'
PREVIOUS_RELEASE: Final = "cd" * 20
ABSENT_COMMIT: Final = "ab" * 20
MESSAGE_FORM: Final = re.compile(r"release [0-9a-f]{40} index [0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class World:
    repo: gitrepo.Repo
    first: str
    second: str
    git: SubprocessGit


@pytest.fixture
def world(tmp_path: Path) -> World:
    repo = gitrepo.make_repo(tmp_path)
    first = gitrepo.commit_files(repo, {"a.txt": b"a\n"}, "first", BASE_TIME, branch=None)
    later = BASE_TIME + timedelta(days=1)
    second = gitrepo.commit_files(repo, {"a.txt": b"b\n"}, "second", later, [first], branch=None)
    return World(repo, first, second, SubprocessGit(repo.git_dir, env=repo.env))


def first_release(world: World, git: GitRunner | None = None) -> ReleasePlan:
    head = m3world.make_index(source_commit=world.first)
    return plan_release(None, head, git or world.git, marketplace_bytes=MARKET)


def later_release(world: World, prev: MarketIndex, head: MarketIndex) -> ReleasePlan:
    return plan_release(
        prev,
        head,
        world.git,
        marketplace_bytes=MARKET,
        previous_release_commit=PREVIOUS_RELEASE,
    )


def tag_all(world: World, names: tuple[str, ...], commit: str) -> None:
    for name in names:
        world.git.create_tag(name, commit)


# --- first and second release -----------------------------------------------------------------


def test_first_release_lists_both_plugins_and_two_tags(world: World) -> None:
    plan = first_release(world)
    assert plan.new_versions == (("data-analyst", "0.3.0"), ("pr-tools", "1.0.0"))
    assert plan.tags == (
        TagAction("data-analyst--v0.3.0", world.first, False),
        TagAction("pr-tools--v1.0.0", world.first, False),
    )
    assert plan.tier_changes == ()
    assert plan.retirements == ()
    assert plan.previous_release_commit is None
    assert plan.marketplace == m3world.MARKETPLACE_NAME
    assert plan.source_commit == world.first
    assert plan.generated_at == m3world.DEFAULT_GENERATED_AT


def test_planning_creates_no_tag(world: World) -> None:
    plan = first_release(world)
    assert [world.git.tag_commit(tag.name) for tag in plan.tags] == [None, None]


def test_second_release_lists_only_the_bumped_plugin(world: World) -> None:
    prev = m3world.make_index(source_commit=world.first)
    tag_all(world, ("data-analyst--v0.3.0", "pr-tools--v1.0.0"), world.first)
    bumped = m3world.make_plugin("pr-tools", version="1.1.0", tier="always-on")
    head = m3world.make_index(plugins=(bumped, m3world.data_analyst()), source_commit=world.second)
    plan = later_release(world, prev, head)
    assert plan.new_versions == (("pr-tools", "1.1.0"),)
    assert plan.tags == (TagAction("pr-tools--v1.1.0", world.second, False),)
    assert plan.previous_release_commit == PREVIOUS_RELEASE
    assert plan.tier_changes == ()
    assert plan.retirements == ()


def test_a_release_without_changes_has_nothing_to_tag(world: World) -> None:
    prev = m3world.make_index(source_commit=world.first)
    tag_all(world, ("data-analyst--v0.3.0", "pr-tools--v1.0.0"), world.first)
    plan = later_release(world, prev, m3world.make_index(source_commit=world.second))
    assert (plan.new_versions, plan.tags) == ((), ())


# --- tier changes and retirements -------------------------------------------------------------


def test_a_tier_change_is_listed_and_a_bump_is_a_new_version(world: World) -> None:
    prev = m3world.make_index(
        plugins=(m3world.make_plugin("helper", version="1.0.0", tier="core"),),
        source_commit=world.first,
    )
    moved = m3world.make_plugin("helper", version="1.1.0", tier="always-on")
    plan = later_release(
        world, prev, m3world.make_index(plugins=(moved,), source_commit=world.second)
    )
    assert plan.tier_changes == (TierChange("helper", "core", "always-on", "1.1.0"),)
    assert plan.new_versions == (("helper", "1.1.0"),)


def test_a_tier_change_at_the_same_version_is_not_a_new_version(world: World) -> None:
    prev = m3world.make_index(
        plugins=(m3world.make_plugin("helper", tier="core"),), source_commit=world.first
    )
    head = m3world.make_index(
        plugins=(m3world.make_plugin("helper", tier="always-on"),), source_commit=world.second
    )
    plan = later_release(world, prev, head)
    assert plan.tier_changes == (TierChange("helper", "core", "always-on", "1.0.0"),)
    assert (plan.new_versions, plan.tags) == ((), ())


def test_tier_changes_and_retirements_are_sorted(world: World) -> None:
    prev = m3world.make_index(
        plugins=(
            m3world.make_plugin("zeta", tier="core"),
            m3world.make_plugin("beta", tier="core"),
            m3world.make_plugin("omega", tier="core"),
            m3world.make_plugin("alpha", tier="core"),
            m3world.make_plugin("keep", tier="core"),
        ),
        source_commit=world.first,
    )
    head = m3world.make_index(
        plugins=(
            m3world.make_plugin("zeta", tier="always-on"),
            m3world.make_plugin("beta", tier="always-on"),
            m3world.make_plugin("keep", tier="core"),
        ),
        source_commit=world.second,
    )
    plan = later_release(world, prev, head)
    assert [change.plugin for change in plan.tier_changes] == ["beta", "zeta"]
    assert plan.retirements == ("alpha", "omega")
    assert plan.new_versions == ()


# --- conflicts found at plan time -------------------------------------------------------------


def test_same_version_with_another_hash_is_a_content_conflict(world: World) -> None:
    prev = m3world.make_index(source_commit=world.first)
    changed = replace(m3world.pr_tools(), content_hash="sha256:" + "ee" * 32)
    head = m3world.make_index(plugins=(changed, m3world.data_analyst()), source_commit=world.second)
    with pytest.raises(VersionContentConflict) as caught:
        later_release(world, prev, head)
    text = str(caught.value)
    assert "pr-tools 1.0.0" in text
    assert "data-analyst" not in text
    assert "ee" * 32 not in text
    assert exit_code_of(caught.value) == 2
    assert world.git.tag_commit("pr-tools--v1.0.0") is None


def test_a_tag_at_another_commit_is_a_release_conflict(world: World) -> None:
    world.git.create_tag("pr-tools--v1.0.0", world.first)
    head = m3world.make_index(source_commit=world.second)
    with pytest.raises(ReleaseConflict) as caught:
        plan_release(None, head, world.git, marketplace_bytes=MARKET)
    assert "pr-tools--v1.0.0" in str(caught.value)
    assert "data-analyst" not in str(caught.value)
    assert exit_code_of(caught.value) == 2
    assert world.git.tag_commit("pr-tools--v1.0.0") == world.first
    assert world.git.tag_commit("data-analyst--v0.3.0") is None


def test_a_tag_at_the_source_commit_is_a_resume(world: World) -> None:
    world.git.create_tag("pr-tools--v1.0.0", world.first)
    plan = first_release(world)
    assert plan.tags == (
        TagAction("data-analyst--v0.3.0", world.first, False),
        TagAction("pr-tools--v1.0.0", world.first, True),
    )


def test_an_old_tag_of_an_unchanged_plugin_is_no_conflict(world: World) -> None:
    prev = m3world.make_index(source_commit=world.first)
    tag_all(world, ("data-analyst--v0.3.0", "pr-tools--v1.0.0"), world.first)
    bumped = m3world.make_plugin("pr-tools", version="2.0.0", tier="always-on")
    head = m3world.make_index(plugins=(bumped, m3world.data_analyst()), source_commit=world.second)
    plan = later_release(world, prev, head)
    assert [tag.name for tag in plan.tags] == ["pr-tools--v2.0.0"]


# --- the previous release commit and the other inputs -----------------------------------------


@pytest.mark.parametrize("previous", [PREVIOUS_RELEASE, "0" * 40])
def test_a_first_release_refuses_a_previous_release_commit(world: World, previous: str) -> None:
    head = m3world.make_index(source_commit=world.first)
    with pytest.raises(ReleasePlanError):
        plan_release(
            None, head, world.git, marketplace_bytes=MARKET, previous_release_commit=previous
        )


def test_a_later_release_needs_the_previous_release_commit(world: World) -> None:
    prev = m3world.make_index(source_commit=world.first)
    head = m3world.make_index(source_commit=world.second)
    with pytest.raises(ReleasePlanError) as caught:
        plan_release(prev, head, world.git, marketplace_bytes=MARKET)
    assert exit_code_of(caught.value) == 2


@pytest.mark.parametrize("previous", ["", "abc", "AB" * 20, "sha256:" + "ab" * 32, "cd" * 21])
def test_the_previous_release_commit_must_be_40_lowercase_hex(world: World, previous: str) -> None:
    prev = m3world.make_index(source_commit=world.first)
    head = m3world.make_index(source_commit=world.second)
    with pytest.raises(ReleasePlanError):
        plan_release(
            prev, head, world.git, marketplace_bytes=MARKET, previous_release_commit=previous
        )


def test_the_previous_index_must_belong_to_the_same_marketplace(world: World) -> None:
    prev = m3world.make_index(source_commit=world.first, marketplace="other-skills")
    head = m3world.make_index(source_commit=world.second)
    with pytest.raises(ReleasePlanError):
        later_release(world, prev, head)


def test_empty_marketplace_bytes_are_refused(world: World) -> None:
    head = m3world.make_index(source_commit=world.first)
    with pytest.raises(ReleasePlanError):
        plan_release(None, head, world.git, marketplace_bytes=b"")


def test_an_unknown_source_commit_is_a_git_error(world: World) -> None:
    head = m3world.make_index(source_commit=ABSENT_COMMIT)
    with pytest.raises(GitError):
        plan_release(None, head, world.git, marketplace_bytes=MARKET)


def test_a_source_commit_that_does_not_resolve_to_itself_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeGit.from_files({"a.txt": b"a\n"})
    commit = fake.rev_parse("main")
    monkeypatch.setattr(fake, "rev_parse", lambda ref: ABSENT_COMMIT)
    head = m3world.make_index(source_commit=commit)
    with pytest.raises(ReleasePlanError):
        plan_release(None, head, fake, marketplace_bytes=MARKET)


# --- the plan itself --------------------------------------------------------------------------


def test_the_plan_is_deterministic(world: World) -> None:
    assert first_release(world) == first_release(world)


def test_the_plan_carries_the_head_its_bytes_its_digest_and_its_message(world: World) -> None:
    head = m3world.make_index(source_commit=world.first)
    plan = plan_release(None, head, world.git, marketplace_bytes=MARKET)
    assert plan.head == head
    assert plan.index_bytes == index_to_bytes(head)
    assert plan.marketplace_bytes == MARKET
    assert plan.index_sha256 == hashlib.sha256(plan.index_bytes).hexdigest()
    assert plan.message == release_message(world.first, plan.index_sha256)
    assert MESSAGE_FORM.fullmatch(plan.message) is not None
    assert plan.message == f"release {world.first} index {plan.index_sha256}"


def test_the_plan_is_immutable(world: World) -> None:
    plan = first_release(world)
    attribute = "message"
    with pytest.raises(FrozenInstanceError):
        setattr(plan, attribute, "other")

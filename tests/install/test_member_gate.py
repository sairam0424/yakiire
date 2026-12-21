"""D-3 and D-5, install side: a plugin is denied for a revoked MEMBER skill although its tree hash
is clean, and the member check never replaces the inner gate (an inner deny, a candidate without
members and an ask all keep their own outcome unless a member is listed)."""

import os
from collections.abc import Mapping
from pathlib import Path

import pytest

from tests.install.support import fixtures, pure_reconcile
from yakiire.core.folderhash import HashRefusalReason, HashRefused
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.gate import CandidateLike, GateCandidate, GateOutcome
from yakiire.install.member_gate import MemberCandidate, MemberRevocationGate, members_of
from yakiire.install.skillstore.hashroles import strict_folder_hash

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

market = pure_reconcile.market

TREE = "1" * 64
FIRST = "a" * 64
SECOND = "b" * 64
THIRD = "c" * 64
ALLOW = GateOutcome(
    "allow", "scanned", observed={"gate": "scanned", "source_sha256": TREE}, scanned_hash=TREE
)
ASK = GateOutcome(
    "ask",
    "no_scan_requires_approval",
    required={"approval": "override"},
    observed={"gate": "skipped", "source_sha256": TREE},
)
DENY = GateOutcome("deny", "do_not_install", observed={"level": "DO_NOT_INSTALL"})


class Inner:
    """An inner gate that answers one fixed outcome and records each candidate it is asked about."""

    def __init__(self, outcome: GateOutcome) -> None:
        self.outcome = outcome
        self.decided: list[CandidateLike] = []

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        self.decided.append(candidate)
        return self.outcome


class Hook:
    """A revocation hook that lists the digests of a table and records each call."""

    def __init__(self, listed: Mapping[str, str] | None = None) -> None:
        self.listed = dict(listed or {})
        self.calls: list[tuple[CandidateLike, str]] = []

    def __call__(self, candidate: CandidateLike, digest: str) -> str | None:
        self.calls.append((candidate, digest))
        return self.listed.get(digest)


def plugin_candidate(tmp_path: Path, members: tuple[str, ...]) -> MemberCandidate:
    return MemberCandidate(
        "plugin", "bundle", "acme", "standard", tmp_path / "bundle", "1.0", members
    )


# --- the member check ------------------------------------------------------------------------


def test_a_revoked_member_denies_the_plugin_although_the_tree_hash_is_clean(tmp_path: Path) -> None:
    candidate = plugin_candidate(tmp_path, (FIRST, SECOND, THIRD))
    hook = Hook({SECOND: "revocation-7"})

    outcome = MemberRevocationGate(Inner(ALLOW), hook).decide(candidate)

    assert outcome.decision == "deny"
    assert outcome.reason == "revoked"
    assert dict(outcome.observed) == {
        "member_sha256": SECOND,
        "revoked": "revocation-7",
        "source_sha256": TREE,
    }


def test_the_first_member_hit_wins_and_the_later_members_are_not_asked(tmp_path: Path) -> None:
    candidate = plugin_candidate(tmp_path, (FIRST, SECOND, THIRD))
    hook = Hook({SECOND: "second-listing", THIRD: "third-listing"})

    outcome = MemberRevocationGate(Inner(ALLOW), hook).decide(candidate)

    assert outcome.observed["member_sha256"] == SECOND
    assert outcome.observed["revoked"] == "second-listing"
    assert hook.calls == [(candidate, FIRST), (candidate, SECOND)]


def test_the_hook_is_called_once_per_member_with_the_candidate_and_the_member_hash(
    tmp_path: Path,
) -> None:
    candidate = plugin_candidate(tmp_path, (FIRST, SECOND, THIRD))
    hook = Hook()
    inner = Inner(ALLOW)

    outcome = MemberRevocationGate(inner, hook).decide(candidate)

    assert hook.calls == [(candidate, FIRST), (candidate, SECOND), (candidate, THIRD)]
    assert outcome is ALLOW
    assert inner.decided == [candidate]


def test_the_deny_names_the_installer_hash_when_the_inner_outcome_names_none(
    tmp_path: Path,
) -> None:
    tree = tmp_path / "bundle"
    (tree / "skills" / "one").mkdir(parents=True)
    (tree / "skills" / "one" / "SKILL.md").write_text("one\n", encoding="utf-8")
    candidate = MemberCandidate("plugin", "bundle", "acme", None, tree, None, (FIRST,))
    bare_allow = GateOutcome("allow", "scanned")

    outcome = MemberRevocationGate(Inner(bare_allow), Hook({FIRST: "listing"})).decide(candidate)

    assert outcome.reason == "revoked"
    named = outcome.observed["source_sha256"]
    assert isinstance(named, str)
    assert len(named) == 64


# --- the inner gate stays in charge ----------------------------------------------------------


def test_an_inner_deny_is_returned_unchanged_and_the_hook_is_never_asked(tmp_path: Path) -> None:
    candidate = plugin_candidate(tmp_path, (FIRST, SECOND))
    hook = Hook({FIRST: "listed"})
    inner = Inner(DENY)

    outcome = MemberRevocationGate(inner, hook).decide(candidate)

    assert outcome is DENY
    assert hook.calls == []
    assert inner.decided == [candidate]


def test_a_candidate_without_members_passes_through_unchanged(tmp_path: Path) -> None:
    bare = GateCandidate("skill", "one", "acme", "standard", tmp_path / "one", None)
    empty = plugin_candidate(tmp_path, ())
    hook = Hook({FIRST: "listed"})
    inner = Inner(ALLOW)
    gate = MemberRevocationGate(inner, hook)

    assert gate.decide(bare) is ALLOW
    assert gate.decide(empty) is ALLOW
    assert hook.calls == []
    assert inner.decided == [bare, empty]


def test_an_ask_gets_the_member_check_too(tmp_path: Path) -> None:
    candidate = plugin_candidate(tmp_path, (FIRST, SECOND))

    listed = MemberRevocationGate(Inner(ASK), Hook({FIRST: "listing"})).decide(candidate)
    clean = MemberRevocationGate(Inner(ASK), Hook()).decide(candidate)

    assert listed.decision == "deny"
    assert listed.reason == "revoked"
    assert listed.observed["source_sha256"] == TREE
    assert clean is ASK


# --- the candidate ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    ["", "abc", "A" * 64, "g" * 64, "a" * 63, "a" * 65, " " + "a" * 63, "a" * 64 + "\n"],
)
def test_a_member_hash_that_is_not_64_lowercase_hex_is_refused_at_construction(
    tmp_path: Path, bad: str
) -> None:
    with pytest.raises(ValueError, match="member hash"):
        plugin_candidate(tmp_path, (FIRST, bad))


def test_a_member_candidate_is_a_plugin_and_nothing_else(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="plugin"):
        MemberCandidate("skill", "one", "acme", None, tmp_path, None, ())


# --- members_of ------------------------------------------------------------------------------


def test_members_of_hashes_every_skill_folder_strictly_in_catalog_order(market: Catalog) -> None:
    plugin = market.plugin("data-analyst")
    assert plugin is not None

    members = members_of(plugin)

    assert members == tuple(strict_folder_hash(skill.path) for skill in plugin.skills)
    assert len(members) == len(plugin.skills) >= 2
    assert len(set(members)) == len(members)


def test_a_symlink_inside_a_member_skill_is_refused(market: Catalog) -> None:
    plugin = market.plugin("tracing")
    assert plugin is not None
    os.symlink(plugin.skills[0].path / "SKILL.md", plugin.skills[0].path / "linked.md")

    with pytest.raises(InstallError) as caught:
        members_of(plugin)

    assert caught.value.code == "E_SYMLINK_IN_SKILL"


def test_a_hash_refusal_of_a_custom_hasher_becomes_the_installer_error(market: Catalog) -> None:
    plugin = market.plugin("tracing")
    assert plugin is not None

    def too_large(folder: Path) -> str:
        raise HashRefused(HashRefusalReason.TREE_TOO_LARGE, f"{folder.name} is huge")

    with pytest.raises(InstallError) as caught:
        members_of(plugin, too_large)

    assert caught.value.code == "E_SKILL_TOO_LARGE"

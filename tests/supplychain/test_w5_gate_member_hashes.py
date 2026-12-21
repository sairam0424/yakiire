"""W5 (D-5): install-time revocation also checks each member skill folder hash.

`verify` asks the revocation view about every member digest of a lock entry, so a feed that revokes
ONE member folder hash of a plugin passed `evaluate_install` and failed `verify`. Now an
`InstallCandidate` may carry `member_hashes` (each 64 lowercase hex characters); the gate puts them
beside the tree hash into the asset it judges and asks the view once more per member (only the
folder hash, every other field None), the way `verify` does:

- a member hit is a `deny` with reason `revoked` and the kind `skill_sha256`; a hit on the tree or a
  file keeps priority and the first member hit ends the search;
- the default is an empty tuple, which asks nothing more: the gate does not bind the members to the
  tree, the caller (the install flow, W8 and W10) supplies them, and a candidate without a list is
  not refused here (a limit that W12 records);
- the keys of the decision do not change.

The gate is imported through the support module, so that each test fails on its own.
"""

import dataclasses
import json
from pathlib import Path
from typing import Any, Final

import pytest

from tests.supplychain.gate_support import Case, FakeRevocations, Inputs, Tree, build, make_tree
from yakiire.supplychain.policy import TIERS, SkillSha256Indicator, Tier

FRESH: Final = 1.0
LEVEL_OF: Final[dict[Tier, int]] = {"always-on": 3, "core": 2, "domain": 1, "external": 0}
MEMBER_A: Final = "a" * 64
MEMBER_B: Final = "b" * 64
MEMBER_C: Final = "c" * 64
NO_FIELDS: Final = {
    "file_sha256s": (),
    "name": None,
    "asset_kind": None,
    "origin": None,
    "identity": None,
}


def _inputs(
    tree: Tree,
    *,
    tier: Tier = "core",
    members: tuple[str, ...] = (),
    revoked_members: tuple[str, ...] = (),
    view: FakeRevocations | None = None,
) -> Inputs:
    inputs = build(Case(tier, level=LEVEL_OF[tier]), tree)
    candidate = dataclasses.replace(inputs.candidate, member_hashes=members)
    revocations = (
        view
        if view is not None
        else FakeRevocations(feed_age_hours=FRESH, skill_sha256s=revoked_members)
    )
    return dataclasses.replace(inputs, candidate=candidate, revocations=revocations)


@pytest.mark.parametrize("tier", TIERS)
def test_a_revoked_member_folder_hash_denies_the_install(tree: Tree, tier: Tier) -> None:
    got = _inputs(
        tree, tier=tier, members=(MEMBER_A, MEMBER_B), revoked_members=(MEMBER_B,)
    ).decide()
    assert (got.decision, got.reason) == ("deny", "revoked")
    assert got.observed["revoked"] is True
    assert got.observed["revocation_kind"] == "skill_sha256"
    assert got.observed["revocation_source"] == "local"
    assert got.scanned_hash == tree.sha256


@pytest.mark.parametrize("revoked", [MEMBER_A, MEMBER_B, MEMBER_C])
def test_any_member_of_the_list_can_be_the_revoked_one(tree: Tree, revoked: str) -> None:
    members = (MEMBER_A, MEMBER_B, MEMBER_C)
    got = _inputs(tree, members=members, revoked_members=(revoked,)).decide()
    assert (got.decision, got.reason) == ("deny", "revoked")


@pytest.mark.parametrize("tier", TIERS)
def test_the_same_revocation_on_a_candidate_without_members_allows_or_asks_as_before(
    tree: Tree, tier: Tier
) -> None:
    got = _inputs(tree, tier=tier, members=(), revoked_members=(MEMBER_B,)).decide()
    assert got.observed["revoked"] is False
    assert (got.decision, got.reason) in {
        ("allow", "evidence_sufficient"),
        ("ask", "external_source_tofu"),
    }


def test_a_member_that_the_feed_does_not_name_does_not_deny(tree: Tree) -> None:
    got = _inputs(tree, members=(MEMBER_A, MEMBER_C), revoked_members=(MEMBER_B,)).decide()
    assert (got.decision, got.reason) == ("allow", "evidence_sufficient")
    assert got.observed["revoked"] is False
    assert got.observed["revocation_kind"] is None


def test_a_hit_on_a_file_of_the_tree_keeps_priority_over_a_member_hit(tree: Tree) -> None:
    view = FakeRevocations(
        feed_age_hours=FRESH, skill_sha256s=[MEMBER_A], file_sha256s=[tree.file_sha256s[0]]
    )
    inputs = _inputs(tree, members=(MEMBER_A,), view=view)
    got = inputs.decide()
    assert (got.decision, got.reason) == ("deny", "revoked")
    assert got.observed["revocation_kind"] == "file_sha256"
    assert len(view.queries) == 1


def test_a_hit_on_the_tree_hash_keeps_priority_over_a_member_hit(tree: Tree) -> None:
    view = FakeRevocations(feed_age_hours=FRESH, skill_sha256s=[tree.sha256, MEMBER_A])
    inputs = _inputs(tree, members=(MEMBER_A,), view=view)
    got = inputs.decide()
    assert (got.decision, got.reason) == ("deny", "revoked")
    assert got.observed["revocation_kind"] == "skill_sha256"
    assert len(view.queries) == 1
    assert view.queries[0]["skill_sha256"] == tree.sha256


def test_the_view_is_asked_once_per_member_with_only_the_folder_hash(tree: Tree) -> None:
    view = FakeRevocations(feed_age_hours=FRESH)
    got = _inputs(tree, members=(MEMBER_A, MEMBER_B), view=view).decide()
    assert (got.decision, got.reason) == ("allow", "evidence_sufficient")
    assert len(view.queries) == 3
    assert view.queries[0]["skill_sha256"] == tree.sha256
    assert view.queries[0]["file_sha256s"] == tree.file_sha256s
    assert view.queries[0]["name"] == "demo"
    assert view.queries[1] == {"skill_sha256": MEMBER_A, **NO_FIELDS}
    assert view.queries[2] == {"skill_sha256": MEMBER_B, **NO_FIELDS}


def test_the_first_member_hit_ends_the_search(tree: Tree) -> None:
    view = FakeRevocations(feed_age_hours=FRESH, skill_sha256s=[MEMBER_B])
    got = _inputs(tree, members=(MEMBER_A, MEMBER_B, MEMBER_C), view=view).decide()
    assert (got.decision, got.reason) == ("deny", "revoked")
    asked = [query["skill_sha256"] for query in view.queries]
    assert asked == [tree.sha256, MEMBER_A, MEMBER_B]


def test_an_empty_member_list_makes_no_extra_question(tree: Tree) -> None:
    view = FakeRevocations(feed_age_hours=FRESH)
    inputs = _inputs(tree, view=view)
    assert inputs.candidate.member_hashes == ()
    assert inputs.decide().reason == "evidence_sufficient"
    assert len(view.queries) == 1


def test_no_view_at_all_means_the_members_are_not_asked_about(tree: Tree) -> None:
    inputs = dataclasses.replace(
        _inputs(tree, members=(MEMBER_A,)),
        revocations=None,
    )
    got = inputs.decide()
    assert (got.decision, got.reason) == ("allow", "evidence_sufficient")
    assert got.observed["feed"] == "none"


def test_the_members_are_asked_even_when_the_tree_cannot_be_hashed(
    tree: Tree, tmp_path: Path
) -> None:
    base = _inputs(tree, members=(MEMBER_A,))
    missing = dataclasses.replace(
        base, candidate=dataclasses.replace(base.candidate, tree=tmp_path / "missing")
    )
    plain = dataclasses.replace(
        missing, candidate=dataclasses.replace(missing.candidate, member_hashes=())
    )
    assert (plain.decide().decision, plain.decide().reason) == ("deny", "tree_unhashable")
    revoked = dataclasses.replace(
        missing, revocations=FakeRevocations(feed_age_hours=FRESH, skill_sha256s=[MEMBER_A])
    )
    got = revoked.decide()
    assert (got.decision, got.reason) == ("deny", "revoked")
    assert got.scanned_hash is None


def test_a_policy_that_forbids_a_member_hash_denies_the_install(tree: Tree) -> None:
    inputs = _inputs(tree, members=(MEMBER_A, MEMBER_B))
    forbidding = dataclasses.replace(
        inputs.policy, forbidden_indicators=(SkillSha256Indicator(MEMBER_B),)
    )
    got = dataclasses.replace(inputs, policy=forbidding).decide()
    assert (got.decision, got.reason) == ("deny", "revoked")
    assert got.observed["sanction"] == "forbidden"
    assert got.observed["revoked"] is False
    without = dataclasses.replace(
        inputs,
        policy=forbidding,
        candidate=dataclasses.replace(inputs.candidate, member_hashes=()),
    ).decide()
    assert (without.decision, without.reason) == ("allow", "evidence_sufficient")


@pytest.mark.parametrize(
    "bad",
    [
        "A" * 64,
        "a" * 63,
        "a" * 65,
        "",
        "g" * 64,
        " " + "a" * 63,
        "a" * 64 + "\n",
        "\u0661" * 64,
        "sha256:" + "a" * 64,
    ],
)
def test_a_member_hash_that_is_not_64_lowercase_hex_is_refused(tree: Tree, bad: str) -> None:
    candidate = _inputs(tree).candidate
    with pytest.raises(ValueError, match=r"member_hashes\[1\]"):
        dataclasses.replace(candidate, member_hashes=(MEMBER_A, bad))


def test_a_string_is_not_a_member_list(tree: Tree) -> None:
    candidate = _inputs(tree).candidate
    one_string: Any = MEMBER_A
    with pytest.raises(ValueError, match="member_hashes"):
        dataclasses.replace(candidate, member_hashes=one_string)


def test_the_refusal_does_not_echo_the_value(tree: Tree) -> None:
    candidate = _inputs(tree).candidate
    secret = "Z" * 64
    with pytest.raises(ValueError) as caught:
        dataclasses.replace(candidate, member_hashes=(secret,))
    assert secret not in str(caught.value)


def test_member_hashes_is_the_last_field_with_an_empty_default() -> None:
    from yakiire.supplychain.gate import InstallCandidate

    last = dataclasses.fields(InstallCandidate)[-1]
    assert last.name == "member_hashes"
    assert last.default == ()


@pytest.mark.parametrize("tier", TIERS)
def test_the_decision_keeps_its_keys_with_members(tree: Tree, tier: Tier) -> None:
    plain = _inputs(tree, tier=tier).decide()
    allowed = _inputs(tree, tier=tier, members=(MEMBER_A,)).decide()
    denied = _inputs(tree, tier=tier, members=(MEMBER_A,), revoked_members=(MEMBER_A,)).decide()
    for got in (allowed, denied):
        assert set(got.observed) == set(plain.observed)
        assert set(got.required) == set(plain.required)
        assert json.loads(json.dumps(got.to_dict(), allow_nan=False))["observed"]
    assert (allowed.decision, allowed.reason) == (plain.decision, plain.reason)


@pytest.fixture(scope="module")
def tree(tmp_path_factory: pytest.TempPathFactory) -> Tree:
    return make_tree(tmp_path_factory.mktemp("skill"))

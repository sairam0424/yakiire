"""W5 (S12-gate-inputs, tier binding): a scan that ran under another tier than the candidate's.

`ScanResult.tier` is the tier a scan ran under (None: it ran under none, so no baseline suppressed
a finding and it is the strictest scan there is). A baseline counts only where the tier honours it,
so a scan made under `external` proves nothing about the same tree at `core`. The gate binds the
scan to the candidate the way it already binds the tree hash:

- a scan whose tier is not None and differs from the candidate's tier is a `deny` with the existing
  reason `input_mismatch`, at every one of the twelve pairs of two different tiers;
- a scan with tier None, and a scan of the candidate's own tier, decide exactly as before: the same
  decision, reason, and observed facts as a scan with no tier at all;
- the keys of the decision do not change, and the order of the rules does: a revoked tree, a tree
  with links, and a tree that cannot be hashed keep their own reasons, while the tier mismatch comes
  before the scan rules and before the ledger is asked.

The gate is imported through the support module, so that each test fails on its own.
"""

import dataclasses
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.gate_support import (
    Case,
    Inputs,
    Tree,
    Verdict,
    build,
    expected_by_5_6,
    make_scan,
    make_tree,
)
from yakiire.security.models import RiskClass
from yakiire.supplychain.policy import TIERS, Tier

LEVEL_OF: Final[dict[Tier, int]] = {"always-on": 3, "core": 2, "domain": 1, "external": 0}
OTHER_TIER_PAIRS: Final = [(each, other) for each in TIERS for other in TIERS if each != other]
PAIR_IDS: Final = [f"{each}-scan-{other}" for each, other in OTHER_TIER_PAIRS]


def _case(
    tier: Tier,
    *,
    recommendation: Verdict = "SAFE",
    complete: bool = True,
    risk_class: RiskClass = "R0",
    approved: bool = False,
    revoked: bool = False,
) -> Case:
    """A case at `tier` with the provenance level that the tier asks for, so that nothing but the
    knob under test can deny it."""
    return Case(
        tier,
        recommendation=recommendation,
        complete=complete,
        risk_class=risk_class,
        level=LEVEL_OF[tier],
        approved=approved,
        revoked=revoked,
    )


def _inputs(tree: Tree, case: Case, scan_tier: Tier | None) -> Inputs:
    """The inputs of `case` with the scan carrying `scan_tier` (the scan is otherwise the one that
    `build` makes: of this tree, with the case's completeness, verdict and risk class)."""
    scan = dataclasses.replace(
        make_scan(
            tree.sha256,
            recommendation=case.recommendation,
            complete=case.complete,
            risk_class=case.risk_class,
        ),
        tier=scan_tier,
    )
    return dataclasses.replace(build(case, tree), scan=scan)


@pytest.fixture(scope="module")
def tree(tmp_path_factory: pytest.TempPathFactory) -> Tree:
    return make_tree(tmp_path_factory.mktemp("skill"))


@pytest.mark.parametrize(("tier", "scan_tier"), OTHER_TIER_PAIRS, ids=PAIR_IDS)
def test_a_scan_of_another_tier_denies_input_mismatch(
    tree: Tree, tier: Tier, scan_tier: Tier
) -> None:
    got = _inputs(tree, _case(tier), scan_tier).decide()
    assert (got.decision, got.reason) == ("deny", "input_mismatch")
    assert got.scanned_hash == tree.sha256
    assert got.required["tier"] == tier
    assert got.required["approval"] == "none"
    assert got.observed["tier"] == tier


@pytest.mark.parametrize(("tier", "scan_tier"), OTHER_TIER_PAIRS, ids=PAIR_IDS)
def test_the_tier_mismatch_keeps_the_keys_of_the_decision(
    tree: Tree, tier: Tier, scan_tier: Tier
) -> None:
    mismatch = _inputs(tree, _case(tier), scan_tier).decide()
    ordinary = _inputs(tree, _case(tier), None).decide()
    assert (mismatch.decision, mismatch.reason) == ("deny", "input_mismatch")
    assert mismatch.required.keys() == ordinary.required.keys()
    assert mismatch.observed.keys() == ordinary.observed.keys()
    assert mismatch.to_dict().keys() == ordinary.to_dict().keys()


@pytest.mark.parametrize("tier", TIERS)
def test_a_scan_without_a_tier_is_not_a_mismatch(tree: Tree, tier: Tier) -> None:
    case = _case(tier)
    got = _inputs(tree, case, None).decide()
    assert (got.decision, got.reason) == expected_by_5_6(case)
    assert got.reason != "input_mismatch"


@pytest.mark.parametrize("tier", TIERS)
def test_a_scan_of_the_candidates_own_tier_decides_as_a_scan_without_a_tier(
    tree: Tree, tier: Tier
) -> None:
    case = _case(tier)
    same = _inputs(tree, case, tier).decide()
    none = _inputs(tree, case, None).decide()
    assert (same.decision, same.reason) == expected_by_5_6(case)
    assert same.to_dict() == none.to_dict()


@pytest.mark.parametrize("tier", TIERS)
def test_a_scan_of_the_own_tier_still_lets_an_approval_settle_an_ask(
    tree: Tree, tier: Tier
) -> None:
    case = _case(tier, approved=True, risk_class="R3")
    got = _inputs(tree, case, tier).decide()
    assert (got.decision, got.reason) == expected_by_5_6(case)


@pytest.mark.parametrize(("tier", "scan_tier"), OTHER_TIER_PAIRS, ids=PAIR_IDS)
def test_an_approval_does_not_settle_a_tier_mismatch_and_the_ledger_is_not_asked(
    tree: Tree, tier: Tier, scan_tier: Tier
) -> None:
    inputs = _inputs(tree, _case(tier, approved=True), scan_tier)
    got = inputs.decide()
    assert (got.decision, got.reason) == ("deny", "input_mismatch")
    assert got.observed["approvals"] is None
    assert inputs.ledger.calls == []


@pytest.mark.parametrize(("tier", "scan_tier"), OTHER_TIER_PAIRS, ids=PAIR_IDS)
def test_the_mismatch_comes_before_the_scan_rules(tree: Tree, tier: Tier, scan_tier: Tier) -> None:
    incomplete = _inputs(tree, _case(tier, complete=False), scan_tier).decide()
    refused = _inputs(tree, _case(tier, recommendation="DO_NOT_INSTALL"), scan_tier).decide()
    assert (incomplete.decision, incomplete.reason) == ("deny", "input_mismatch")
    assert (refused.decision, refused.reason) == ("deny", "input_mismatch")


@pytest.mark.parametrize(("tier", "scan_tier"), OTHER_TIER_PAIRS, ids=PAIR_IDS)
def test_a_revoked_tree_keeps_its_own_reason_before_the_mismatch(
    tree: Tree, tier: Tier, scan_tier: Tier
) -> None:
    got = _inputs(tree, _case(tier, revoked=True), scan_tier).decide()
    assert (got.decision, got.reason) == ("deny", "revoked")


@pytest.mark.parametrize(("tier", "scan_tier"), OTHER_TIER_PAIRS, ids=PAIR_IDS)
def test_a_tree_with_a_link_keeps_its_own_reason_before_the_mismatch(
    tmp_path: Path, tier: Tier, scan_tier: Tier
) -> None:
    linked = make_tree(tmp_path)
    (tmp_path / "link").symlink_to("SKILL.md")
    got = _inputs(linked, _case(tier), scan_tier).decide()
    assert (got.decision, got.reason) == ("deny", "tree_has_links")


@pytest.mark.parametrize(("tier", "scan_tier"), OTHER_TIER_PAIRS, ids=PAIR_IDS)
def test_a_tree_that_cannot_be_hashed_keeps_its_own_reason_before_the_mismatch(
    tmp_path: Path, tier: Tier, scan_tier: Tier
) -> None:
    inputs = _inputs(make_tree(tmp_path), _case(tier), scan_tier)
    gone = dataclasses.replace(inputs.candidate, tree=tmp_path / "missing")
    got = dataclasses.replace(inputs, candidate=gone).decide()
    assert (got.decision, got.reason) == ("deny", "tree_unhashable")

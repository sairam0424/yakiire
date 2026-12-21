"""W5 (D-6): a revocation view whose feed was never fetched is a stale feed, not "no feed".

Before, `evaluate_install` read a view with `feed_age_hours is None` as "no feed configured" and
skipped rule 3, so a configured feed that nobody ever fetched let a reviewed install through. Now:

- `revocations=None` is still "no feed configured": rule 3 is skipped and the feed is `none`;
- a view that reports no age is a feed that was configured and never fetched: at always-on and core
  the gate denies `revocation_feed_stale`; at domain and external nothing is denied but the
  decision records the feed as `stale`, with a null age (JSON safe, the same shape as an age that is
  not a finite number);
- no new reason string is added, and the decision keeps the same observed keys.

The gate is imported through the support module, so that each test fails on its own.
"""

import dataclasses
import itertools
import json
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.gate_support import (
    VERDICTS,
    Case,
    FakeRevocations,
    Setup,
    Tree,
    build,
    expected_by_5_6,
    make,
    make_tree,
)
from yakiire.supplychain.policy import TIERS, Tier

LEVEL_OF: Final[dict[Tier, int]] = {"always-on": 3, "core": 2, "domain": 1, "external": 0}


def _never_fetched(tmp_path: Path, tier: Tier) -> tuple[str, str, dict[str, object]]:
    got = make(tmp_path, Setup(Case(tier, level=LEVEL_OF[tier], never_fetched=True))).decide()
    return got.decision, got.reason, dict(got.observed)


@pytest.mark.parametrize("tier", ["always-on", "core"])
def test_a_view_that_never_fetched_is_a_stale_feed_at_the_reviewed_tiers(
    tmp_path: Path, tier: Tier
) -> None:
    decision, reason, observed = _never_fetched(tmp_path, tier)
    assert (decision, reason) == ("deny", "revocation_feed_stale")
    assert observed["feed"] == "stale"
    assert observed["feed_age_hours"] is None


def test_a_view_that_reports_no_age_denies_a_core_install_on_its_own(tmp_path: Path) -> None:
    inputs = build(Case("core", level=2), make_tree(tmp_path))
    never_fetched = dataclasses.replace(inputs, revocations=FakeRevocations(feed_age_hours=None))
    got = never_fetched.decide()
    assert (got.decision, got.reason) == ("deny", "revocation_feed_stale")
    assert got.observed["feed"] == "stale"
    assert got.observed["feed_age_hours"] is None
    fresh = dataclasses.replace(inputs, revocations=FakeRevocations(feed_age_hours=0.0)).decide()
    assert (fresh.decision, fresh.reason) == ("allow", "evidence_sufficient")


def test_no_view_at_all_is_still_no_feed_configured(tmp_path: Path) -> None:
    got = make(tmp_path, Setup(Case("core", level=2, view=False))).decide()
    assert (got.decision, got.reason) == ("allow", "evidence_sufficient")
    assert got.observed["feed"] == "none"
    assert got.observed["feed_age_hours"] is None
    assert got.observed["warnings"] == ()


def test_a_fresh_view_is_still_an_allow_so_the_default_row_is_not_stale(tmp_path: Path) -> None:
    inputs = build(Case("core", level=2), make_tree(tmp_path))
    assert inputs.revocations is not None
    assert inputs.revocations.feed_age_hours is not None
    got = inputs.decide()
    assert (got.decision, got.reason) == ("allow", "evidence_sufficient")
    assert got.observed["feed"] == "fresh"


def test_a_view_that_never_fetched_only_records_stale_at_domain_and_external(
    tmp_path: Path,
) -> None:
    domain = _never_fetched(tmp_path / "d", "domain")
    external = _never_fetched(tmp_path / "e", "external")
    assert domain[:2] == ("allow", "evidence_sufficient")
    assert external[:2] == ("ask", "external_source_tofu")
    for _, _, observed in (domain, external):
        assert observed["feed"] == "stale"
        assert observed["feed_age_hours"] is None
        assert observed["warnings"] == ()


@pytest.mark.parametrize("tier", TIERS)
def test_the_decision_of_a_never_fetched_view_is_json_safe_and_keeps_its_keys(
    tmp_path: Path, tier: Tier
) -> None:
    stale = make(
        tmp_path / "stale", Setup(Case(tier, level=LEVEL_OF[tier], never_fetched=True))
    ).decide()
    fresh = make(tmp_path / "fresh", Setup(Case(tier, level=LEVEL_OF[tier]))).decide()
    assert set(stale.observed) == set(fresh.observed)
    assert set(stale.required) == set(fresh.required)
    text = json.dumps(stale.to_dict(), allow_nan=False)
    assert json.loads(text)["observed"]["feed_age_hours"] is None


def test_the_gate_agrees_with_the_rules_of_5_6_for_a_view_that_never_fetched(tree: Tree) -> None:
    space = itertools.product(
        TIERS, VERDICTS, (True, False), (0, 1, 2, 3), (False, True), (False, True)
    )
    checked = 0
    for tier, recommendation, complete, level, approved, revoked in space:
        case = Case(
            tier,
            recommendation,
            complete,
            "R0",
            level,
            approved,
            revoked,
            never_fetched=True,
        )
        got = build(case, tree).decide()
        assert (got.decision, got.reason) == expected_by_5_6(case), case
        checked += 1
    assert checked == 4 * 3 * 2 * 4 * 2 * 2


@pytest.fixture(scope="module")
def tree(tmp_path_factory: pytest.TempPathFactory) -> Tree:
    return make_tree(tmp_path_factory.mktemp("skill"))

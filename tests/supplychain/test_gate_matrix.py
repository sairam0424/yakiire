"""S12 step 4: the gate matrix G1..G15 of S12 6.3 through `evaluate_install` (S12 5.6, D-S12-14).

What is pinned:

- the table below is the table of S12 6.3 copied row by row (tier, scan result, risk class,
  provenance level, approval, revocation and feed age, and the expected decision and reason); the
  count is asserted to be 15, so a deleted or merged row fails; a row of the spec that names an
  `allow` without a reason is the plain `evidence_sufficient` of rule 8;
- every row gives exactly that (decision, reason) pair whether the caller passes no revocation view
  ("no feed configured", decision D3), a view that never saw a feed, or a fresh feed (G15 is the
  row whose feed is old, so it has no variant without one), and its `scanned_hash` is the hash of
  the tree and its observed provenance level is the level of the row;
- an independent transliteration of the rules of 5.6 (`expected_by_5_6` in gate_support, which
  shares no line with the gate) agrees with the gate on the whole input space of the matrix: four
  tiers, three results, complete or not, four risk classes, four levels, approved or not, revoked
  or not, and a feed age on every side of the 24 and 168 hour limits.

The gate is imported inside the test bodies, so that each test fails on its own while it is absent.
"""

import dataclasses
import itertools
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.gate_support import (
    FEED_DENY_HOURS,
    FEED_WARN_HOURS,
    RISK_CLASSES,
    VERDICTS,
    Case,
    Tree,
    build,
    expected_by_5_6,
    make_tree,
)
from yakiire.supplychain.policy import TIERS, Tier

EIGHT_DAYS: Final = 8 * 24.0

# id, case, expected decision, expected reason: the table of S12 6.3
ROWS: Final = [
    ("G1", Case("always-on", "SAFE", True, "R0", 3), "allow", "evidence_sufficient"),
    ("G2", Case("always-on", "SAFE", True, "R2", 2), "deny", "provenance_shortfall"),
    ("G3", Case("always-on", "CAUTION", True, "R0", 3), "deny", "scan_caution_at_reviewed_tier"),
    ("G4", Case("core", "SAFE", True, "R2", 2), "allow", "evidence_sufficient"),
    ("G5", Case("core", "SAFE", True, "R2", 1), "deny", "provenance_shortfall"),
    ("G6", Case("domain", "SAFE", True, "R1", 1), "allow", "evidence_sufficient"),
    ("G7", Case("domain", "SAFE", True, "R1", 0), "ask", "provenance_shortfall_attestation_none"),
    ("G8", Case("domain", "SAFE", True, "R3", 2), "ask", "risk_class_r3"),
    ("G9", Case("domain", "CAUTION", True, "R2", 1), "ask", "scan_caution"),
    ("G10", Case("external", "SAFE", True, "R0", 0), "ask", "external_source_tofu"),
    ("G11", Case("external", "SAFE", True, "R0", 0, approved=True), "allow", "approved_exact_hash"),
    ("G12", Case("domain", "DO_NOT_INSTALL", True, "R2", 2), "deny", "scan_do_not_install"),
    ("G13", Case("domain", "SAFE", False, "R0", 2), "deny", "scan_incomplete"),
    ("G14", Case("domain", "SAFE", True, "R0", 2, approved=True, revoked=True), "deny", "revoked"),
    (
        "G15",
        Case("core", "SAFE", True, "R0", 2, feed_age_hours=EIGHT_DAYS),
        "deny",
        "revocation_feed_stale",
    ),
]


@pytest.fixture(scope="module")
def tree(tmp_path_factory: pytest.TempPathFactory) -> Tree:
    return make_tree(tmp_path_factory.mktemp("skill"))


def test_the_matrix_has_the_fifteen_rows_of_the_spec_and_no_other() -> None:
    assert [row[0] for row in ROWS] == [f"G{number}" for number in range(1, 16)]
    assert len({(row[2], row[3]) for row in ROWS}) == 12
    assert {row[2] for row in ROWS} == {"allow", "ask", "deny"}


@pytest.mark.parametrize(
    ("row_id", "case", "decision", "reason"), ROWS, ids=[row[0] for row in ROWS]
)
def test_a_row_gives_its_decision_and_reason_with_a_view_or_without(
    tree: Tree, row_id: str, case: Case, decision: str, reason: str
) -> None:
    variants = [dataclasses.replace(case, view=True)]
    if case.feed_age_hours is None and not case.revoked:
        variants.append(dataclasses.replace(case, view=False))
        variants.append(dataclasses.replace(case, feed_age_hours=1.0))
    for variant in variants:
        got = build(variant, tree).decide()
        assert (got.decision, got.reason) == (decision, reason), (row_id, variant)
        assert got.scanned_hash == tree.sha256, row_id
        assert got.observed["provenance_level"] == case.level, row_id


def test_the_matrix_rows_agree_with_the_independent_transliteration_of_5_6() -> None:
    for row_id, case, decision, reason in ROWS:
        assert expected_by_5_6(case) == (decision, reason), row_id


def test_the_gate_agrees_with_the_rules_of_5_6_on_the_whole_matrix_space(tree: Tree) -> None:
    ages = [
        None,
        0.0,
        FEED_WARN_HOURS,
        FEED_WARN_HOURS + 0.5,
        FEED_DENY_HOURS,
        FEED_DENY_HOURS + 0.5,
    ]
    space = itertools.product(
        TIERS,
        VERDICTS,
        (True, False),
        RISK_CLASSES,
        (0, 1, 2, 3),
        (False, True),
        (False, True),
        ages,
    )
    checked = 0
    for tier, recommendation, complete, risk_class, level, approved, revoked, age in space:
        case = Case(tier, recommendation, complete, risk_class, level, approved, revoked, age)
        got = build(case, tree).decide()
        assert (got.decision, got.reason) == expected_by_5_6(case), case
        checked += 1
    assert checked == 4 * 3 * 2 * 4 * 4 * 2 * 2 * 6


def test_the_required_provenance_in_a_decision_is_the_default_of_its_tier(tree: Tree) -> None:
    wanted: dict[Tier, int] = {"always-on": 3, "core": 2, "domain": 1, "external": 0}
    for tier, level in wanted.items():
        case = Case(tier, level=level)
        got = build(case, tree).decide()
        assert got.required["min_provenance"] == level, tier
        assert got.required["tier"] == tier


def test_the_matrix_does_not_depend_on_the_folder_of_the_tree(tmp_path: Path) -> None:
    other = make_tree(tmp_path / "elsewhere")
    for row_id, case, decision, reason in ROWS:
        got = build(case, other).decide()
        assert (got.decision, got.reason) == (decision, reason), row_id

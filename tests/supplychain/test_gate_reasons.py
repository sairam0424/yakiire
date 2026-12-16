"""S12 step 4: the reasons of the install gate, their order, and the approvals (S12 5.6, 5.8, D4).

What is pinned:

- every reason string of 5.6 (revoked, scan_incomplete, scan_do_not_install, revocation_feed_stale,
  provenance_shortfall, scan_caution_at_reviewed_tier, external_source_tofu,
  provenance_shortfall_attestation_none, scan_caution, risk_class_r3, approved_exact_hash,
  evidence_sufficient) and the five the design review adds (tree_unhashable, tree_has_links,
  input_mismatch, ledger_tampered, unknown_tier) is produced by one row of the table below, and the
  rows cover `GATE_REASONS` exactly, so a reason added to the gate without a test fails here;
- the order of the rules: for each pair of rules that can hold together, a setup in which both hold
  gives the earlier reason, and the same setup without the earlier cause gives the later one (this
  is what fails when rule 5 moves before rule 4, or when the incomplete check is dropped); an
  incomplete scan that is also DO_NOT_INSTALL gives scan_incomplete (spec defect S-3);
- the order of the rule 6 reasons: external_source_tofu, then provenance at domain (level 0 or
  above), then scan_caution, then risk_class_r3;
- an approval never overrides a deny: with an approval on file, every deny row keeps its reason and
  the ledger is not even asked;
- approvals bind the exact hash and the exact tier (D4 option A): the gate asks the ledger for
  (hash, tier) only when the outcome is an ask, ignores an event of another hash, another tier or
  another kind, counts distinct actors, denies `ledger_tampered` when the ledger says it does not
  verify (S12G-4), and lets any other ledger error through.

The gate is imported inside the test bodies, so that each test fails on its own while it is absent.
"""

import dataclasses
from collections.abc import Callable
from pathlib import Path
from typing import Final, cast

import pytest

from tests.supplychain.gate_support import (
    Case,
    FakeEvent,
    FakeLedger,
    Inputs,
    Setup,
    build,
    make,
    make_tree,
)
from yakiire.supplychain.errors import LedgerTampered, StoreError
from yakiire.supplychain.policy import Tier

Maker = Callable[[Path], Inputs]
REVIEWED: Final[tuple[Tier, ...]] = ("always-on", "core")
LONG_FEED: Final = 200.0
CORE_OK: Final = Case("core", level=2)
RULE_ORDER: Final = (
    "unknown_tier",
    "revoked",
    "tree_unhashable",
    "tree_has_links",
    "input_mismatch",
    "scan_incomplete",
    "scan_do_not_install",
    "revocation_feed_stale",
    "provenance_shortfall",
    "scan_caution_at_reviewed_tier",
    "external_source_tofu",
    "provenance_shortfall_attestation_none",
    "scan_caution",
    "risk_class_r3",
    "ledger_tampered",
    "approved_exact_hash",
    "evidence_sufficient",
)


def _setup(setup: Setup) -> Maker:
    return lambda root: make(root, setup)


def _case(case: Case) -> Maker:
    return _setup(Setup(case))


def _unknown_tier(root: Path) -> Inputs:
    inputs = make(root)
    shown = dataclasses.replace(inputs.candidate, tier=cast(Tier, "Core"))
    return dataclasses.replace(inputs, candidate=shown)


def _ledger_tampered(root: Path) -> Inputs:
    inputs = make(root, Setup(Case("external")))
    return dataclasses.replace(inputs, ledger=FakeLedger(raises=LedgerTampered("ledger", "x")))


@dataclasses.dataclass(frozen=True, slots=True)
class Row:
    reason: str
    decision: str
    make: Maker


REASON_ROWS: Final = [
    Row("revoked", "deny", _case(Case(revoked=True))),
    Row("tree_unhashable", "deny", _setup(Setup(missing_tree=True))),
    Row("tree_has_links", "deny", _setup(Setup(links=True))),
    Row("input_mismatch", "deny", _setup(Setup(other_scan=True))),
    Row("scan_incomplete", "deny", _case(Case(complete=False))),
    Row("scan_do_not_install", "deny", _case(Case(recommendation="DO_NOT_INSTALL"))),
    Row("revocation_feed_stale", "deny", _case(Case("core", level=2, feed_age_hours=LONG_FEED))),
    Row("provenance_shortfall", "deny", _case(Case("core", level=1))),
    Row("scan_caution_at_reviewed_tier", "deny", _case(Case("always-on", "CAUTION", level=3))),
    Row("unknown_tier", "deny", _unknown_tier),
    Row("ledger_tampered", "deny", _ledger_tampered),
    Row("external_source_tofu", "ask", _case(Case("external"))),
    Row("provenance_shortfall_attestation_none", "ask", _case(Case("domain", level=0))),
    Row("scan_caution", "ask", _case(Case("domain", "CAUTION", level=1))),
    Row("risk_class_r3", "ask", _case(Case("domain", risk_class="R3", level=1))),
    Row("approved_exact_hash", "allow", _case(Case("external", approved=True))),
    Row("evidence_sufficient", "allow", _case(CORE_OK)),
]
DENY_ROWS: Final = [row for row in REASON_ROWS if row.decision == "deny"]


@pytest.mark.parametrize("row", REASON_ROWS, ids=[row.reason for row in REASON_ROWS])
def test_a_row_of_the_table_produces_its_reason_and_decision(tmp_path: Path, row: Row) -> None:
    got = row.make(tmp_path).decide()
    assert (got.decision, got.reason) == (row.decision, row.reason)


def test_the_rows_cover_every_reason_of_the_gate_and_the_rule_order_lists_each_once() -> None:
    from yakiire.supplychain.gate import GATE_REASONS, GATE_RULE_ORDER

    assert {row.reason for row in REASON_ROWS} == set(GATE_REASONS)
    assert len(REASON_ROWS) == len(GATE_REASONS)
    assert tuple(GATE_RULE_ORDER) == RULE_ORDER


# --- the order of the rules ---------------------------------------------------------------------


@dataclasses.dataclass(frozen=True, slots=True)
class Pair:
    earlier: str
    later: str
    both: Setup
    later_only: Setup


PAIRS: Final = [
    Pair(
        "revoked",
        "tree_has_links",
        Setup(Case(revoked=True), links=True),
        Setup(links=True),
    ),
    Pair(
        "revoked",
        "scan_incomplete",
        Setup(Case(complete=False, revoked=True)),
        Setup(Case(complete=False)),
    ),
    Pair(
        "revoked",
        "tree_unhashable",
        Setup(missing_tree=True, name_revoked=True),
        Setup(missing_tree=True),
    ),
    Pair(
        "tree_unhashable",
        "scan_incomplete",
        Setup(Case(complete=False), missing_tree=True),
        Setup(Case(complete=False)),
    ),
    Pair(
        "tree_has_links",
        "input_mismatch",
        Setup(links=True, other_scan=True),
        Setup(other_scan=True),
    ),
    Pair(
        "input_mismatch",
        "scan_incomplete",
        Setup(Case(complete=False), other_scan=True),
        Setup(Case(complete=False)),
    ),
    Pair(
        "scan_incomplete",
        "scan_do_not_install",
        Setup(Case(recommendation="DO_NOT_INSTALL", complete=False)),
        Setup(Case(recommendation="DO_NOT_INSTALL")),
    ),
    Pair(
        "scan_incomplete",
        "revocation_feed_stale",
        Setup(Case("core", complete=False, level=2, feed_age_hours=LONG_FEED)),
        Setup(Case("core", level=2, feed_age_hours=LONG_FEED)),
    ),
    Pair(
        "scan_do_not_install",
        "revocation_feed_stale",
        Setup(Case("core", "DO_NOT_INSTALL", level=2, feed_age_hours=LONG_FEED)),
        Setup(Case("core", level=2, feed_age_hours=LONG_FEED)),
    ),
    Pair(
        "revocation_feed_stale",
        "provenance_shortfall",
        Setup(Case("core", level=1, feed_age_hours=LONG_FEED)),
        Setup(Case("core", level=1)),
    ),
    Pair(
        "provenance_shortfall",
        "scan_caution_at_reviewed_tier",
        Setup(Case("always-on", "CAUTION", level=2)),
        Setup(Case("always-on", "CAUTION", level=3)),
    ),
]


@pytest.mark.parametrize("pair", PAIRS, ids=[f"{pair.earlier}>{pair.later}" for pair in PAIRS])
def test_the_earlier_rule_wins_when_two_hold_and_the_later_one_shows_without_it(
    tmp_path: Path, pair: Pair
) -> None:
    together = make(tmp_path / "both", pair.both).decide()
    alone = make(tmp_path / "alone", pair.later_only).decide()
    assert (together.decision, together.reason) == ("deny", pair.earlier)
    assert (alone.decision, alone.reason) == ("deny", pair.later)


def test_an_incomplete_scan_that_is_also_do_not_install_is_incomplete(tmp_path: Path) -> None:
    case = Case("domain", "DO_NOT_INSTALL", complete=False, level=2)
    assert make(tmp_path, Setup(case)).decide().reason == "scan_incomplete"


def test_no_scan_at_all_is_an_incomplete_scan(tmp_path: Path) -> None:
    inputs = dataclasses.replace(make(tmp_path, Setup(CORE_OK)), scan=None)
    got = inputs.decide()
    assert (got.decision, got.reason) == ("deny", "scan_incomplete")
    assert got.observed["recommendation"] is None
    assert got.observed["is_complete"] is None


# --- the order of the rule 6 reasons ------------------------------------------------------------


def test_the_ask_reasons_come_in_the_order_of_rule_6(tmp_path: Path) -> None:
    external = Case("external", "CAUTION", True, "R3", 0)
    assert make(tmp_path / "a", Setup(external)).decide().reason == "external_source_tofu"
    domain_none = Case("domain", "CAUTION", True, "R3", 0)
    assert (
        make(tmp_path / "b", Setup(domain_none)).decide().reason
        == "provenance_shortfall_attestation_none"
    )
    domain_ok = Case("domain", "CAUTION", True, "R3", 1)
    assert make(tmp_path / "c", Setup(domain_ok)).decide().reason == "scan_caution"
    domain_r3 = Case("domain", level=1, risk_class="R3")
    assert make(tmp_path / "d", Setup(domain_r3)).decide().reason == "risk_class_r3"


def test_a_domain_level_between_zero_and_the_requirement_asks_provenance_shortfall(
    tmp_path: Path,
) -> None:
    inputs = make(tmp_path, Setup(Case("domain", "CAUTION", risk_class="R3", level=1)))
    raised = dataclasses.replace(inputs.policy, min_provenance=(("domain", 2),))
    got = dataclasses.replace(inputs, policy=raised).decide()
    assert (got.decision, got.reason) == ("ask", "provenance_shortfall")
    assert got.required["min_provenance"] == 2


def test_a_reviewed_tier_never_asks_even_for_a_risky_scan(tmp_path: Path) -> None:
    for tier in REVIEWED:
        case = Case(tier, "SAFE", risk_class="R3", level=3)
        assert make(tmp_path / tier, Setup(case)).decide().decision == "allow", tier


# --- approvals never override a deny ------------------------------------------------------------


@pytest.mark.parametrize(
    "row",
    [row for row in DENY_ROWS if row.reason != "ledger_tampered"],
    ids=[row.reason for row in DENY_ROWS if row.reason != "ledger_tampered"],
)
def test_an_approval_on_file_never_changes_a_deny_and_the_ledger_is_not_asked(
    tmp_path: Path, row: Row
) -> None:
    inputs = row.make(tmp_path)
    tree_hash = inputs.scan.target.folder_hash if inputs.scan is not None else None
    assert tree_hash is not None
    events = [FakeEvent(folder_hash=tree_hash, tier=inputs.candidate.tier)]
    inputs = dataclasses.replace(inputs, ledger=FakeLedger(events))
    got = inputs.decide()
    assert (got.decision, got.reason) == ("deny", row.reason)
    assert inputs.ledger.calls == []


def test_an_approval_for_the_exact_hash_and_tier_turns_each_ask_into_an_allow(
    tmp_path: Path,
) -> None:
    for row in REASON_ROWS:
        if row.decision != "ask":
            continue
        inputs = row.make(tmp_path / row.reason)
        tree_hash = inputs.scan.target.folder_hash if inputs.scan is not None else None
        assert tree_hash is not None
        events = [FakeEvent(folder_hash=tree_hash, tier=inputs.candidate.tier)]
        got = dataclasses.replace(inputs, ledger=FakeLedger(events)).decide()
        assert (got.decision, got.reason) == ("allow", "approved_exact_hash"), row.reason


# --- what the gate asks of the ledger, and what it believes of the answer -----------------------


def test_the_ledger_is_asked_once_for_the_tree_hash_and_the_exact_tier_when_the_outcome_is_an_ask(
    tmp_path: Path,
) -> None:
    tree = make_tree(tmp_path)
    inputs = build(Case("domain", risk_class="R3", level=1), tree)
    assert inputs.decide().reason == "risk_class_r3"
    assert inputs.ledger.calls == [(tree.sha256, "domain")]


@pytest.mark.parametrize(
    "row",
    [row for row in REASON_ROWS if row.decision == "allow" and row.reason != "approved_exact_hash"],
    ids=lambda row: row.reason,
)
def test_the_ledger_is_not_asked_when_nothing_needs_an_approval(tmp_path: Path, row: Row) -> None:
    inputs = row.make(tmp_path)
    inputs.decide()
    assert inputs.ledger.calls == []


def _wrong_events(tree_hash: str) -> dict[str, FakeEvent]:
    return {
        "another hash": FakeEvent(folder_hash="9" * 64, tier="external"),
        "no hash": FakeEvent(folder_hash=None, tier="external"),
        "another tier": FakeEvent(folder_hash=tree_hash, tier="domain"),
        "no tier": FakeEvent(folder_hash=tree_hash, tier=None),
        "another kind of event": FakeEvent(folder_hash=tree_hash, tier="external", event="install"),
        "a revoke event": FakeEvent(folder_hash=tree_hash, tier="external", event="revoke"),
    }


@pytest.mark.parametrize(
    "label",
    [
        "another hash",
        "no hash",
        "another tier",
        "no tier",
        "another kind of event",
        "a revoke event",
    ],
)
def test_an_event_that_is_not_an_approval_of_this_hash_and_tier_does_not_count(
    tmp_path: Path, label: str
) -> None:
    tree = make_tree(tmp_path)
    inputs = build(Case("external"), tree)
    wrong = _wrong_events(tree.sha256)[label]
    got = dataclasses.replace(inputs, ledger=FakeLedger([wrong])).decide()
    assert (got.decision, got.reason) == ("ask", "external_source_tofu"), label


def test_a_wrong_event_beside_a_right_one_does_not_hide_it(tmp_path: Path) -> None:
    tree = make_tree(tmp_path)
    inputs = build(Case("external"), tree)
    events = [
        *_wrong_events(tree.sha256).values(),
        FakeEvent(folder_hash=tree.sha256, tier="external"),
    ]
    got = dataclasses.replace(inputs, ledger=FakeLedger(events)).decide()
    assert (got.decision, got.reason) == ("allow", "approved_exact_hash")


def test_the_approvals_in_a_decision_are_the_number_of_distinct_actors(tmp_path: Path) -> None:
    tree = make_tree(tmp_path)
    inputs = build(Case("external"), tree)

    def events(*actors: str) -> FakeLedger:
        return FakeLedger(
            [FakeEvent(folder_hash=tree.sha256, tier="external", actor=a) for a in actors]
        )

    once = dataclasses.replace(inputs, ledger=events("alice", "alice")).decide()
    twice = dataclasses.replace(inputs, ledger=events("alice", "bob", "alice")).decide()
    none = inputs.decide()
    assert (once.observed["approvals"], twice.observed["approvals"]) == (1, 2)
    assert none.observed["approvals"] == 0
    assert once.required["approval"] == "exact_hash"


def test_a_ledger_that_does_not_verify_makes_the_ask_a_deny(tmp_path: Path) -> None:
    inputs = _ledger_tampered(tmp_path)
    got = inputs.decide()
    assert (got.decision, got.reason) == ("deny", "ledger_tampered")
    assert got.required["approval"] == "none"
    assert got.scanned_hash is not None
    assert inputs.ledger.calls != []


def test_a_forged_approval_is_not_believed_when_the_ledger_refuses_to_return_it(
    tmp_path: Path,
) -> None:
    tree = make_tree(tmp_path)
    inputs = build(Case("domain", risk_class="R3", level=1, approved=True), tree)
    tampered = FakeLedger(raises=LedgerTampered("ledger", "row 2 does not recompute"))
    got = dataclasses.replace(inputs, ledger=tampered).decide()
    assert got.decision != "allow"
    assert got.reason == "ledger_tampered"


def test_a_ledger_that_is_not_asked_cannot_deny_an_install_that_needs_no_approval(
    tmp_path: Path,
) -> None:
    inputs = make(tmp_path, Setup(CORE_OK))
    tampered = FakeLedger(raises=LedgerTampered("ledger", "x"))
    got = dataclasses.replace(inputs, ledger=tampered).decide()
    assert (got.decision, got.reason) == ("allow", "evidence_sufficient")


def test_any_other_ledger_error_reaches_the_caller(tmp_path: Path) -> None:
    inputs = make(tmp_path, Setup(Case("external")))
    broken = FakeLedger(raises=StoreError("sec_ledger", "cannot be read"))
    with pytest.raises(StoreError):
        dataclasses.replace(inputs, ledger=broken).decide()

"""S12 step 4: properties of the install gate over any input of the matrix (S12 5.6, D-S12-14).

What is pinned, for every case that hypothesis builds (four tiers, three results, complete or not,
four risk classes, four levels, approved or not, revoked or not, a feed age that is missing or any
number of hours, a revocation view or none):

- the gate agrees with the independent transliteration of the rules of 5.6 (`expected_by_5_6`);
- an approval never overrides a deny (G14): approving a case that is denied changes nothing, and the
  ledger is not asked;
- an `allow` at a reviewed tier never needs an approval: always-on and core never answer `ask`,
  never ask the ledger, and give the same answer approved or not;
- raising the tier never turns a deny into an allow: a deny at a looser tier is a deny at every
  stricter one (external to always-on, and every pair between);
- the decision depends only on its inputs: building the same case twice gives equal decisions;
- `scanned_hash` is always the folder hash of the tree as published, the one with `yakiire-evals/`
  in it, and never the hash of an installed copy (D-X-8);
- an approval counts only for the exact hash and the exact tier, and only an `approve` event: for
  any list of events the gate answers `approved_exact_hash` exactly when the answer was an ask and
  one event matches all three;
- a scan of another tree is never an allow.

The gate is imported inside the test bodies, so that each test fails on its own while it is absent.
"""

import dataclasses
from typing import Final

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from tests.supplychain.gate_support import (
    FEED_DENY_HOURS,
    FEED_WARN_HOURS,
    RISK_CLASSES,
    VERDICTS,
    Case,
    FakeEvent,
    FakeLedger,
    Tree,
    build,
    expected_by_5_6,
    make_scan,
    make_tree,
)
from yakiire.core.folderhash import folder_hash
from yakiire.supplychain.policy import TIERS, Tier

PUBLISHED: Final = {
    "SKILL.md": "---\nname: demo\ndescription: d\n---\nhello\n",
    "scripts/run.sh": "echo hi\n",
    "yakiire-evals/c1/case.yaml": "x\n",
}
INSTALLED: Final = {
    "SKILL.md": "---\nname: demo\ndescription: d\n---\nhello\n",
    "scripts/run.sh": "echo hi\n",
    "agents/openai.yaml": "policy:\n  allow_implicit_invocation: false\n",
}
REVIEWED: Final[tuple[Tier, ...]] = ("always-on", "core")
ALL_TESTS: Final = settings(max_examples=250, deadline=None)

_AGES = st.one_of(
    st.none(),
    st.sampled_from([0.0, FEED_WARN_HOURS, 24.5, FEED_DENY_HOURS, 168.5, 1000.0]),
    st.floats(min_value=-5.0, max_value=2000.0, allow_nan=False, allow_infinity=False),
)
CASES = st.builds(
    Case,
    tier=st.sampled_from(TIERS),
    recommendation=st.sampled_from(VERDICTS),
    complete=st.booleans(),
    risk_class=st.sampled_from(RISK_CLASSES),
    level=st.integers(min_value=0, max_value=3),
    approved=st.booleans(),
    revoked=st.booleans(),
    feed_age_hours=_AGES,
    view=st.booleans(),
)


@pytest.fixture(scope="module")
def tree(tmp_path_factory: pytest.TempPathFactory) -> Tree:
    return make_tree(tmp_path_factory.mktemp("published"), PUBLISHED)


@pytest.fixture(scope="module")
def installed_hash(tmp_path_factory: pytest.TempPathFactory) -> str:
    return folder_hash(make_tree(tmp_path_factory.mktemp("installed"), INSTALLED).path)


@ALL_TESTS
@given(case=CASES)
def test_the_gate_agrees_with_the_rules_of_5_6(tree: Tree, case: Case) -> None:
    got = build(case, tree).decide()
    assert (got.decision, got.reason) == expected_by_5_6(case)


@ALL_TESTS
@given(case=CASES)
def test_an_approval_never_overrides_a_revocation_or_a_deny(tree: Tree, case: Case) -> None:
    unapproved = build(dataclasses.replace(case, approved=False), tree).decide()
    inputs = build(dataclasses.replace(case, approved=True), tree)
    approved = inputs.decide()
    if unapproved.decision == "deny":
        assert approved == unapproved
        assert inputs.ledger.calls == []
    if case.revoked:
        assert approved.decision == "deny"
        assert approved.reason == "revoked"


@ALL_TESTS
@given(case=CASES, tier=st.sampled_from(REVIEWED))
def test_an_allow_at_a_reviewed_tier_never_needs_an_approval(
    tree: Tree, case: Case, tier: Tier
) -> None:
    reviewed = dataclasses.replace(case, tier=tier)
    inputs = build(dataclasses.replace(reviewed, approved=True), tree)
    got = inputs.decide()
    assert got.decision != "ask"
    assert got.reason != "approved_exact_hash"
    assert inputs.ledger.calls == []
    assert got == build(dataclasses.replace(reviewed, approved=False), tree).decide()


@ALL_TESTS
@given(case=CASES, first=st.sampled_from(TIERS), second=st.sampled_from(TIERS))
def test_raising_the_tier_never_turns_a_deny_into_an_allow(
    tree: Tree, case: Case, first: Tier, second: Tier
) -> None:
    looser, stricter = sorted((first, second), key=TIERS.index, reverse=True)
    low = build(dataclasses.replace(case, tier=looser), tree).decide()
    high = build(dataclasses.replace(case, tier=stricter), tree).decide()
    if low.decision == "deny":
        assert high.decision == "deny"


@ALL_TESTS
@given(case=CASES)
def test_the_same_inputs_give_the_same_decision(tree: Tree, case: Case) -> None:
    assert build(case, tree).decide() == build(case, tree).decide()


@ALL_TESTS
@given(case=CASES)
def test_the_scanned_hash_is_the_published_tree_and_never_the_installed_one(
    tree: Tree, installed_hash: str, case: Case
) -> None:
    got = build(case, tree).decide()
    assert got.scanned_hash == tree.sha256
    assert got.scanned_hash == folder_hash(tree.path)
    assert got.scanned_hash != installed_hash
    assert tree.sha256 != installed_hash


_EVENTS = st.lists(
    st.builds(
        FakeEvent,
        folder_hash=st.sampled_from(["HASH", "9" * 64, None]),
        tier=st.sampled_from([*TIERS, None]),
        event=st.sampled_from(["approve", "install", "revoke"]),
        actor=st.sampled_from(["alice", "bob"]),
    ),
    max_size=5,
)


@ALL_TESTS
@given(case=CASES, events=_EVENTS)
def test_an_approval_counts_only_for_the_exact_hash_tier_and_kind(
    tree: Tree, case: Case, events: list[FakeEvent]
) -> None:
    shown = [
        dataclasses.replace(
            each, folder_hash=tree.sha256 if each.folder_hash == "HASH" else each.folder_hash
        )
        for each in events
    ]
    inputs = dataclasses.replace(
        build(dataclasses.replace(case, approved=False), tree), ledger=FakeLedger(shown)
    )
    got = inputs.decide()
    matches = [
        each
        for each in shown
        if each.event == "approve" and each.folder_hash == tree.sha256 and each.tier == case.tier
    ]
    asked = expected_by_5_6(dataclasses.replace(case, approved=False))[0] == "ask"
    assert (got.reason == "approved_exact_hash") == (asked and bool(matches))
    if asked:
        assert got.observed["approvals"] == len({each.actor for each in matches})


@ALL_TESTS
@given(case=CASES, other=st.text("0123456789abcdef", min_size=64, max_size=64))
def test_a_scan_of_another_tree_is_never_an_allow(tree: Tree, case: Case, other: str) -> None:
    assume(other != tree.sha256)
    inputs = build(case, tree)
    scan = make_scan(
        other,
        recommendation=case.recommendation,
        complete=case.complete,
        risk_class=case.risk_class,
    )
    got = dataclasses.replace(inputs, scan=scan).decide()
    assert got.decision == "deny"
    assert got.reason in {"revoked", "input_mismatch"}


@ALL_TESTS
@given(
    age=st.floats(min_value=-10.0, max_value=1000.0, allow_nan=False),
    tier=st.sampled_from(REVIEWED),
)
def test_a_reviewed_tier_is_denied_for_a_feed_exactly_when_it_is_older_than_168_hours(
    tree: Tree, age: float, tier: Tier
) -> None:
    got = build(Case(tier, level=3, feed_age_hours=age), tree).decide()
    assert (got.reason == "revocation_feed_stale") == (age > FEED_DENY_HOURS)


def test_the_tree_fixture_is_not_changed_by_any_of_this(tree: Tree) -> None:
    assert folder_hash(tree.path) == tree.sha256

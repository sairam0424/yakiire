"""Acceptance leg AT-S03-31/checks of the sync lane (W10-U11b, plan step 19).

AT-S03-31 legs d, e, f and h: the per-experiment checks and the candidate gate of the experiment
feed (S03 5.8a) over the T28 feed, with the S12 matrix double standing in for the install gate.
(d) a candidate tree whose `SKILL.md` body is `candidate!` gives the note
`01JEXP:candidate_hash_mismatch` and the user stays on control; (e) a release whose `slugify`
hash is not `control_hash` gives `01JEXP:control_stale`; (f) a skill the catalog does not know
gives `01JEXP:unknown_skill`; (h) the unsigned feed (provenance level 1, scan SAFE, risk R1) is
denied for tier `core` (S12 row G5, `provenance_shortfall`, note `01JEXP:candidate_gate_deny`)
and allowed for tier `domain` (row G6), and the tier the gate judges is the CAPPED tier, never
the declared one.

The legs reuse the builders of the feed tests (`sync_feed_kit`, `sync_gate_double`): there is one
copy of the feed logic and one statement of rows G5 and G6 in the tests of this lane. The legs
a, b, c and g of the same row belong to the pure lane (`core.arms`) and are not repeated here.

AT-S03-32 (the end to end sync with a real updater) is NOT in this module: the gate scans the
release tree of the catalog and wave 2 adds no gate step for a candidate tree, so `gate_plan`
refuses a candidate update with `plan_gate_mismatch`. The owner deferred the part
(`acceptance/deferred.py`), so it has no test and no PENDING row.

Mutants this module is written against (each turns a named test red): the control check is
ignored; the hash check is ignored; the unknown-skill check is dropped; the raw declared tier is
gated instead of the capped tier; the provenance floor is removed, so the gate is asked about
`core`; the feed is applied before the gate; a failing check ignores the whole feed instead of
one experiment; the raw `user_ref` reaches a report.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures, pure_arms
from tests.install.support.sync_feed_kit import (
    PREFIX,
    SHA,
    SKILL,
    build_world,
    call_feed,
    exp_entry,
    feed_bytes,
    make_catalog,
)
from tests.install.support.sync_gate_double import S12MatrixGate
from yakiire.install.gate import CandidateLike, GateOutcome
from yakiire.install.sync.feed import FEED_PROVENANCE_LEVEL, ArmReport, FeedCandidate

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

EXP: Final = pure_arms.EXP_ID
ZERO_HASH: Final = "0" * 64
USER, USER_ARM, USER_BUCKET, USER_SUBJECT = pure_arms.T28_USERS[0]


class SpyGate:
    """The S12 matrix double, with each candidate and each answer kept for the test to read."""

    def __init__(self, risk: str = "R1") -> None:
        self._inner = S12MatrixGate(risk=risk)
        self.asked: list[CandidateLike] = []
        self.answers: list[GateOutcome] = []

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        answer = self._inner.decide(candidate)
        self.asked.append(candidate)
        self.answers.append(answer)
        return answer


def note(slug: str) -> tuple[str, ...]:
    return (f"{EXP}:{slug}",)


def feed_candidate(tier: str, tree: Path, level: int = FEED_PROVENANCE_LEVEL) -> FeedCandidate:
    return FeedCandidate(
        "skill", SKILL, "acme", tier, tree, "1.0.0", level, "experiments.json", SHA
    )


def test_at_s03_31_checks_the_fixture_trees_have_the_hashes_of_the_t28_feed(
    tmp_path: Path,
) -> None:
    fixture = build_world(tmp_path)

    assert (fixture.control_hash, fixture.candidate_hash) == (
        pure_arms.CONTROL,
        pure_arms.CANDIDATE,
    )


def test_at_s03_31_checks_d_a_changed_candidate_body_is_a_hash_mismatch(tmp_path: Path) -> None:
    changed = build_world(tmp_path)
    gate = SpyGate()

    outcome = call_feed(changed, feed_bytes(changed), body="candidate!", gate=gate)

    assert outcome.accepted and outcome.serial == pure_arms.SERIAL
    assert outcome.notes == note("candidate_hash_mismatch")
    assert outcome.decisions == {} and outcome.reports == ()
    assert gate.asked == []


def test_at_s03_31_checks_e_a_release_that_is_not_the_control_hash_is_stale(tmp_path: Path) -> None:
    stale = build_world(tmp_path)
    raw = feed_bytes(stale, experiments=[exp_entry(stale, control_hash=PREFIX + ZERO_HASH)])
    gate = SpyGate()

    outcome = call_feed(stale, raw, gate=gate)

    assert outcome.accepted and outcome.serial == pure_arms.SERIAL
    assert outcome.notes == note("control_stale")
    assert outcome.decisions == {} and outcome.reports == ()
    assert gate.asked == []


def test_at_s03_31_checks_f_a_skill_the_catalog_does_not_know_is_ignored(tmp_path: Path) -> None:
    other = build_world(tmp_path, skills=("other",))
    gate = SpyGate()

    outcome = call_feed(other, feed_bytes(other), gate=gate)

    assert outcome.accepted and outcome.serial == pure_arms.SERIAL
    assert outcome.notes == note("unknown_skill")
    assert outcome.decisions == {} and outcome.reports == ()
    assert gate.asked == []


def test_at_s03_31_checks_h_a_core_candidate_of_an_unsigned_feed_is_denied(tmp_path: Path) -> None:
    core = build_world(tmp_path, tier="core")
    gate = SpyGate()

    outcome = call_feed(core, feed_bytes(core), gate=gate)

    assert outcome.accepted and outcome.notes == note("candidate_gate_deny")
    assert outcome.decisions == {} and outcome.reports == ()
    # the spec floor of 5.8a comes first: an unsigned feed never reaches `core`, the gate is
    # not even asked, and the double would have said row G5 if it had been
    assert gate.asked == []
    denied = S12MatrixGate().decide(feed_candidate("core", tmp_path))
    assert (denied.decision, denied.reason) == ("deny", "provenance_shortfall")


def test_at_s03_31_checks_h_a_domain_candidate_of_an_unsigned_feed_is_planned(
    tmp_path: Path,
) -> None:
    domain = build_world(tmp_path)
    gate = SpyGate()

    outcome = call_feed(domain, feed_bytes(domain), gate=gate)

    assert outcome.accepted and outcome.notes == ()
    assert [(a.decision, a.reason) for a in gate.answers] == [("allow", "G6")]
    (asked,) = gate.asked
    assert isinstance(asked, FeedCandidate)
    assert (asked.tier, asked.provenance_level, asked.subject, asked.commit) == (
        "domain",
        FEED_PROVENANCE_LEVEL,
        "experiments.json",
        SHA,
    )
    assert outcome.decisions[SKILL].arm == USER_ARM
    assert outcome.reports == (ArmReport(EXP, SKILL, USER_ARM, USER_BUCKET, 0, USER_SUBJECT),)
    assert USER not in repr(outcome)


def test_at_s03_31_checks_h_a_plugin_that_declares_core_but_is_capped_to_domain_gets_row_g6(
    tmp_path: Path,
) -> None:
    declared_core = build_world(tmp_path, tier="core")
    gate = SpyGate()

    outcome = call_feed(declared_core, feed_bytes(declared_core), gate=gate, cap="domain")

    assert outcome.notes == () and outcome.decisions[SKILL].arm == USER_ARM
    assert [c.tier for c in gate.asked] == ["domain"]
    assert [(a.decision, a.reason) for a in gate.answers] == [("allow", "G6")]


def test_at_s03_31_checks_h_a_capped_tier_of_core_is_judged_as_core_whatever_was_declared(
    tmp_path: Path,
) -> None:
    declared_domain = build_world(tmp_path)
    capped_core = make_catalog(declared_domain.release_dir, (SKILL,), "core")
    gate = SpyGate()

    raw = feed_bytes(declared_domain)

    outcome = call_feed(declared_domain, raw, gate=gate, catalog=capped_core)

    assert outcome.notes == note("candidate_gate_deny") and outcome.decisions == {}
    assert gate.asked == []

"""The per-experiment checks and the gate of the experiment feed (S03 5.8a, AT-S03-31 e to h).

Mutants this module is written against (each turns a named test red): apply the feed before the
gate; ignore `control_stale`; join `trees/<exp_id>/<path>` without `is_within`; treat `ask` as
allow; gate the RAW declared tier instead of the capped tier; remove the provenance floor, so an
allow-all gate admits `core`; run the checks in another order.
"""

import os
from pathlib import Path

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
from tests.install.support.sync_gate_double import FixedGate, S12MatrixGate
from yakiire.core.arms import FeedExperiment
from yakiire.install.gate import CandidateLike, Decision, GateCandidate, GateOutcome
from yakiire.install.sync.feed import FEED_PROVENANCE_LEVEL, FeedCandidate, tree_of
from yakiire.install.sync.release import sidecar_rel

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

EXP = pure_arms.EXP_ID
ZERO_HASH = "0" * 64


def note(slug: str, exp_id: str = EXP) -> tuple[str, ...]:
    return (f"{exp_id}:{slug}",)


class _RaisingGate:
    def decide(self, candidate: CandidateLike) -> GateOutcome:
        raise OSError("the scanner is gone")


def test_a_skill_unknown_to_the_catalog_is_ignored_with_a_note(tmp_path: Path) -> None:
    other = build_world(tmp_path, skills=("other",))

    outcome = call_feed(other, feed_bytes(other))

    assert outcome.accepted and outcome.decisions == {} and outcome.notes == note("unknown_skill")


def test_a_stale_control_hash_ignores_the_experiment(tmp_path: Path) -> None:
    stale = build_world(tmp_path)
    raw = feed_bytes(stale, experiments=[exp_entry(stale, control_hash=PREFIX + ZERO_HASH)])

    outcome = call_feed(stale, raw)

    assert outcome.accepted and outcome.decisions == {} and outcome.notes == note("control_stale")


def test_a_changed_candidate_tree_is_a_hash_mismatch_and_the_user_stays_on_control(
    tmp_path: Path,
) -> None:
    changed = build_world(tmp_path)

    outcome = call_feed(changed, feed_bytes(changed), body="candidate!")

    assert outcome.accepted and outcome.decisions == {}
    assert outcome.notes == note("candidate_hash_mismatch")


def test_the_checks_also_run_for_a_user_who_is_on_control(tmp_path: Path) -> None:
    changed = build_world(tmp_path)

    outcome = call_feed(changed, feed_bytes(changed), body="candidate!", user_ref="user-2")

    assert outcome.notes == note("candidate_hash_mismatch")


def test_a_candidate_tree_that_cannot_be_hashed_is_a_hash_mismatch(tmp_path: Path) -> None:
    broken = build_world(tmp_path)

    def failing(path: Path) -> str:
        raise OSError("cannot read the tree")

    outcome = call_feed(broken, feed_bytes(broken), hasher=failing)

    assert outcome.decisions == {} and outcome.notes == note("candidate_hash_mismatch")


def test_the_unknown_skill_check_comes_before_the_control_check(tmp_path: Path) -> None:
    other = build_world(tmp_path, skills=("other",))
    raw = feed_bytes(other, experiments=[exp_entry(other, control_hash=PREFIX + ZERO_HASH)])

    assert call_feed(other, raw).notes == note("unknown_skill")


def test_the_control_check_comes_before_the_hash_the_revocation_and_the_gate(
    tmp_path: Path,
) -> None:
    stale = build_world(tmp_path)
    raw = feed_bytes(stale, experiments=[exp_entry(stale, control_hash=PREFIX + ZERO_HASH)])
    asked: list[str] = []
    gate = FixedGate("deny")

    outcome = call_feed(
        stale,
        raw,
        body="candidate!",
        gate=gate,
        revoked=lambda candidate, digest: asked.append(digest),
    )

    assert outcome.notes == note("control_stale") and asked == [] and gate.seen == []


def test_the_hash_check_comes_before_the_revocation_and_the_gate(tmp_path: Path) -> None:
    changed = build_world(tmp_path)
    asked: list[str] = []
    gate = FixedGate("deny")

    def listed(candidate: CandidateLike, digest: str) -> str | None:
        asked.append(digest)
        return "listed"

    outcome = call_feed(changed, feed_bytes(changed), body="candidate!", gate=gate, revoked=listed)

    assert outcome.notes == note("candidate_hash_mismatch") and asked == [] and gate.seen == []


def test_a_revoked_candidate_is_ignored_before_the_floor_and_the_gate(tmp_path: Path) -> None:
    high = build_world(tmp_path, tier="core")
    seen: list[tuple[CandidateLike, str]] = []
    gate = FixedGate("allow")

    def revoked(candidate: CandidateLike, digest: str) -> str | None:
        seen.append((candidate, digest))
        return "listed"

    outcome = call_feed(high, feed_bytes(high), gate=gate, revoked=revoked)

    assert outcome.decisions == {} and outcome.notes == note("candidate_revoked")
    assert [digest for _, digest in seen] == [high.candidate_hash] and gate.seen == []


def test_a_candidate_the_hook_does_not_list_goes_on_to_the_gate(tmp_path: Path) -> None:
    clean = build_world(tmp_path)
    gate = FixedGate("allow")

    outcome = call_feed(clean, feed_bytes(clean), gate=gate, revoked=lambda c, d: None)

    assert outcome.decisions[SKILL].arm == "candidate" and len(gate.seen) == 1


@pytest.mark.parametrize(
    ("decision", "reason", "slug"),
    [
        ("deny", "do_not_install", "candidate_gate_deny"),
        ("ask", "no_scan_requires_approval", "candidate_gate_ask"),
        ("deny", "revoked", "candidate_revoked"),
    ],
)
def test_a_gate_that_denies_or_asks_leaves_the_user_on_control(
    tmp_path: Path, decision: Decision, reason: str, slug: str
) -> None:
    gated = build_world(tmp_path)
    gate = FixedGate(decision=decision, reason=reason)

    outcome = call_feed(gated, feed_bytes(gated), gate=gate)

    assert outcome.accepted and outcome.decisions == {} and outcome.reports == ()
    assert outcome.notes == note(slug) and len(gate.seen) == 1


def test_a_gate_that_fails_is_a_deny_and_never_raises(tmp_path: Path) -> None:
    gated = build_world(tmp_path)

    outcome = call_feed(gated, feed_bytes(gated), gate=_RaisingGate())

    assert outcome.decisions == {} and outcome.notes == note("candidate_gate_deny")


@pytest.mark.parametrize("tier", ["core", "always-on", None, "gold"])
def test_an_unsigned_feed_never_reaches_a_high_or_unknown_tier_whatever_the_gate_says(
    tmp_path: Path, tier: str | None
) -> None:
    high = build_world(tmp_path, tier=tier)
    gate = FixedGate("allow")

    outcome = call_feed(high, feed_bytes(high), gate=gate)

    assert outcome.accepted and outcome.decisions == {} and outcome.reports == ()
    assert outcome.notes == note("candidate_gate_deny") and gate.seen == []


@pytest.mark.parametrize("tier", ["domain", "external"])
def test_an_unsigned_feed_reaches_the_tiers_below_core(tmp_path: Path, tier: str) -> None:
    low = build_world(tmp_path, tier=tier)
    gate = FixedGate("allow")

    outcome = call_feed(low, feed_bytes(low), gate=gate)

    assert outcome.notes == () and outcome.decisions[SKILL].arm == "candidate"
    assert [c.tier for c in gate.seen] == [tier]


def test_the_gate_candidate_carries_the_capped_tier_the_provenance_and_the_commit(
    tmp_path: Path,
) -> None:
    domain = build_world(tmp_path)
    gate = S12MatrixGate()

    call_feed(domain, feed_bytes(domain), gate=gate)

    (candidate,) = gate.seen
    assert isinstance(candidate, FeedCandidate)
    assert (candidate.kind, candidate.name, candidate.origin) == ("skill", SKILL, "acme")
    assert (candidate.tier, candidate.version) == ("domain", "1.0.0")
    assert candidate.provenance_level == FEED_PROVENANCE_LEVEL == 1
    assert (candidate.subject, candidate.commit) == ("experiments.json", SHA)
    expected = os.path.realpath(
        domain.kit.layout.experiments("acme") / SHA[:12] / "trees" / EXP / SKILL
    )
    assert os.path.realpath(candidate.tree) == expected


def test_row_g6_allows_a_domain_candidate_of_an_unsigned_feed(tmp_path: Path) -> None:
    domain = build_world(tmp_path)

    outcome = call_feed(domain, feed_bytes(domain), gate=S12MatrixGate())

    assert outcome.notes == () and outcome.decisions[SKILL].arm == "candidate"


def test_row_g5_denies_a_core_candidate_of_an_unsigned_feed(tmp_path: Path) -> None:
    core = build_world(tmp_path, tier="core")

    outcome = call_feed(core, feed_bytes(core), gate=S12MatrixGate())

    assert outcome.decisions == {} and outcome.notes == note("candidate_gate_deny")


def candidate_for(tier: str, tree: Path, level: int | None) -> CandidateLike:
    base = GateCandidate("skill", SKILL, "acme", tier, tree, "1.0.0")
    if level is None:
        return base
    return FeedCandidate(
        base.kind, base.name, base.origin, tier, tree, base.version, level, "experiments.json", SHA
    )


def test_the_double_states_rows_g5_and_g6(tmp_path: Path) -> None:
    gate = S12MatrixGate()

    core = gate.decide(candidate_for("core", tmp_path, 1))
    signed = gate.decide(candidate_for("core", tmp_path, 2))
    domain = gate.decide(candidate_for("domain", tmp_path, 1))
    risky = S12MatrixGate(risk="R3").decide(candidate_for("domain", tmp_path, 1))

    assert (core.decision, core.reason) == ("deny", "provenance_shortfall")
    assert (signed.decision, domain.decision) == ("allow", "allow")
    assert risky.decision == "deny"


def test_the_double_denies_a_candidate_that_has_no_provenance_level(tmp_path: Path) -> None:
    outcome = S12MatrixGate().decide(candidate_for("domain", tmp_path, None))

    assert (outcome.decision, outcome.reason) == ("deny", "provenance_missing")


def test_a_plugin_that_declares_core_but_is_capped_to_domain_gets_row_g6(tmp_path: Path) -> None:
    declared_core = build_world(tmp_path, tier="core")
    gate = S12MatrixGate()

    outcome = call_feed(declared_core, feed_bytes(declared_core), gate=gate, cap="domain")

    assert outcome.notes == () and outcome.decisions[SKILL].arm == "candidate"
    assert [c.tier for c in gate.seen] == ["domain"]


def test_the_raw_declared_tier_is_not_what_the_gate_judges(tmp_path: Path) -> None:
    declared_core = build_world(tmp_path, tier="core")

    outcome = call_feed(
        declared_core, feed_bytes(declared_core), gate=FixedGate(), catalog=declared_core.catalog
    )

    assert outcome.decisions == {} and outcome.notes == note("candidate_gate_deny")


def test_a_capped_catalog_that_says_core_is_judged_as_core_whatever_was_declared(
    tmp_path: Path,
) -> None:
    declared_domain = build_world(tmp_path)
    capped_core = make_catalog(declared_domain.release_dir, (SKILL,), "core")

    outcome = call_feed(
        declared_domain, feed_bytes(declared_domain), gate=S12MatrixGate(), catalog=capped_core
    )

    assert outcome.decisions == {} and outcome.notes == note("candidate_gate_deny")


def test_only_the_failing_experiment_is_ignored(tmp_path: Path) -> None:
    two = build_world(tmp_path, skills=(SKILL, "pr-review"))
    raw = feed_bytes(two, experiments=[exp_entry(two), pure_arms.pr_entry()])

    outcome = call_feed(two, raw, wanted=(SKILL, "pr-review"))

    assert set(outcome.decisions) == {SKILL}
    assert outcome.notes == note("candidate_hash_mismatch", pure_arms.PR_EXP_ID)
    assert outcome.accepted and outcome.serial == 7


def hand_entry(path: str, exp_id: str = EXP) -> FeedExperiment:
    return FeedExperiment(exp_id, SKILL, "ab", "running", 0, 5000, ZERO_HASH, ZERO_HASH, path)


def test_the_candidate_tree_is_joined_below_the_trees_folder(tmp_path: Path) -> None:
    folder = tmp_path / "x"

    tree = tree_of(folder, hand_entry(f"trees/{EXP}/{SKILL}"))

    assert tree == Path(os.path.realpath(folder)) / "trees" / EXP / SKILL


@pytest.mark.parametrize(
    "path",
    [
        "trees/../../etc",
        "/etc/passwd",
        "trees",
        "",
        "trees//x",
        "trees/./x",
        "trees\\x",
        "elsewhere/slugify",
        "trees/x\x00y",
    ],
)
def test_a_path_that_leaves_the_trees_folder_has_no_tree(tmp_path: Path, path: str) -> None:
    assert tree_of(tmp_path / "x", hand_entry(path)) is None


def test_an_exp_id_that_is_not_a_plain_name_has_no_tree(tmp_path: Path) -> None:
    assert tree_of(tmp_path / "x", hand_entry("trees/a/b", exp_id="../a")) is None


def test_a_link_inside_trees_that_leads_out_has_no_tree(tmp_path: Path) -> None:
    folder = tmp_path / "x"
    (folder / "trees").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, folder / "trees" / "link")

    assert tree_of(folder, hand_entry("trees/link/slugify")) is None


def test_a_tree_that_is_a_link_out_of_trees_is_neither_hashed_nor_gated(tmp_path: Path) -> None:
    linked = build_world(tmp_path)
    folder = linked.kit.layout.experiments(linked.kit.name) / SHA[:12]
    (folder / ".yakiire").mkdir(parents=True)
    (folder / ".yakiire" / "experiments.json").write_bytes(feed_bytes(linked))
    (folder / "trees").mkdir()
    # the tree behind the link has the right hash: only the containment check can refuse it
    os.symlink(linked.kit.base / "candidate", folder / "trees" / EXP)
    # a planted folder is reused only with the sidecar of its commit (a folder without one is
    # rebuilt from the archive), so the sidecar is recorded the way an earlier sync leaves it
    linked.kit.jail.write_file(
        sidecar_rel(linked.kit.name, SHA, folder="experiments"), SHA.encode(), 0o600
    )
    gate = FixedGate()

    outcome = call_feed(linked, feed_bytes(linked), gate=gate)

    assert outcome.decisions == {} and outcome.notes == note("candidate_hash_mismatch")
    assert gate.seen == []

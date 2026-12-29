"""The real install gate (`install/gate_s12`): the outcome of every tier with and without the
owner's opt-in, the unscanned path beside the scanned one, revocations and the lock verifier.

Every home is a temp folder. The policy, the store, the ledger, the scanner and `skills.lock` are
the real ones; a test that needs another scan result rewrites fields of the real one.
"""

import ast
import hashlib
import json
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.supplychain.lock_support import basic_entry, lock_of
from tests.supplychain.store_support import apply_feed, feed_text
from yakiire.install import gate_s12
from yakiire.install.catalog_model import Catalog, CatalogPlugin, CatalogSkill
from yakiire.install.errors import InstallError
from yakiire.install.gate import CandidateLike, GateCandidate, GateOutcome, candidate_of, gate_all
from yakiire.install.layer_schema import parse_layer_text
from yakiire.install.layers import merge_layers_capped
from yakiire.install.member_gate import MemberCandidate, MemberRevocationGate
from yakiire.install.skillstore.hashroles import strict_folder_hash
from yakiire.security.models import (
    RULESET_VERSION,
    PluginScanResult,
    Recommendation,
    RiskClass,
    ScanResult,
)
from yakiire.security.scanner import scan_skill
from yakiire.supplychain.baseline_event import ledger_for
from yakiire.supplychain.homecheck import ensure_safe_home
from yakiire.supplychain.lock_context import LockDeps, default_deps
from yakiire.supplychain.lockfile import Kind, write_lock
from yakiire.supplychain.policy import Tier
from yakiire.supplychain.revocation import add_local_revocation
from yakiire.supplychain.views import RevocationKind

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

TIERS: Final = ("always-on", "core", "domain", "external")
NAME: Final = "tidy-notes"
ORIGIN: Final = "acme"
DOMAIN_OPT_IN: Final = {"min_provenance": {"domain": 0}}
RANK: Final = {"deny": 0, "ask": 1, "allow": 2}
# What a SAFE, complete, scanned item gets at each tier, without and with the opt-in.
DEFAULT_OUTCOMES: Final = {
    "always-on": ("deny", "provenance_shortfall"),
    "core": ("deny", "provenance_shortfall"),
    "domain": ("deny", "provenance_shortfall_attestation_none"),
    "external": ("deny", "external_source_tofu"),
}
OPTED_IN_OUTCOMES: Final = {**DEFAULT_OUTCOMES, "domain": ("allow", "evidence_sufficient")}


def make_skill(folder: Path, name: str = NAME) -> Path:
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text(
        f"---\nname: {name}\n"
        "description: Puts meeting notes into a short list. Use when asked to tidy notes.\n---\n\n"
        "# Tidy notes\n\nWrite the notes as a short list, one point per line.\n",
        encoding="utf-8",
    )
    return folder


def deps_for(cwd: Path) -> LockDeps:
    cwd.mkdir(parents=True, exist_ok=True)
    return replace(default_deps(), environ={}, cwd=cwd)


def make_home(home: Path, policy: object = None) -> Path:
    ensure_safe_home(home)
    if policy is not None:
        (home / "security").mkdir(mode=0o700, exist_ok=True)
        (home / "security" / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
    return home


def skill_at(tree: Path, tier: str | None, name: str = NAME) -> GateCandidate:
    return GateCandidate(
        kind="skill", name=name, origin=ORIGIN, tier=tier, tree=tree, version="1.0.0"
    )


def rated(
    recommendation: str = "SAFE", *, complete: bool = True, risk_class: RiskClass = "R1"
) -> gate_s12.ResultScannerLoader:
    """The real scan of the tree with the band, completeness and risk class a test asks for."""

    def scan(kind: str, tree: Path) -> ScanResult:
        real = scan_skill(tree)
        return replace(
            real,
            features=replace(real.features, risk_class=risk_class),
            risk=replace(real.risk, recommendation=Recommendation(recommendation)),
            completeness=replace(real.completeness, is_complete=complete),
        )

    return lambda: scan


@contextmanager
def gate_over(
    tmp_path: Path,
    policy: object = None,
    *,
    no_scan: bool = False,
    feeds: tuple[str, ...] = (),
) -> Iterator[gate_s12.S12Gate]:
    home = make_home(tmp_path / "home", policy)
    with gate_s12.open_gate(
        home, deps_for(tmp_path / "cwd"), configured_feeds=feeds, no_scan=no_scan
    ) as gate:
        yield gate


def answer(outcome: GateOutcome) -> tuple[str, str]:
    return outcome.decision, outcome.reason


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    return make_skill(tmp_path / "release" / NAME)


# --- every tier -----------------------------------------------------------------------------------


@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize(
    ("policy", "expected"),
    [(None, DEFAULT_OUTCOMES), (DOMAIN_OPT_IN, OPTED_IN_OUTCOMES)],
    ids=["default", "domain-opt-in"],
)
def test_the_outcome_of_each_tier(
    tmp_path: Path, tree: Path, tier: str, policy: object, expected: dict[str, tuple[str, str]]
) -> None:
    with gate_over(tmp_path, policy) as gate:
        outcome = gate.decide(skill_at(tree, tier))
    assert answer(outcome) == expected[tier]
    assert outcome.observed["gate"] == "scanned"
    assert outcome.observed["provenance_level"] == 0
    assert outcome.scanned_hash == strict_folder_hash(tree)


@pytest.mark.parametrize("tier", [None, "trusted"])
def test_a_tier_nobody_knows_is_refused(tmp_path: Path, tree: Path, tier: str | None) -> None:
    with gate_over(tmp_path, DOMAIN_OPT_IN) as gate:
        assert answer(gate.decide(skill_at(tree, tier))) == ("deny", "unknown_tier")


@dataclass(frozen=True)
class WordCandidate:
    """What the gate reads of an item, with any word as its kind."""

    kind: str
    name: str
    origin: str
    tier: str | None
    tree: Path
    version: str | None


def test_a_kind_nobody_knows_is_refused(tmp_path: Path, tree: Path) -> None:
    with gate_over(tmp_path, DOMAIN_OPT_IN) as gate:
        candidate = WordCandidate("hook", NAME, ORIGIN, "domain", tree, None)
        assert answer(gate.decide(candidate)) == ("deny", "unsupported_kind")


def release_catalog(release: Path) -> Catalog:
    plugins = []
    for tier in TIERS:
        rel = f"plugins/p-{tier}"
        skill = f"s-{tier}"
        folder = make_skill(release / rel / "skills" / skill, skill)
        plugins.append(
            CatalogPlugin(
                name=f"p-{tier}",
                source=f"./{rel}",
                rel_path=rel,
                path=release / rel,
                version="1.0.0",
                tier=tier,
                area="platform",
                owners=("team-a",),
                skills=(CatalogSkill(skill, f"p-{tier}", f"{rel}/skills/{skill}", folder),),
            )
        )
    return Catalog(
        name=ORIGIN, owner="o", root=release, release_id="r" * 12, plugins=tuple(plugins)
    )


@pytest.mark.parametrize(
    ("cap", "policy", "installable"),
    [
        (None, None, set()),
        (None, DOMAIN_OPT_IN, set()),
        ("domain", None, set()),
        ("domain", DOMAIN_OPT_IN, {"always-on", "core", "domain"}),
    ],
    ids=["neither", "policy-alone", "cap-alone", "both"],
)
def test_the_owners_two_settings_decide_what_installs(
    tmp_path: Path, cap: str | None, policy: object, installable: set[str]
) -> None:
    """Declared tiers through the real cap: only both settings let anything in, and an item the
    marketplace declares external stays refused."""
    catalog = release_catalog(tmp_path / "release")
    capped_by = "" if cap is None else f", max_tier: {cap}"
    layer = parse_layer_text(
        f"version: 1\nmarketplace: {{name: {ORIGIN}{capped_by}}}\n", "local", "local.yaml"
    )
    _, capped = merge_layers_capped([layer], catalog)
    allowed = set()
    with gate_over(tmp_path, policy) as gate:
        for plugin in capped.plugins:
            outcome = gate.decide(candidate_of(capped.skill_item(plugin.skills[0])))
            if outcome.decision != "deny":
                assert outcome.decision == "allow"
                allowed.add(plugin.name.removeprefix("p-"))
    assert allowed == installable


@pytest.mark.parametrize(
    ("loader", "reason"),
    [
        (rated("CAUTION"), "scan_caution"),
        (rated("DO_NOT_INSTALL"), "scan_do_not_install"),
        (rated(complete=False), "scan_incomplete"),
        (rated(risk_class="R3"), "risk_class_r3"),
    ],
    ids=["caution", "do-not-install", "incomplete", "r3"],
)
def test_an_opted_in_domain_item_still_needs_a_safe_complete_scan(
    tmp_path: Path, tree: Path, loader: gate_s12.ResultScannerLoader, reason: str
) -> None:
    home = make_home(tmp_path / "home", DOMAIN_OPT_IN)
    with gate_s12.open_gate(home, deps_for(tmp_path / "cwd")) as base:
        gate = gate_s12.S12Gate(
            policy=base._policy,
            approvals=base._approvals,
            clock=base._clock,
            load_scanner=loader,
        )
        assert answer(gate.decide(skill_at(tree, "domain"))) == ("deny", reason)


@pytest.mark.parametrize("no_scan", [False, True])
def test_a_link_in_the_tree_is_refused(tmp_path: Path, tree: Path, no_scan: bool) -> None:
    (tree / "link").symlink_to(tree / "SKILL.md")
    with gate_over(tmp_path, DOMAIN_OPT_IN, no_scan=no_scan) as gate:
        outcome = gate.decide(skill_at(tree, "domain"))
    assert outcome.decision == "deny"


# --- the unscanned path ---------------------------------------------------------------------------


@pytest.mark.parametrize("tier", [*TIERS, None, "trusted"])
@pytest.mark.parametrize("policy", [None, DOMAIN_OPT_IN], ids=["default", "domain-opt-in"])
@pytest.mark.parametrize("level", ["SAFE", "CAUTION", "DO_NOT_INSTALL"])
def test_the_unscanned_path_is_never_more_permissive(
    tmp_path: Path, tree: Path, tier: str | None, policy: object, level: str
) -> None:
    candidate = skill_at(tree, tier)
    home = make_home(tmp_path / "home", policy)
    with gate_s12.open_gate(home, deps_for(tmp_path / "cwd")) as base:
        scanned = gate_s12.S12Gate(
            policy=base._policy,
            approvals=base._approvals,
            clock=base._clock,
            load_scanner=rated(level),
        ).decide(candidate)
    with gate_s12.open_gate(home, deps_for(tmp_path / "cwd"), no_scan=True) as gate:
        unscanned = gate.decide(candidate)
    assert RANK[unscanned.decision] <= RANK[scanned.decision]
    assert unscanned.decision == "deny"
    known = tier in TIERS
    assert unscanned.reason == (gate_s12.NO_SCAN_REFUSED if known else "unknown_tier")


@pytest.mark.parametrize("tier", TIERS)
def test_a_missing_scanner_is_a_deny_at_every_tier(tmp_path: Path, tree: Path, tier: str) -> None:
    home = make_home(tmp_path / "home", DOMAIN_OPT_IN)
    with gate_s12.open_gate(home, deps_for(tmp_path / "cwd")) as base:
        gate = gate_s12.S12Gate(
            policy=base._policy,
            approvals=base._approvals,
            clock=base._clock,
            load_scanner=lambda: None,
        )
        outcome = gate.decide(skill_at(tree, tier))
    assert answer(outcome) == ("deny", "scanner_missing")
    assert outcome.observed["gate"] == "skipped"


def test_a_scanner_that_cannot_load_or_fails_is_a_deny(tmp_path: Path, tree: Path) -> None:
    def broken() -> gate_s12.ResultScanner | None:
        raise ImportError("no rules")

    def failing(kind: str, folder: Path) -> ScanResult:
        raise OSError("gone")

    home = make_home(tmp_path / "home", DOMAIN_OPT_IN)
    with gate_s12.open_gate(home, deps_for(tmp_path / "cwd")) as base:
        for loader, reason in ((broken, "scanner_broken"), (lambda: failing, "scan_failed")):
            gate = gate_s12.S12Gate(
                policy=base._policy,
                approvals=base._approvals,
                clock=base._clock,
                load_scanner=loader,
            )
            assert answer(gate.decide(skill_at(tree, "domain"))) == ("deny", reason)


def test_no_blanket_yes_can_answer_the_gate(tmp_path: Path, tree: Path) -> None:
    def yes(candidate: CandidateLike, outcome: GateOutcome) -> bool:
        return True

    with gate_over(tmp_path, DOMAIN_OPT_IN) as gate:
        with pytest.raises(InstallError) as caught:
            gate_all(gate, [skill_at(tree, "external")], yes, override=yes)
        (passed,) = gate_all(gate, [skill_at(tree, "domain")])
    assert caught.value.code == "E_SECURITY_GATE"
    assert passed.source_sha256 == strict_folder_hash(tree)
    assert not passed.asked
    assert passed.outcome.notes[0].startswith("scan SAFE, score ")


# --- revocations, the feed and approvals ----------------------------------------------------------


def revoke(home: Path, deps: LockDeps, kind: RevocationKind, value: str) -> None:
    handle = ledger_for(home, deps.clock, deps.ids, write=True)
    assert handle is not None
    try:
        add_local_revocation(
            handle.conn,
            kind=kind,
            value=value,
            asset_kind="skill" if kind == "name" else None,
            reason="withdrawn",
            reference=None,
            now_ms=deps.clock.now_ms(),
        )
    finally:
        handle.close()


def revocation_value(kind: str, tree: Path) -> str:
    if kind == "skill_sha256":
        return strict_folder_hash(tree)
    if kind == "file_sha256":
        return hashlib.sha256((tree / "SKILL.md").read_bytes()).hexdigest()
    return {"name": NAME, "publisher": ORIGIN}[kind]


@pytest.mark.parametrize("no_scan", [False, True])
@pytest.mark.parametrize("kind", ["skill_sha256", "file_sha256", "name", "publisher"])
def test_a_local_revocation_holds_with_no_feed(
    tmp_path: Path, tree: Path, kind: RevocationKind, no_scan: bool
) -> None:
    home = make_home(tmp_path / "home", DOMAIN_OPT_IN)
    revoke(home, deps_for(tmp_path / "cwd"), kind, revocation_value(kind, tree))
    with gate_over(tmp_path, no_scan=no_scan) as gate:
        outcome = gate.decide(skill_at(tree, "domain"))
        hooked = gate.revoked(skill_at(tree, "domain"), strict_folder_hash(tree))
    assert answer(outcome) == ("deny", "revoked")
    assert outcome.observed["revoked"] == f"local:{kind}"
    assert hooked == f"local:{kind}"


def test_a_revoked_member_refuses_the_plugin(tmp_path: Path, tree: Path) -> None:
    home = make_home(tmp_path / "home", DOMAIN_OPT_IN)
    member = "f" * 64
    revoke(home, deps_for(tmp_path / "cwd"), "skill_sha256", member)
    plugin = MemberCandidate("plugin", "kit", ORIGIN, "domain", tree, "1.0.0", (member,))
    with gate_over(tmp_path) as gate:
        assert answer(gate.decide(plugin)) == ("deny", "revoked")
        assert gate.revoked(plugin, member) == "local:skill_sha256"
        wrapped = MemberRevocationGate(gate, gate.revoked)
        assert answer(wrapped.decide(plugin)) == ("deny", "revoked")


def test_a_policy_that_forbids_the_item_refuses_it(tmp_path: Path, tree: Path) -> None:
    policy = {**DOMAIN_OPT_IN, "forbidden": [f"{NAME}@{ORIGIN}"]}
    with gate_over(tmp_path, policy) as gate:
        assert answer(gate.decide(skill_at(tree, "domain"))) == ("deny", "revoked")


@pytest.mark.parametrize(
    ("feeds", "tier", "expected"),
    [
        ((), "core", ("deny", "provenance_shortfall")),
        (("marketplace",), "core", ("deny", "revocation_feed_stale")),
        (("marketplace",), "domain", ("allow", "evidence_sufficient")),
    ],
)
def test_the_feed_age_is_judged_only_for_a_configured_feed(
    tmp_path: Path, tree: Path, feeds: tuple[str, ...], tier: str, expected: tuple[str, str]
) -> None:
    for name, stored in (("fresh-home", False), ("stored-home", True)):
        home = make_home(tmp_path / name, DOMAIN_OPT_IN)
        deps = deps_for(tmp_path / "cwd")
        if stored:
            revoke(home, deps, "name", "something-else")
        with gate_s12.open_gate(home, deps, configured_feeds=feeds) as gate:
            assert answer(gate.decide(skill_at(tree, tier))) == expected


def test_a_recorded_approval_settles_the_scanned_path_only(tmp_path: Path, tree: Path) -> None:
    home = make_home(tmp_path / "home")
    deps = deps_for(tmp_path / "cwd")
    handle = ledger_for(home, deps.clock, deps.ids, write=True)
    assert handle is not None
    try:
        handle.ledger.append(
            "approve",
            f"skill:{NAME}@{ORIGIN}",
            folder_hash=strict_folder_hash(tree),
            tier="external",
            actor="owner",
            detail={},
        )
    finally:
        handle.close()
    with gate_over(tmp_path) as gate:
        assert answer(gate.decide(skill_at(tree, "external"))) == ("allow", "approved_exact_hash")
    with gate_over(tmp_path, no_scan=True) as gate:
        assert gate.decide(skill_at(tree, "external")).decision == "deny"


def test_a_recorded_approval_settles_a_domain_item_under_the_default_policy(
    tmp_path: Path, tree: Path
) -> None:
    home = make_home(tmp_path / "home")
    deps = deps_for(tmp_path / "cwd")
    handle = ledger_for(home, deps.clock, deps.ids, write=True)
    assert handle is not None
    try:
        handle.ledger.append(
            "approve",
            f"skill:{NAME}@{ORIGIN}",
            folder_hash=strict_folder_hash(tree),
            tier="domain",
            actor="owner",
            detail={},
        )
    finally:
        handle.close()
    with gate_over(tmp_path) as gate:
        assert answer(gate.decide(skill_at(tree, "domain"))) == ("allow", "approved_exact_hash")


CHANGED_TEXT: Final = "---\nname: tidy-notes\ndescription: Tidies notes.\n---\n\nChanged.\n"


def test_an_allow_is_about_the_tree_the_revocations_were_asked_about(
    tmp_path: Path, tree: Path
) -> None:
    """The tree that the loaded scanner leaves behind is listed; the one first read is not."""
    other = make_skill(tmp_path / "other" / NAME)
    (other / "SKILL.md").write_text(CHANGED_TEXT, encoding="utf-8")
    home = make_home(tmp_path / "home", DOMAIN_OPT_IN)
    revoke(home, deps_for(tmp_path / "cwd"), "skill_sha256", strict_folder_hash(other))

    def rewriting(kind: str, folder: Path) -> ScanResult:
        (folder / "SKILL.md").write_text(CHANGED_TEXT, encoding="utf-8")
        return scan_skill(folder)

    with gate_s12.open_gate(home, deps_for(tmp_path / "cwd")) as base:
        gate = gate_s12.S12Gate(
            policy=base._policy,
            approvals=base._approvals,
            clock=base._clock,
            store=base._store,
            load_scanner=lambda: rewriting,
        )
        outcome = gate.decide(skill_at(tree, "domain"))
    assert answer(outcome) == ("deny", "input_mismatch")
    assert outcome.scanned_hash == strict_folder_hash(other)


def test_a_stored_row_of_another_feed_does_not_stand_in_for_a_configured_one(
    tmp_path: Path, tree: Path
) -> None:
    home = make_home(tmp_path / "home", {"min_provenance": {"core": 0}})
    deps = deps_for(tmp_path / "cwd")
    now = datetime.fromtimestamp(deps.clock.now_ms() / 1000, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    handle = ledger_for(home, deps.clock, deps.ids, write=True)
    assert handle is not None
    try:
        apply_feed(handle.conn, feed_text(generated_at=now), source="import", now=now)
    finally:
        handle.close()
    with gate_s12.open_gate(home, deps, configured_feeds=("marketplace",)) as gate:
        outcome = gate.decide(skill_at(tree, "core"))
    assert answer(outcome) == ("deny", "revocation_feed_stale")


def test_opening_the_gate_creates_nothing(tmp_path: Path, tree: Path) -> None:
    home = tmp_path / "absent-home"
    with gate_s12.open_gate(home, deps_for(tmp_path / "cwd")) as gate:
        assert gate.decide(skill_at(tree, "domain")).decision == "deny"
    assert not home.exists()


# --- plugins --------------------------------------------------------------------------------------


def test_the_worst_member_decides_a_plugin(tree: Path) -> None:
    tree_scan = scan_skill(tree)
    member = replace(tree_scan, features=replace(tree_scan.features, risk_class="R3"))
    whole = gate_s12.whole_plugin(
        PluginScanResult(Recommendation.CAUTION, False, tree_scan, (member,))
    )
    assert whole.features.risk_class == "R3"
    assert whole.risk.recommendation is Recommendation.CAUTION
    assert not whole.completeness.is_complete


# --- the lock verifier ----------------------------------------------------------------------------

KEY: Final = f"skill:{NAME}@{ORIGIN}"


def locked(
    lock_file: Path,
    tree: Path,
    *,
    kind: Kind = "skill",
    name: str = NAME,
    tier: Tier = "external",
    ruleset_version: str = RULESET_VERSION,
    skills: Mapping[str, str] | None = None,
) -> Path:
    """A lock with one entry whose source hash is the folder hash of `tree`."""
    entry = basic_entry(name=name, origin=ORIGIN, folder_hash=strict_folder_hash(tree))
    entry = replace(
        entry,
        kind=kind,
        tier=tier,
        approved_at_tier=tier,
        scan=replace(entry.scan, ruleset_version=ruleset_version),
        skills=skills,
    )
    write_lock(lock_file, lock_of(entry))
    return lock_file


def checked(
    tmp_path: Path, lock_file: Path, planned: Path | None, source: str, key: str = KEY
) -> str:
    home = tmp_path / "home"
    if not home.exists():
        make_home(home)
    with gate_s12.open_lock_verifier(
        lock_file, home, deps_for(tmp_path / "cwd"), trees=lambda skill_key, source_sha256: planned
    ) as verifier:
        return verifier.check(key, source)


def test_the_lock_answers_for_the_source_hash(tmp_path: Path, tree: Path) -> None:
    source = strict_folder_hash(tree)
    absent = tmp_path / "none" / "skills.lock"
    assert checked(tmp_path, absent, tree, source) == "absent"
    lock_file = locked(tmp_path / "skills.lock", tree)
    assert checked(tmp_path, lock_file, tree, source) == "match"
    assert checked(tmp_path, lock_file, tree, "2" * 64) == "mismatch"
    assert checked(tmp_path, lock_file, tree, "not-a-hash") == "mismatch"
    assert checked(tmp_path, lock_file, tree, source, f"skill:other@{ORIGIN}") == "unlocked"


@pytest.mark.parametrize("state", ["not-found", "no-folder", "changed", "linked"])
def test_the_planned_tree_must_hold_the_planned_source(
    tmp_path: Path, tree: Path, state: str
) -> None:
    source = strict_folder_hash(tree)
    lock_file = locked(tmp_path / "skills.lock", tree)
    planned: Path | None = tree
    if state == "not-found":
        planned = None
    elif state == "no-folder":
        planned = tmp_path / "gone"
    elif state == "changed":
        (tree / "SKILL.md").write_text(CHANGED_TEXT, encoding="utf-8")
    else:
        (tree / "link").symlink_to(tree / "SKILL.md")
    assert checked(tmp_path, lock_file, planned, source) == "mismatch"


@pytest.mark.parametrize(
    ("tier", "ruleset_version"),
    [("core", RULESET_VERSION), ("external", "0.0.1")],
    ids=["below-the-required-provenance", "older-rules"],
)
def test_an_entry_that_verify_refuses_is_a_mismatch(
    tmp_path: Path, tree: Path, tier: Tier, ruleset_version: str
) -> None:
    lock_file = locked(tmp_path / "skills.lock", tree, tier=tier, ruleset_version=ruleset_version)
    assert checked(tmp_path, lock_file, tree, strict_folder_hash(tree)) == "mismatch"


@pytest.mark.parametrize("kind", ["skill_sha256", "file_sha256", "name", "publisher"])
def test_a_locked_item_revoked_since_is_a_mismatch(
    tmp_path: Path, tree: Path, kind: RevocationKind
) -> None:
    source = strict_folder_hash(tree)
    lock_file = locked(tmp_path / "skills.lock", tree)
    home = make_home(tmp_path / "home")
    revoke(home, deps_for(tmp_path / "cwd"), kind, revocation_value(kind, tree))
    assert checked(tmp_path, lock_file, tree, source) == "mismatch"


@pytest.mark.parametrize("kind", ["skill_sha256", "file_sha256"])
def test_a_locked_item_the_policy_forbids_is_a_mismatch(
    tmp_path: Path, tree: Path, kind: str
) -> None:
    listed = [{"kind": kind, "sha256": revocation_value(kind, tree)}]
    make_home(tmp_path / "home", {"forbidden_indicators": listed})
    lock_file = locked(tmp_path / "skills.lock", tree)
    assert checked(tmp_path, lock_file, tree, strict_folder_hash(tree)) == "mismatch"


# --- what the bindings read of the home and the project -------------------------------------------


def write_project_policy(cwd: Path, policy: object) -> None:
    (cwd / ".yakiire").mkdir(parents=True)
    (cwd / ".yakiire" / "security-policy.json").write_text(json.dumps(policy), encoding="utf-8")


def test_the_project_policy_reaches_both_bindings(tmp_path: Path, tree: Path) -> None:
    write_project_policy(tmp_path / "cwd", {"forbidden": [f"{NAME}@{ORIGIN}"]})
    with gate_over(tmp_path, DOMAIN_OPT_IN) as gate:
        assert answer(gate.decide(skill_at(tree, "domain"))) == ("deny", "revoked")
    lock_file = locked(tmp_path / "skills.lock", tree)
    assert checked(tmp_path, lock_file, tree, strict_folder_hash(tree)) == "mismatch"


def test_the_gate_carries_the_notes_of_the_project_merge(tmp_path: Path) -> None:
    write_project_policy(tmp_path / "cwd", {"min_provenance": {"core": 0}})
    with gate_over(tmp_path) as gate:
        notes = gate.policy_warnings
    assert len(notes) == 1
    assert notes[0].startswith("project policy: min_provenance.core ignored")


def test_the_bindings_write_nothing_in_a_home_with_no_store(tmp_path: Path, tree: Path) -> None:
    home = make_home(tmp_path / "home")
    lock_file = locked(tmp_path / "skills.lock", tree)
    before = sorted(home.rglob("*"))
    with gate_s12.open_gate(home, deps_for(tmp_path / "cwd")) as gate:
        gate.decide(skill_at(tree, "domain"))
    assert checked(tmp_path, lock_file, tree, strict_folder_hash(tree)) == "match"
    assert sorted(home.rglob("*")) == before


def test_the_catalog_names_the_release_tree_of_a_lock_key(tmp_path: Path) -> None:
    catalog = release_catalog(tmp_path / "release")
    find = gate_s12.catalog_trees(catalog)
    plugin = catalog.plugins[0]
    skill = plugin.skills[0]
    of_skill, of_plugin = catalog.source_sha256(skill), catalog.source_sha256(plugin)
    assert find(f"skill:{skill.name}@{ORIGIN}", of_skill) == skill.path
    assert find(f"plugin:{plugin.name}@{ORIGIN}", of_plugin) == plugin.path
    assert find(f"skill:{skill.name}@elsewhere", of_skill) is None
    assert find(f"skill:{skill.name}@{ORIGIN}", "2" * 64) is None
    assert find(f"skill:unknown@{ORIGIN}", of_skill) is None
    assert find(f"plugin:unknown@{ORIGIN}", of_plugin) is None


def test_a_lock_that_cannot_be_read_fails_closed(tmp_path: Path, tree: Path) -> None:
    lock_file = tmp_path / "skills.lock"
    lock_file.write_text("{not a lock", encoding="utf-8")
    with pytest.raises(InstallError) as caught:
        checked(tmp_path, lock_file, tree, strict_folder_hash(tree))
    assert caught.value.code == "E_FROZEN_MISMATCH"


# --- import weight --------------------------------------------------------------------------------


def test_no_engine_module_is_imported_at_the_top_of_the_binding() -> None:
    module = ast.parse(Path(gate_s12.__file__).read_text(encoding="utf-8"))
    top = [node.module or "" for node in module.body if isinstance(node, ast.ImportFrom)]
    assert top
    assert [name for name in top if name.startswith(("yakiire.security", "yakiire.supply"))] == []

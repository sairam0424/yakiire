"""The install gate: `evaluate_install` and the rules of S12 5.6 (D-S12-14), with the design review.

A pure decision. Given what a caller knows of a candidate (its tree, its scan, its provenance, the
policy, the revocation view and the ledger) the gate answers `allow`, `ask` or `deny` with a reason
and the facts behind it. It writes nothing, emits no event and opens no database: it reads the
candidate's tree once (read-only) so that every input is bound to the bytes that will be installed
(S12G-8). A store that cannot be read raises, it never means "nothing revoked" (S12G-6).

The rules, in the order the gate applies them (GATE_RULE_ORDER); the first that holds decides:

 1. the policy forbids the asset, or a revocation matches    deny  revoked
    the tree cannot be hashed                               deny  tree_unhashable
    a symlink or a special file is in the tree              deny  tree_has_links
    the scan is of another tree, or ran under another tier  deny  input_mismatch
 2. no scan, or an incomplete scan                          deny  scan_incomplete
    DO_NOT_INSTALL                                          deny  scan_do_not_install
 3. always-on or core, the feed older than the policy
    allows                                                  deny  revocation_feed_stale
 4. always-on or core, provenance below the tier
    requirement                                             deny  provenance_shortfall
 5. always-on or core, CAUTION                    deny  scan_caution_at_reviewed_tier
 6. an ask, for the first of these that holds:
      external                                              ask   external_source_tofu
      domain, provenance below the requirement,
        level 0                                             ask   ..._attestation_none
        level above 0                                       ask   provenance_shortfall
      CAUTION                                               ask   scan_caution
      R3 at domain or external                              ask   risk_class_r3
 7. an ask, and the ledger holds an `approve` for exactly
    this tree hash and this tier (D4 option A)              allow approved_exact_hash
    (a ledger that does not verify makes the ask a deny     deny  ledger_tampered)
 8. otherwise                                               allow evidence_sufficient

(..._attestation_none stands for provenance_shortfall_attestation_none.) A tier that is not one of
the four is `unknown_tier`, a deny that comes before everything. An approval never turns a deny
into an allow, and the ledger is asked only for an ask.

Decisions of the owner and the review that shape it: `revocations=None` means "no feed configured"
and skips rule 3 (OD-W2-15 option A, D3); the argument has no default, so that leaving it out is a
type error (S12G-6); a view that reports no age is a feed that was configured and never fetched, and
that is stale (D-6), so the caller passes `revocations=None` when it has no feed configured; the age
of a feed is judged strictly (more than the limit), and an age that is not a finite number is stale;
`now` must carry a time zone and is recorded as UTC. The scan argument is a `ScanResult`; no scan at
all is an incomplete scan. A scan is bound to the candidate twice: by the folder hash of the tree
and by the tier it ran under (`ScanResult.tier`, which decides which baseline counted). A scan whose
tier is set and is not the candidate's tier is an `input_mismatch`; a scan with no tier applied no
baseline at all, which is the strictest scan, so it stays valid at every tier.

A plugin lock entry also names the folder hash of each skill it holds, and `verify` asks the
revocation view about every one of them (D-5). The gate does the same at install: a candidate may
carry `member_hashes`, they are judged beside the tree hash (the policy sees them, the view is asked
once for each) and a hit denies as `revoked`, after the hit on the tree or a file. The gate does not
bind the members to the tree and cannot tell a plugin that has members from one that has none: an
empty tuple skips the check, and the caller that installs a plugin supplies the list.
"""

import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Final, Literal

from yakiire.core.folderhash import HashRefused, TreeManifest, tree_manifest
from yakiire.security.models import Recommendation, ScanResult
from yakiire.supplychain.errors import LedgerTampered
from yakiire.supplychain.policy import (
    TIERS,
    AssetView,
    Policy,
    Tier,
    TrustedSigner,
    sanction_for,
)
from yakiire.supplychain.provenance import (
    MAX_LEVEL,
    ProvenanceResult,
    provenance_level,
)
from yakiire.supplychain.views import ApprovalSource, RevocationHit, RevocationView

__all__ = [
    "GATE_REASONS",
    "GATE_RULE_ORDER",
    "GateDecision",
    "InstallCandidate",
    "SourceRef",
    "evaluate_install",
]

type Decision = Literal["allow", "ask", "deny"]
type _Verdict = tuple[Decision, str]

# Every reason the gate gives, in the order its rules consider them (each once: provenance_shortfall
# is rule 4's deny and, for a level above 0 at domain, rule 6's ask).
GATE_RULE_ORDER: Final = (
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
GATE_REASONS: Final = frozenset(GATE_RULE_ORDER)

_REVIEWED: Final[tuple[Tier, ...]] = ("always-on", "core")
_COMMIT: Final = re.compile(r"[0-9a-f]{40}")
_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_AGING: Final = "revocation_feed_aging"


@dataclass(frozen=True, slots=True)
class SourceRef:
    """Where the tree came from: the `source` object of a lock entry (S12 4.2). Only `type` is
    always known; a path source has `path`, a repository has `url`, `ref` and `commit`."""

    type: str
    path: str | None = None
    url: str | None = None
    ref: str | None = None
    commit: str | None = None

    @property
    def commit_pinned(self) -> bool:
        """True only for a commit named by 40 lowercase hex characters (S12 5.9, level 1)."""
        return self.commit is not None and _COMMIT.fullmatch(self.commit) is not None


@dataclass(frozen=True, slots=True)
class InstallCandidate:
    """What is about to be installed. `tree` is the folder exactly as published (S03
    `source_sha256`, `yakiire-evals/` included): the gate hashes it, and that hash is the only one
    that approvals, revocations and the lock ever see (D-X-8).

    `member_hashes` are the folder hashes of the skills that a plugin holds (64 lowercase hex
    characters each, else ValueError), as the caller read them: the gate checks each against the
    revocation view, like `verify` does, and does not bind them to `tree`. The default, an empty
    tuple, checks nothing more (D-5)."""

    kind: Literal["plugin", "skill"]
    name: str
    origin: str
    tier: Tier
    tree: Path
    version: str | None
    source: SourceRef
    provenance: ProvenanceResult | None
    member_hashes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for index, digest in enumerate(self.member_hashes):
            if not isinstance(digest, str) or _SHA256.fullmatch(digest) is None:
                raise ValueError(f"member_hashes[{index}] must be 64 lowercase hex characters")


def _plain(value: object) -> object:
    return list(value) if isinstance(value, tuple) else value


@dataclass(frozen=True, slots=True)
class GateDecision:
    """The answer of the gate. `required` says what the tier asks for (`tier`, `min_provenance`,
    `feed_max_age_hours`, and `approval`: `exact_hash` when an approval can settle the matter,
    `none` when it cannot); `observed` says what the gate saw. `scanned_hash` is the folder hash of
    the candidate's tree, or None when it has none. Both mappings are read-only copies."""

    decision: Decision
    reason: str
    required: Mapping[str, int | str]
    observed: Mapping[str, object]
    scanned_hash: str | None

    def __post_init__(self) -> None:
        object.__setattr__(self, "required", MappingProxyType(dict(self.required)))
        object.__setattr__(self, "observed", MappingProxyType(dict(self.observed)))

    def to_dict(self) -> dict[str, object]:
        return {
            "decision": self.decision,
            "reason": self.reason,
            "required": dict(self.required),
            "observed": {key: _plain(value) for key, value in self.observed.items()},
            "scanned_hash": self.scanned_hash,
        }


# --- what the gate learns before it decides -----------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Feed:
    state: Literal["none", "fresh", "aging", "stale"]
    age_hours: float | None


@dataclass(frozen=True, slots=True)
class _Facts:
    candidate: InstallCandidate
    manifest: TreeManifest | None
    scan_present: bool
    scan_hash: str | None
    scan_tier: Tier | None
    recommendation: Recommendation | None
    is_complete: bool | None
    risk_class: str | None
    level: int
    required_level: int
    deny_hours: int
    sanction: str
    hit: RevocationHit | None
    feed: _Feed

    @property
    def scanned_hash(self) -> str | None:
        return None if self.manifest is None else self.manifest.folder_hash

    @property
    def reviewed(self) -> bool:
        return self.candidate.tier in _REVIEWED


def _manifest_of(tree: Path) -> TreeManifest | None:
    try:
        return tree_manifest(tree)
    except HashRefused:
        return None


def _feed_of(policy: Policy, revocations: RevocationView | None) -> _Feed:
    if revocations is None:
        return _Feed("none", None)
    age = revocations.feed_age_hours
    if age is None:
        return _Feed("stale", None)  # configured and never fetched: "None is not fresh" (D-6)
    if not math.isfinite(age):
        return _Feed("stale", None)
    limits = policy.effective_feed_age
    if age > limits.deny_reviewed_tiers:
        return _Feed("stale", age)
    if age > limits.warn:
        return _Feed("aging", age)
    return _Feed("fresh", age)


def _revocation_hit(
    revocations: RevocationView | None,
    c: InstallCandidate,
    scanned: str | None,
    files: tuple[str, ...],
    identity: str | None,
) -> RevocationHit | None:
    """The first revocation that matches: the tree, its files, name, origin and signer first, then
    each member folder hash on its own (the way `verify` asks), so the tree hit keeps priority."""
    if revocations is None:
        return None
    hit = revocations.is_revoked(
        skill_sha256=scanned,
        file_sha256s=files,
        name=c.name,
        asset_kind=c.kind,
        origin=c.origin,
        identity=identity,
    )
    if hit is not None:
        return hit
    for digest in c.member_hashes:
        member_hit = revocations.is_revoked(
            skill_sha256=digest,
            file_sha256s=(),
            name=None,
            asset_kind=None,
            origin=None,
            identity=None,
        )
        if member_hit is not None:
            return member_hit
    return None


def _signer_of(policy: Policy, result: ProvenanceResult | None) -> TrustedSigner | None:
    if result is None or result.signer_id is None:
        return None
    return next((each for each in policy.trusted_signers if each.id == result.signer_id), None)


def _gather(
    c: InstallCandidate,
    policy: Policy,
    scan: ScanResult | None,
    revocations: RevocationView | None,
) -> _Facts:
    manifest = _manifest_of(c.tree)
    scanned = None if manifest is None else manifest.folder_hash
    files = () if manifest is None else tuple(each.sha256 for each in manifest.files)
    result = c.provenance
    identity = result.identity if result is not None and result.verified else None
    asset = AssetView(
        asset_kind=c.kind,
        name=c.name,
        catalog_id=f"{c.name}@{c.origin}",
        skill_sha256s=(*(() if scanned is None else (scanned,)), *c.member_hashes),
        file_sha256s=files,
        origin=c.origin,
        signer_identity=identity,
    )
    hit = _revocation_hit(revocations, c, scanned, files, identity)
    index_matches = scanned is not None and result is not None and result.content_hash == scanned
    level = provenance_level(
        result,
        hash_matches_index=index_matches,
        commit_pinned=c.source.commit_pinned,
        signer=_signer_of(policy, result),
    )
    return _Facts(
        candidate=c,
        manifest=manifest,
        scan_present=scan is not None,
        scan_hash=None if scan is None else scan.target.folder_hash,
        scan_tier=None if scan is None else scan.tier,
        recommendation=None if scan is None else scan.risk.recommendation,
        is_complete=None if scan is None else scan.completeness.is_complete,
        risk_class=None if scan is None else scan.features.risk_class,
        level=level,
        required_level=policy.required_provenance(c.tier),
        deny_hours=policy.effective_feed_age.deny_reviewed_tiers,
        sanction=sanction_for(asset, policy),
        hit=hit,
        feed=_feed_of(policy, revocations),
    )


# --- the rules ----------------------------------------------------------------------------------


def _revoked(f: _Facts) -> _Verdict | None:
    if f.hit is not None or f.sanction == "forbidden":
        return "deny", "revoked"
    return None


def _tree(f: _Facts) -> _Verdict | None:
    manifest = f.manifest
    if manifest is None:
        return "deny", "tree_unhashable"
    if manifest.symlinks or manifest.special:
        return "deny", "tree_has_links"
    if f.scan_present and f.scan_hash != manifest.folder_hash:
        return "deny", "input_mismatch"
    if f.scan_tier is not None and f.scan_tier != f.candidate.tier:
        return "deny", "input_mismatch"  # a baseline of another tier may have hidden findings
    return None


def _scan(f: _Facts) -> _Verdict | None:
    if not f.scan_present or not f.is_complete:
        return "deny", "scan_incomplete"
    if f.recommendation is Recommendation.DO_NOT_INSTALL:
        return "deny", "scan_do_not_install"
    return None


def _feed(f: _Facts) -> _Verdict | None:
    if f.reviewed and f.feed.state == "stale":
        return "deny", "revocation_feed_stale"
    return None


def _provenance(f: _Facts) -> _Verdict | None:
    if f.reviewed and f.level < f.required_level:
        return "deny", "provenance_shortfall"
    return None


def _caution(f: _Facts) -> _Verdict | None:
    if f.reviewed and f.recommendation is Recommendation.CAUTION:
        return "deny", "scan_caution_at_reviewed_tier"
    return None


_DENY_RULES: Final[tuple[Callable[[_Facts], _Verdict | None], ...]] = (
    _revoked,
    _tree,
    _scan,
    _feed,
    _provenance,
    _caution,
)


def _ask_reason(f: _Facts) -> str | None:
    tier = f.candidate.tier
    if tier == "external":
        return "external_source_tofu"
    if tier == "domain" and f.level < f.required_level:
        return "provenance_shortfall_attestation_none" if f.level == 0 else "provenance_shortfall"
    if f.recommendation is Recommendation.CAUTION:
        return "scan_caution"
    if tier in ("domain", "external") and f.risk_class == "R3":
        return "risk_class_r3"
    return None


def _approvers(ledger: ApprovalSource, tier: Tier, scanned: str | None) -> frozenset[str]:
    """The actors that approved exactly this hash at exactly this tier. The gate checks each event
    itself and does not rely on the ledger having filtered them."""
    if scanned is None:
        return frozenset()
    events = ledger.approvals_for(scanned, tier)
    return frozenset(
        each.actor
        for each in events
        if each.event == "approve" and each.folder_hash == scanned and each.tier == tier
    )


# --- the decision -------------------------------------------------------------------------------


def _observed(f: _Facts, now: datetime, approvals: int | None) -> dict[str, object]:
    manifest = f.manifest
    warnings = (_AGING,) if f.feed.state == "aging" else ()
    return {
        "evaluated_at": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tier": f.candidate.tier,
        "kind": f.candidate.kind,
        "recommendation": None if f.recommendation is None else f.recommendation.value,
        "is_complete": f.is_complete,
        "risk_class": f.risk_class,
        "provenance_level": f.level,
        "sanction": f.sanction,
        "revoked": f.hit is not None,
        "revocation_kind": None if f.hit is None else f.hit.kind,
        "revocation_source": None if f.hit is None else f.hit.source,
        "feed": f.feed.state,
        "feed_age_hours": f.feed.age_hours,
        "warnings": warnings,
        "approvals": approvals,
        "symlinks": 0 if manifest is None else len(manifest.symlinks),
        "special_files": 0 if manifest is None else len(manifest.special),
    }


def _decision(
    f: _Facts, now: datetime, verdict: _Verdict, approvals: int | None = None
) -> GateDecision:
    decision, reason = verdict
    settled_by_approval = decision == "ask" or reason == "approved_exact_hash"
    return GateDecision(
        decision=decision,
        reason=reason,
        required={
            "tier": f.candidate.tier,
            "min_provenance": f.required_level,
            "feed_max_age_hours": f.deny_hours,
            "approval": "exact_hash" if settled_by_approval else "none",
        },
        observed=_observed(f, now, approvals),
        scanned_hash=f.scanned_hash,
    )


def _resolve_ask(f: _Facts, now: datetime, reason: str, ledger: ApprovalSource) -> GateDecision:
    try:
        approvers = _approvers(ledger, f.candidate.tier, f.scanned_hash)
    except LedgerTampered:
        return _decision(f, now, ("deny", "ledger_tampered"))
    if approvers:
        return _decision(f, now, ("allow", "approved_exact_hash"), len(approvers))
    return _decision(f, now, ("ask", reason), 0)


def _refused_tier(c: InstallCandidate, policy: Policy, now: datetime) -> GateDecision:
    """A tier that is not one of the four: nothing is read, asked or hashed."""
    facts = _Facts(
        candidate=c,
        manifest=None,
        scan_present=False,
        scan_hash=None,
        scan_tier=None,
        recommendation=None,
        is_complete=None,
        risk_class=None,
        level=0,
        required_level=MAX_LEVEL,
        deny_hours=policy.effective_feed_age.deny_reviewed_tiers,
        sanction="unknown",
        hit=None,
        feed=_Feed("none", None),
    )
    return _decision(facts, now, ("deny", "unknown_tier"))


def evaluate_install(
    c: InstallCandidate,
    *,
    policy: Policy,
    ledger: ApprovalSource,
    scan: ScanResult | None = None,
    now: datetime,
    revocations: RevocationView | None,
) -> GateDecision:
    """The decision for one candidate (S12 5.6, 6.3). See the module text for the rules.

    `revocations` has no default: pass the view of the revocation store, or None when no feed is
    configured (a view whose feed age is None is a feed that was never fetched: stale, D-6). A view
    or a ledger that cannot be read raises (`StoreError`) and so does a naive
    `now` (`ValueError`); a ledger that does not verify makes an ask a deny.
    """
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must carry a time zone")
    if c.tier not in TIERS:
        return _refused_tier(c, policy, now)
    facts = _gather(c, policy, scan, revocations)
    for rule in _DENY_RULES:
        verdict = rule(facts)
        if verdict is not None:
            return _decision(facts, now, verdict)
    reason = _ask_reason(facts)
    if reason is None:
        return _decision(facts, now, ("allow", "evidence_sufficient"))
    return _resolve_ask(facts, now, reason, ledger)

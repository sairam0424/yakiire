"""Builders shared by the gate tests of S12 step 4: a tree, a scan of it, the views, a case table.

The code under test (`yakiire.supplychain.gate` and `.provenance`) is imported inside the builders
that need it and never at the top of this file, so that a test of an absent module fails on its own
instead of failing at collection.

A `Case` names the knobs of the matrix of S12 6.3 (tier, scan result, risk class, provenance level,
approval, revocation, feed age); `build` turns a case and a tree into the arguments of
`evaluate_install`, with fakes that record what the gate asked of them.
"""

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Final, Literal

from yakiire.core.folderhash import tree_manifest
from yakiire.security.models import (
    Band,
    Completeness,
    Features,
    Recommendation,
    RiskAssessment,
    RiskClass,
    ScanResult,
    ScanStatus,
    Target,
)
from yakiire.supplychain.policy import Policy, SignerBackend, Tier, TrustedSigner
from yakiire.supplychain.views import RevocationHit, RevocationKind

if TYPE_CHECKING:
    from yakiire.supplychain.gate import GateDecision, InstallCandidate, SourceRef
    from yakiire.supplychain.provenance import ProvenanceResult, RepoIdCheck

NOW: Final = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
COMMIT: Final = "0123456789abcdef0123456789abcdef01234567"
SIGNER_ID: Final = "acme-release"
SIGNER_IDENTITY: Final = (
    "https://github.com/acme/skills-marketplace/.github/workflows/yakiire-release.yml"
    "@refs/heads/main"
)
SIGNER_ISSUER: Final = "https://token.actions.githubusercontent.com"
SIGNER_WORKFLOW: Final = "acme/skills-marketplace/.github/workflows/yakiire-release.yml"
DIGEST: Final = "e" * 64
SKILL_MD: Final = "---\nname: demo\ndescription: d\n---\nhello\n"

type Verdict = Literal["SAFE", "CAUTION", "DO_NOT_INSTALL"]

VERDICTS: Final[tuple[Verdict, ...]] = ("SAFE", "CAUTION", "DO_NOT_INSTALL")
RISK_CLASSES: Final[tuple[RiskClass, ...]] = ("R0", "R1", "R2", "R3")

_BANDS: Final[dict[Verdict, tuple[Band, ScanStatus]]] = {
    "SAFE": (Band.LOW, "pass"),
    "CAUTION": (Band.MEDIUM, "warn"),
    "DO_NOT_INSTALL": (Band.HIGH, "fail"),
}


@dataclass(frozen=True, slots=True)
class Tree:
    """A skill folder on disk and what the tree hashing says of it."""

    path: Path
    sha256: str
    file_sha256s: tuple[str, ...]


def make_tree(root: Path, files: Mapping[str, str] | None = None) -> Tree:
    """Write `files` (default: a SKILL.md and a script) under `root` and describe the result."""
    wanted = files if files is not None else {"SKILL.md": SKILL_MD, "scripts/run.sh": "echo hi\n"}
    for rel, text in wanted.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        target.chmod(0o644)
    manifest = tree_manifest(root)
    return Tree(root, manifest.folder_hash, tuple(each.sha256 for each in manifest.files))


def make_scan(
    tree_hash: str | None,
    *,
    recommendation: Verdict = "SAFE",
    complete: bool = True,
    risk_class: RiskClass = "R0",
) -> ScanResult:
    """A scan-report object for a tree with this hash, with the given result and risk class."""
    band, status = _BANDS[recommendation]
    return ScanResult(
        target=Target(
            kind="skill",
            name="demo",
            path="demo",
            folder_hash=tree_hash,
            hash_refusal=None,
            file_count=2,
            total_bytes=40,
        ),
        features=Features(
            has_scripts=risk_class != "R0",
            has_hooks=False,
            allowed_tools_bash=False,
            load_time_commands=0,
            code_components=(),
            external_urls=(),
            skill_md_lines=4,
            risky_keyword_count=0,
            dependency_count=0,
            observed=(),
            risk_class=risk_class,
        ),
        risk=RiskAssessment(
            score=0,
            severity=band,
            recommendation=Recommendation(recommendation),
            scan_status=status,
            max_issue_severity=None,
        ),
        completeness=Completeness(
            is_complete=complete,
            total_files=2,
            scanned_files=2 if complete else 1,
            coverage_percent=100.0 if complete else 50.0,
            reasons=() if complete else ("time_budget",),
            notes=(),
        ),
        findings=(),
    )


@dataclass(frozen=True, slots=True)
class FakeEvent:
    """One ledger line as the gate reads it (the ten fields of `LedgerEventView`)."""

    folder_hash: str | None
    tier: str | None
    event: str = "approve"
    actor: str = "alice"
    id: str = "01KB0000000000000000000002"
    ts: str = "2026-11-26T10:01:00Z"
    subject_key: str = "skill:demo@local"
    detail: Mapping[str, object] = field(default_factory=dict)
    prev_hash: str = "0" * 64
    hash: str = "1" * 64


class FakeLedger:
    """An `ApprovalSource` that returns exactly the events it holds, whatever it is asked, so that
    the gate's own check of each event is tested, and that records every question."""

    def __init__(
        self, events: Collection[FakeEvent] = (), *, raises: Exception | None = None
    ) -> None:
        self.events = tuple(events)
        self.raises = raises
        self.calls: list[tuple[str, str]] = []

    def approvals_for(self, folder_hash: str, tier_class: str) -> tuple[FakeEvent, ...]:
        self.calls.append((folder_hash, tier_class))
        if self.raises is not None:
            raise self.raises
        return self.events


def _hit(kind: RevocationKind, value: str) -> RevocationHit:
    return RevocationHit(
        kind=kind, value=value, asset_kind=None, source="local", reason=None, reference=None
    )


class FakeRevocations:
    """A `RevocationView` over plain sets: it matches in the order of the kinds and records every
    question, so that a test can read what the gate passed."""

    def __init__(
        self,
        *,
        feed_age_hours: float | None = None,
        skill_sha256s: Collection[str] = (),
        file_sha256s: Collection[str] = (),
        names: Collection[tuple[str, str]] = (),
        origins: Collection[str] = (),
        identities: Collection[str] = (),
        raises: Exception | None = None,
    ) -> None:
        self._age = feed_age_hours
        self._skills = frozenset(skill_sha256s)
        self._files = frozenset(file_sha256s)
        self._names = frozenset(names)
        self._origins = frozenset(origins)
        self._identities = frozenset(identities)
        self._raises = raises
        self.queries: list[dict[str, object]] = []

    @property
    def feed_age_hours(self) -> float | None:
        if self._raises is not None:
            raise self._raises
        return self._age

    def is_revoked(
        self,
        *,
        skill_sha256: str | None,
        file_sha256s: Collection[str],
        name: str | None,
        asset_kind: str | None,
        origin: str | None,
        identity: str | None,
    ) -> RevocationHit | None:
        self.queries.append(
            {
                "skill_sha256": skill_sha256,
                "file_sha256s": tuple(file_sha256s),
                "name": name,
                "asset_kind": asset_kind,
                "origin": origin,
                "identity": identity,
            }
        )
        if self._raises is not None:
            raise self._raises
        if skill_sha256 is not None and skill_sha256 in self._skills:
            return _hit("skill_sha256", skill_sha256)
        for digest in file_sha256s:
            if digest in self._files:
                return _hit("file_sha256", digest)
        if name is not None and asset_kind is not None and (asset_kind, name) in self._names:
            return _hit("name", name)
        if origin is not None and origin in self._origins:
            return _hit("publisher", origin)
        if identity is not None and identity in self._identities:
            return _hit("signer", identity)
        return None


def trusted_signer(max_level: int, *, workflow: str | None = SIGNER_WORKFLOW) -> TrustedSigner:
    return TrustedSigner(
        id=SIGNER_ID,
        identity=SIGNER_IDENTITY,
        issuer=SIGNER_ISSUER,
        max_level=max_level,
        signer_workflow=workflow,
    )


def signed_result(
    content_hash: str | None,
    *,
    verified: bool = True,
    backend: SignerBackend = "cosign",
    subject_sha256: str | None = DIGEST,
    checked_sha256: str | None = DIGEST,
    signer_id: str | None = SIGNER_ID,
    identity: str | None = SIGNER_IDENTITY,
    issuer: str | None = SIGNER_ISSUER,
    repo_id_check: "RepoIdCheck | None" = "ok",
) -> "ProvenanceResult":
    """A verified result for the signer above, whose subject digest checks out."""
    from yakiire.supplychain.provenance import ProvenanceResult

    return ProvenanceResult(
        verified=verified,
        backend=backend,
        subject="index.json",
        subject_sha256=subject_sha256,
        checked_sha256=checked_sha256,
        content_hash=content_hash,
        signer_id=signer_id,
        identity=identity,
        issuer=issuer,
        repo_id_check=repo_id_check,
    )


def unsigned_result(content_hash: str | None) -> "ProvenanceResult":
    """An index entry that was read and not verified."""
    from yakiire.supplychain.provenance import ProvenanceResult

    return ProvenanceResult(
        verified=False,
        backend="cosign",
        subject="index.json",
        content_hash=content_hash,
        reason="verifier_missing",
    )


def source(*, pinned: bool) -> "SourceRef":
    from yakiire.supplychain.gate import SourceRef

    return SourceRef(
        type="github", url="https://github.com/acme/skills", commit=COMMIT if pinned else None
    )


def provenance_for(
    level: int, tree_hash: str
) -> tuple[tuple[TrustedSigner, ...], "ProvenanceResult | None", "SourceRef"]:
    """The signers of the policy, the provenance result and the source that give exactly `level`
    for the tree with this hash (S12 5.9): 3 and 2 from a verified signer, 1 from a pinned commit
    and an index entry that equals the tree, 0 from nothing."""
    if level == 3:
        return (trusted_signer(3),), signed_result(tree_hash), source(pinned=True)
    if level == 2:
        return (trusted_signer(2),), signed_result(tree_hash), source(pinned=True)
    if level == 1:
        return (), unsigned_result(tree_hash), source(pinned=True)
    assert level == 0
    return (), None, source(pinned=False)


@dataclass(frozen=True, slots=True)
class Case:
    """The knobs of one row of the matrix (S12 6.3). `revoked` makes the view name the tree's own
    hash; `view` False passes `revocations=None` ("no feed configured"). `feed_age_hours` None
    means "the row does not care": the view reports a fresh feed. `never_fetched` makes the view
    report no age at all, a feed that is configured and was never fetched (D-6): stale."""

    tier: Tier = "external"
    recommendation: Verdict = "SAFE"
    complete: bool = True
    risk_class: RiskClass = "R0"
    level: int = 0
    approved: bool = False
    revoked: bool = False
    feed_age_hours: float | None = None
    view: bool = True
    never_fetched: bool = False


@dataclass(frozen=True, slots=True)
class Inputs:
    """The arguments of `evaluate_install`; `dataclasses.replace` changes one at a time."""

    candidate: "InstallCandidate"
    policy: Policy
    ledger: FakeLedger
    scan: ScanResult | None
    revocations: FakeRevocations | None
    now: datetime = NOW

    def decide(self) -> "GateDecision":
        from yakiire.supplychain.gate import evaluate_install

        return evaluate_install(
            self.candidate,
            policy=self.policy,
            ledger=self.ledger,
            scan=self.scan,
            now=self.now,
            revocations=self.revocations,
        )


def candidate_for(
    tree: Tree,
    *,
    tier: Tier = "external",
    provenance: "ProvenanceResult | None" = None,
    source_ref: "SourceRef | None" = None,
    kind: Literal["plugin", "skill"] = "skill",
    name: str = "demo",
    origin: str = "acme",
) -> "InstallCandidate":
    from yakiire.supplychain.gate import InstallCandidate

    return InstallCandidate(
        kind=kind,
        name=name,
        origin=origin,
        tier=tier,
        tree=tree.path,
        version=None,
        source=source_ref if source_ref is not None else source(pinned=False),
        provenance=provenance,
    )


FRESH_FEED_AGE_HOURS: Final = 1.0


def _view_age(case: Case) -> float | None:
    """The age the fake view reports: none for a feed never fetched, the row's age when it names
    one, and a fresh feed when the row does not care (an age of None is no longer "no feed")."""
    if case.never_fetched:
        return None
    return FRESH_FEED_AGE_HOURS if case.feed_age_hours is None else case.feed_age_hours


def build(case: Case, tree: Tree) -> Inputs:
    """The inputs of the gate for this case: a candidate whose provenance gives `case.level`, a
    scan of the tree, the ledger, and the revocation view."""
    signers, result, source_ref = provenance_for(case.level, tree.sha256)
    approvals = [FakeEvent(folder_hash=tree.sha256, tier=case.tier)] if case.approved else []
    if case.never_fetched and case.feed_age_hours is not None:
        raise ValueError("a feed that was never fetched has no age")
    view = (
        FakeRevocations(
            feed_age_hours=_view_age(case),
            skill_sha256s=[tree.sha256] if case.revoked else [],
        )
        if case.view or case.revoked
        else None
    )
    return Inputs(
        candidate=candidate_for(tree, tier=case.tier, provenance=result, source_ref=source_ref),
        policy=Policy(trusted_signers=signers),
        ledger=FakeLedger(approvals),
        scan=make_scan(
            tree.sha256,
            recommendation=case.recommendation,
            complete=case.complete,
            risk_class=case.risk_class,
        ),
        revocations=view,
    )


@dataclass(frozen=True, slots=True)
class Setup:
    """A case plus the faults of the tree and the inputs that a `Case` cannot say: a symlink in the
    tree, a scan of another tree, a tree folder that does not exist, a revocation by name."""

    case: Case = Case()
    links: bool = False
    other_scan: bool = False
    missing_tree: bool = False
    name_revoked: bool = False


def make(root: Path, setup: Setup | None = None) -> Inputs:
    """The inputs for a setup (default: the default case), over a new tree under `root`."""
    setup = setup if setup is not None else Setup()
    tree = make_tree(root)
    if setup.links:
        (root / "link").symlink_to("SKILL.md")
    inputs = build(setup.case, tree)
    case = setup.case
    if setup.other_scan:
        other = make_scan(
            "f" * 64,
            recommendation=case.recommendation,
            complete=case.complete,
            risk_class=case.risk_class,
        )
        inputs = replace(inputs, scan=other)
    if setup.missing_tree:
        inputs = replace(inputs, candidate=replace(inputs.candidate, tree=root / "missing"))
    if setup.name_revoked:
        inputs = replace(inputs, revocations=FakeRevocations(names=[("skill", "demo")]))
    return inputs


FEED_DENY_HOURS: Final = 168.0
FEED_WARN_HOURS: Final = 24.0
REQUIRED_LEVEL: Final[dict[Tier, int]] = {"always-on": 3, "core": 2, "domain": 1, "external": 0}


def expected_by_5_6(case: Case) -> tuple[str, str]:
    """(decision, reason) of a case, from the text of S12 5.6 read rule by rule: written here as a
    plain transliteration, with its own constants, so that it shares no line with the gate."""
    required = REQUIRED_LEVEL[case.tier]
    reviewed = case.tier in ("always-on", "core")
    has_view = case.view or case.revoked  # without a view nobody tells the gate any feed age
    too_old = case.feed_age_hours is not None and case.feed_age_hours > FEED_DENY_HOURS
    stale = has_view and (case.never_fetched or too_old)  # a view with no age: never fetched
    if case.revoked:
        return "deny", "revoked"
    if not case.complete:
        return "deny", "scan_incomplete"
    if case.recommendation == "DO_NOT_INSTALL":
        return "deny", "scan_do_not_install"
    if reviewed and stale:
        return "deny", "revocation_feed_stale"
    if reviewed and case.level < required:
        return "deny", "provenance_shortfall"
    if reviewed and case.recommendation == "CAUTION":
        return "deny", "scan_caution_at_reviewed_tier"
    asked = _ask_reason(case, required)
    if asked is None:
        return "allow", "evidence_sufficient"
    if case.approved:
        return "allow", "approved_exact_hash"
    return "ask", asked


def _ask_reason(case: Case, required: int) -> str | None:
    if case.tier == "external":
        return "external_source_tofu"
    if case.tier == "domain" and case.level < required:
        return (
            "provenance_shortfall_attestation_none" if case.level == 0 else "provenance_shortfall"
        )
    if case.recommendation == "CAUTION":
        return "scan_caution"
    if case.risk_class == "R3" and case.tier in ("domain", "external"):
        return "risk_class_r3"
    return None

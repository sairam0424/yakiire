"""The install gate seam (S03 5.5 step 1, D-S03-24): all items are decided before a byte is staged.

`InstallGate.decide(candidate)` answers with a `GateOutcome` shaped like the S12 `GateDecision`
(decision, reason, required, observed, scanned_hash), so the later binding to S12's
`evaluate_install` is a thin adapter. `ScanGate` is the interim gate over the wave-A scanner:

* SAFE and CAUTION allow (with a note), DO_NOT_INSTALL denies, and every other answer denies:
  an incomplete scan counts as DO_NOT_INSTALL (D-S12-10), so does a level nobody knows or a
  scanner that fails. The scanned tree is the candidate tree itself, `yakiire-evals/` included,
  so `scanned_hash == source_sha256`, never the installed hash (D-X-8).
* `--no-scan` is a loosening command, not a bypass: it is refused for every tier that is named
  and is not `external` (an unknown spelling too), and for `external` it is an `ask` that only a
  human override can answer. An item with no tier at all is refused too.
  A missing scanner is a broken install, not a loosening: it is denied as `scanner_missing` at
  every tier, an item with no tier included (R-6b; it was an allow with `W_UNSCANNED`, D-S03-24).
  Both the `--no-scan` and the missing-scanner path compute the source hash in the installer (a
  symlink or special file is refused, as for a staged skill).
* A revocation hook runs on every path, with the scanned or the installer hash, and a hit is a
  deny at every tier, whatever the approval.

`gate_all` decides the whole plan first and only then asks, so a later deny never follows a
question; `gate_then_apply` applies nothing until `gate_all` returned (validate-all-then-write).

The scanner is imported inside `load_wave_a_scanner`, never at module level (IC-13: importing
the CLI must not load `yakiire.security.scanner`).
"""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Final, Literal, Protocol

from yakiire.core.errors import YakiireError
from yakiire.core.folderhash import HashRefused, folder_hash
from yakiire.install.errors import InstallError, install_error
from yakiire.install.seam import CatalogItem, ItemKind
from yakiire.install.skillstore.hashroles import refusal_of, strict_folder_hash

Decision = Literal["allow", "ask", "deny"]
DECISIONS: Final[tuple[Decision, ...]] = ("allow", "ask", "deny")

UNSCANNED_WARNING: Final = "W_UNSCANNED"
# The reason of the deny when no scanner is available and `--no-scan` was not given (R-6b).
SCANNER_MISSING: Final = "scanner_missing"
APPROVAL_OVERRIDE: Final = "override"
# The one tier `--no-scan` may reach, and only as an override-only ask (S12: every other tier
# relies on the scan). A tier named anything else, an unknown spelling included, is refused.
NO_SCAN_TIER: Final = "external"
SCANNED_LEVELS: Final = frozenset({"SAFE", "CAUTION"})
KINDS: Final = frozenset({"skill", "plugin"})
# The scanner modules whose absence means "no scanner"; a missing module below them is a break.
_SCANNER_MODULES: Final = frozenset({"yakiire.security", "yakiire.security.scanner"})


@dataclass(frozen=True, slots=True)
class GateOutcome:
    """The answer of the gate: the five S12 `GateDecision` fields, then what to print."""

    decision: Decision
    reason: str
    required: Mapping[str, int | str] = field(default_factory=dict)
    observed: Mapping[str, object] = field(default_factory=dict)
    scanned_hash: str | None = None
    notes: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.decision not in DECISIONS:
            raise ValueError(f"gate decision {self.decision!r} is not one of {DECISIONS}")
        if not self.reason:
            raise ValueError("a gate outcome needs a reason")
        object.__setattr__(self, "required", MappingProxyType(dict(self.required)))
        object.__setattr__(self, "observed", MappingProxyType(dict(self.observed)))

    @property
    def requires_override(self) -> bool:
        """True when only a human override (never `--yes`) can answer this outcome."""
        return self.required.get("approval") == APPROVAL_OVERRIDE


class CandidateLike(Protocol):
    """What the gate reads of an item: the fields of the S12 `InstallCandidate` it needs."""

    @property
    def kind(self) -> str: ...

    @property
    def name(self) -> str: ...

    @property
    def origin(self) -> str: ...

    @property
    def tier(self) -> str | None: ...

    @property
    def tree(self) -> Path: ...

    @property
    def version(self) -> str | None: ...


@dataclass(frozen=True, slots=True)
class GateCandidate:
    """The concrete candidate of the installer: the tree is the release tree as published."""

    kind: ItemKind
    name: str
    origin: str
    tier: str | None
    tree: Path
    version: str | None


def candidate_of(item: CatalogItem) -> GateCandidate:
    """The gate candidate of a catalog item; its tree is `source_dir`, scanned whole."""
    return GateCandidate(
        kind=item.kind,
        name=item.name,
        origin=item.marketplace,
        tier=item.tier,
        tree=item.source_dir,
        version=item.version,
    )


class InstallGate(Protocol):
    """Decides one candidate. (`seam.InstallGate` is an unused earlier placeholder.)"""

    def decide(self, candidate: CandidateLike) -> GateOutcome: ...


@dataclass(frozen=True, slots=True)
class ScanFacts:
    """What the gate needs of a scan, so it never touches the scanner's own types."""

    level: str
    is_complete: bool
    folder_hash: str | None
    score: int | None
    findings: int


type Scanner = Callable[[str, Path], ScanFacts]
type ScannerLoader = Callable[[], Scanner | None]
type Revoked = Callable[[CandidateLike, str], str | None]
type Asker = Callable[[CandidateLike, GateOutcome], bool]


def load_wave_a_scanner() -> Scanner | None:
    """The wave-A scanner as a `Scanner`, or None when `yakiire.security` is absent.

    Only the absence of the security package or of the scanner module is "absent"; a module
    missing further down is a broken install, so that error propagates.
    """
    try:
        from yakiire.security import scanner
    except ModuleNotFoundError as exc:
        if exc.name in _SCANNER_MODULES:
            return None
        raise

    def scan(kind: str, tree: Path) -> ScanFacts:
        if kind == "plugin":
            plugin = scanner.scan_plugin(tree)
            return ScanFacts(
                level=plugin.recommendation.value,
                is_complete=plugin.is_complete,
                folder_hash=plugin.plugin.target.folder_hash,
                score=plugin.plugin.risk.score,
                findings=len(plugin.plugin.findings) + sum(len(s.findings) for s in plugin.skills),
            )
        result = scanner.scan_skill(tree)
        return ScanFacts(
            level=result.risk.recommendation.value,
            is_complete=result.completeness.is_complete,
            folder_hash=result.target.folder_hash,
            score=result.risk.score,
            findings=len(result.findings),
        )

    return scan


def installer_source_hash(candidate: CandidateLike) -> str:
    """The source hash computed here when no scan decides (D-X-8): the tree as published.

    A skill is hashed strictly (a symlink or special file is refused like a staged skill); a size
    cap is E_SKILL_TOO_LARGE.
    """
    if candidate.kind == "skill":
        return strict_folder_hash(candidate.tree)
    try:
        return folder_hash(candidate.tree)
    except HashRefused as exc:
        raise refusal_of(exc) from exc


def _deny(
    reason: str, observed: Mapping[str, object] | None = None, scanned_hash: str | None = None
) -> GateOutcome:
    return GateOutcome("deny", reason, observed=observed or {}, scanned_hash=scanned_hash)


def _outcome_of(facts: ScanFacts) -> GateOutcome:
    """The decision for one scan; anything that is not a complete SAFE or CAUTION is a deny."""
    observed: dict[str, object] = {
        "gate": "scanned",
        "level": facts.level,
        "score": facts.score,
        "findings": facts.findings,
        "source_sha256": facts.folder_hash,
    }
    digest = facts.folder_hash or None
    if facts.level == "DO_NOT_INSTALL":
        return _deny("do_not_install", observed, digest)
    if not facts.is_complete or digest is None:
        return _deny("scan_incomplete", observed, digest)
    if facts.level not in SCANNED_LEVELS:
        return _deny("scan_unrecognised", observed, digest)
    note = f"scan {facts.level}, score {facts.score}, {facts.findings} finding(s)"
    return GateOutcome("allow", "scanned", observed=observed, scanned_hash=digest, notes=(note,))


class ScanGate:
    """The interim gate: the wave-A scanner, `--no-scan` as a refused-or-asked loosening."""

    def __init__(
        self,
        *,
        no_scan: bool = False,
        load_scanner: ScannerLoader = load_wave_a_scanner,
        revoked: Revoked | None = None,
    ) -> None:
        self._no_scan = no_scan
        self._load_scanner = load_scanner
        self._revoked = revoked

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        if candidate.kind not in KINDS:
            return _deny("unsupported_kind", {"kind": candidate.kind})
        if self._no_scan:
            return self._unscanned(candidate, flagged=True)
        try:
            scan = self._load_scanner()
        except ImportError as exc:
            return _deny("scanner_broken", {"error": f"{type(exc).__name__}: {exc}"})
        if scan is None:
            return self._unscanned(candidate, flagged=False)
        try:
            facts = scan(candidate.kind, candidate.tree)
        except (YakiireError, OSError) as exc:
            return _deny("scan_failed", {"error": type(exc).__name__, "message": str(exc)})
        outcome = _outcome_of(facts)
        if outcome.decision == "allow" and outcome.scanned_hash is not None:
            return self._revocation(candidate, outcome.scanned_hash) or outcome
        return outcome

    def _revocation(self, candidate: CandidateLike, digest: str) -> GateOutcome | None:
        """A deny when the revocation hook lists `digest`, else None."""
        if self._revoked is None:
            return None
        listed = self._revoked(candidate, digest)
        if listed is None:
            return None
        return _deny("revoked", {"revoked": listed, "source_sha256": digest})

    def _unscanned(self, candidate: CandidateLike, *, flagged: bool) -> GateOutcome:
        tier = candidate.tier
        digest = installer_source_hash(candidate)
        revoked = self._revocation(candidate, digest)
        if revoked is not None:
            return revoked
        if flagged and tier != NO_SCAN_TIER:
            return _deny("no_scan_refused_for_tier", {"gate": "skipped", "tier": tier})
        observed: dict[str, object] = {"gate": "skipped", "source_sha256": digest, "tier": tier}
        if not flagged:
            return _deny(SCANNER_MISSING, observed)
        return GateOutcome(
            "ask",
            "no_scan_requires_approval",
            required={"approval": APPROVAL_OVERRIDE},
            observed=observed,
            warnings=(UNSCANNED_WARNING,),
        )


@dataclass(frozen=True, slots=True)
class GatedItem:
    """One item that passed the gate: the hash its stage must copy to, and whether it was asked."""

    candidate: CandidateLike
    outcome: GateOutcome
    source_sha256: str
    asked: bool


def _refusal(
    candidate: CandidateLike, outcome: GateOutcome, message: str, **extra: object
) -> InstallError:
    details: dict[str, object] = {
        "reason": outcome.reason,
        "decision": outcome.decision,
        "item": candidate.name,
        "kind": candidate.kind,
        "required": dict(outcome.required),
        "observed": dict(outcome.observed),
        **extra,
    }
    return install_error(
        "E_SECURITY_GATE", f"{candidate.kind} {candidate.name} {message}: {outcome.reason}", details
    )


def _source_hash(candidate: CandidateLike, outcome: GateOutcome) -> str:
    named = outcome.scanned_hash or outcome.observed.get("source_sha256")
    return named if isinstance(named, str) and named else installer_source_hash(candidate)


def gate_all(
    gate: InstallGate,
    candidates: Iterable[CandidateLike],
    asker: Asker | None = None,
    *,
    override: Asker | None = None,
) -> tuple[GatedItem, ...]:
    """Decide every candidate, then resolve the questions; raise E_SECURITY_GATE (exit 3) on a no.

    Pass 1 decides all candidates in order and raises at the first deny, so no question is asked
    once any item is denied. Pass 2 puts each `ask` to `asker`; without an asker (a run that
    cannot ask) an `ask` is a refusal, and an asker that returns False is a refusal. When
    `override` is given, an `ask` that only an override can answer goes to `override` and never
    to `asker`, so a blanket yes (`--yes`) cannot approve a `--no-scan`; without `override`
    such an `ask` is a refusal, like an `ask` without an asker.
    """
    decided: list[tuple[CandidateLike, GateOutcome]] = []
    for candidate in candidates:
        outcome = gate.decide(candidate)
        if outcome.decision == "deny":
            raise _refusal(candidate, outcome, "was refused by the security gate")
        decided.append((candidate, outcome))
    gated: list[GatedItem] = []
    for candidate, outcome in decided:
        asked = outcome.decision == "ask"
        answerer = override if outcome.requires_override else asker
        if asked and answerer is None:
            raise _refusal(
                candidate,
                outcome,
                "needs an approval a run that cannot ask does not have",
                interactive=False,
            )
        if asked and answerer is not None and not answerer(candidate, outcome):
            raise _refusal(candidate, outcome, "was declined", interactive=True)
        gated.append(GatedItem(candidate, outcome, _source_hash(candidate, outcome), asked))
    return tuple(gated)


def gate_then_apply[T](
    gate: InstallGate,
    candidates: Iterable[CandidateLike],
    apply: Callable[[GatedItem], T],
    asker: Asker | None = None,
    *,
    override: Asker | None = None,
) -> tuple[T, ...]:
    """`gate_all`, then `apply` each item in order: nothing is applied before every item passed."""
    gated = gate_all(gate, candidates, asker, override=override)
    return tuple(apply(item) for item in gated)

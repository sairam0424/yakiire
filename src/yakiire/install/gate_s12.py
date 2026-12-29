"""The real install gate: `yakiire.supplychain` behind the installer's `InstallGate` and
`LockVerifier` (S03 5.5, S12 5.6 and 5.7).

`S12Gate.decide` answers one candidate:

1. every identity of the candidate (`gate_identity`: each name with its asset kind, and each hash)
   is asked of the recorded revocations, whether or not a feed is configured, and of the policy,
   every name bare and as `name@origin`. The item's own name is one of them, and so are a plugin's
   folder and plugin.json names, its member skills and, for a skill at `<plugin>/skills/<name>`,
   that plugin. A `catalog`, when one is given, adds the names it has for the tree's path. A plugin
   whose plugin.json sets `skills` is a `scan_incomplete` deny, and so is a plugin.json or a
   SKILL.md that is read for these names and cannot be parsed;
2. the tree is scanned (a plugin as a whole: the worst band, complete only when every member is,
   the highest risk class);
3. `evaluate_install` decides with the effective policy and the approvals of the ledger. It gets
   `revocations=None` when no feed is configured, so freshness is judged only for a real feed.
   An allow of another tree hash than the one step 1 asked about is an `input_mismatch` deny.

The S12 policy is applied as it stands. An S12 `ask` is a `deny` here, because the installer takes
no approval: only an approval already in the ledger (this exact tree hash at this exact tier)
settles one. The installer supplies no provenance, so every candidate is judged at level 0; a
release commit or a candidate's own claim of a level does not raise it.

With the default policy and no recorded approval every tier is refused: always-on, core and domain
for provenance, external for want of an approval. Without a recorded approval, a SAFE, complete
item of tier domain is allowed only when `min_provenance.domain` is 0
(`<home>/security/policy.json`), and a catalog item has that tier only when `marketplace.max_tier`
(`<home>/local.yaml`) is domain or higher. With a recorded approval, a SAFE, complete item of tier
domain or external is allowed under the default policy. An approval settles no provenance refusal
of always-on or core.

`no_scan` and a missing scanner give `S12Gate` no scan, which is a deny at every tier, so an item
that was not scanned is never treated better than one that was.

`S12LockVerifier` answers with `verify_lock` for the one entry of the planned item,
over the release tree of that item (`catalog_trees` finds it): the folder hash of the tree must be
the planned source hash, and the hashes of its files are asked of the policy and the revocations.
The identities of step 1 are asked too, beside what the `skills` of the entry list. A tree with a
plugin.json or SKILL.md that step 1 refuses is a mismatch, and so is an item whose tree is not
found.

The engine modules are imported inside the functions, so importing this module loads no scanner,
no database and no policy.
"""

import re
from collections.abc import Callable, Collection, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Final

from yakiire.core.errors import YakiireError
from yakiire.core.folderhash import HashRefused
from yakiire.install.errors import install_error
from yakiire.install.gate import KINDS, SCANNER_MISSING, CandidateLike, GateOutcome
from yakiire.install.gate_identity import (
    Identities,
    Named,
    UncheckedTreeError,
    content_of,
    identities_of,
    refusal_of_identities,
)
from yakiire.install.seam import LockStatus

if TYPE_CHECKING:
    from yakiire.core.clock import Clock
    from yakiire.install.catalog_model import Catalog, CatalogPlugin, CatalogSkill
    from yakiire.security.models import PluginScanResult, ScanResult
    from yakiire.supplychain.gate import GateDecision
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lockfile import LockEntry
    from yakiire.supplychain.policy import Policy, Tier
    from yakiire.supplychain.resolver import ResolvedTree
    from yakiire.supplychain.views import ApprovalSource, RevocationView

# The reason of the deny when `no_scan` left the gate without a scan (the word `ScanGate` uses).
NO_SCAN_REFUSED: Final = "no_scan_refused_for_tier"
_SCANNER_MODULES: Final = frozenset({"yakiire.security", "yakiire.security.scanner"})
_SHA256: Final = re.compile(r"[0-9a-f]{64}")
_MS_PER_SECOND: Final = 1000
_SKILLS_LOCK: Final = "skills.lock"

type ResultScanner = Callable[[str, Path], "ScanResult"]
type ResultScannerLoader = Callable[[], ResultScanner | None]
# (`skills.lock` key, planned source hash) -> the release tree of that item, or None.
type PlannedTrees = Callable[[str, str], Path | None]


def whole_plugin(result: "PluginScanResult") -> "ScanResult":
    """One result for a plugin: its whole-tree scan, raised to the worst of its members."""
    tree = result.plugin
    classes = (tree.features.risk_class, *(each.features.risk_class for each in result.skills))
    return replace(
        tree,
        features=replace(tree.features, risk_class=max(classes)),
        risk=replace(tree.risk, recommendation=result.recommendation),
        completeness=replace(tree.completeness, is_complete=result.is_complete),
    )


def load_result_scanner() -> ResultScanner | None:
    """The scanner as a `ResultScanner`, or None when `yakiire.security` is absent. A module
    missing further down is a broken install, so that error propagates."""
    try:
        from yakiire.security import scanner
    except ModuleNotFoundError as exc:
        if exc.name in _SCANNER_MODULES:
            return None
        raise

    def scan(kind: str, tree: Path) -> "ScanResult":
        if kind == "plugin":
            return whole_plugin(scanner.scan_plugin(tree))
        return scanner.scan_skill(tree)

    return scan


def _about(decision: "GateDecision", digest: str | None) -> "GateDecision":
    """`decision`, or an `input_mismatch` deny when it allows another tree hash than `digest`,
    the one the revocations were asked about."""
    if decision.decision != "allow" or decision.scanned_hash == digest:
        return decision
    return replace(decision, decision="deny", reason="input_mismatch")


def _outcome_of(
    decision: "GateDecision", scan: "ScanResult | None", unscanned_reason: str
) -> GateOutcome:
    """The S12 decision as the installer reads it: only a scanned `allow` is an allow."""
    observed: dict[str, object] = {
        **decision.observed,
        "gate": "skipped" if scan is None else "scanned",
        "source_sha256": decision.scanned_hash,
    }
    if scan is None or decision.decision != "allow":
        reason = decision.reason
        if scan is None and reason == "scan_incomplete":
            reason = unscanned_reason
        return GateOutcome(
            "deny",
            reason,
            required=decision.required,
            observed=observed,
            scanned_hash=decision.scanned_hash,
        )
    note = (
        f"scan {scan.risk.recommendation.value}, score {scan.risk.score}, "
        f"{len(scan.findings)} finding(s)"
    )
    return GateOutcome(
        "allow",
        decision.reason,
        required=decision.required,
        observed=observed,
        scanned_hash=decision.scanned_hash,
        notes=(note,),
    )


class S12Gate:
    """An `InstallGate` over `evaluate_install`.

    `store` is the view of the revocation store (None: there is no store, so nothing is recorded).
    `feed_configured` says whether a feed is set up: only then is its age judged, and a configured
    feed that was never fetched is stale. A store or ledger that cannot be read raises.
    `policy_warnings` are the notes of the project policy merge, for the caller to print.
    `catalog` is used to look up, by tree path, the names it has for an item.
    """

    def __init__(
        self,
        *,
        policy: "Policy",
        approvals: "ApprovalSource",
        clock: "Clock",
        store: "RevocationView | None" = None,
        feed_configured: bool = False,
        no_scan: bool = False,
        load_scanner: ResultScannerLoader = load_result_scanner,
        policy_warnings: tuple[str, ...] = (),
        catalog: "Catalog | None" = None,
    ) -> None:
        self._policy = policy
        self._approvals = approvals
        self._clock = clock
        self._store = store
        self._feed_configured = feed_configured
        self._no_scan = no_scan
        self._load_scanner = load_scanner
        self.policy_warnings = policy_warnings
        self._catalog = catalog

    def _view(self) -> "RevocationView":
        if self._store is not None:
            return self._store
        from yakiire.supplychain.lock_verify_cmd import EmptyRevocations

        return EmptyRevocations()

    def _identities(self, candidate: CandidateLike) -> Identities:
        return identities_of(
            candidate.kind,
            candidate.name,
            candidate.origin,
            candidate.tree,
            catalog=self._catalog,
            stated=getattr(candidate, "member_hashes", ()),
        )

    def revoked(self, candidate: CandidateLike, digest: str) -> str | None:
        """The `gate.Revoked` hook over the same store and policy, the type `MemberRevocationGate`
        and sync take. For a member hash that the candidate states, that hash is asked with the
        candidate's own name and origin; for any other digest, every identity of the candidate is
        asked with it. When `identities_of` raises, the answer is `unchecked:<word>`.
        """
        try:
            if digest in getattr(candidate, "member_hashes", ()):
                own = Named(candidate.kind, candidate.name)
                found = Identities(candidate.origin, (own,), digest)
            else:
                found = self._identities(candidate)
                found = replace(found, others=(*found.others, digest))
        except (HashRefused, OSError):
            return "unchecked:tree_unhashable"
        except UncheckedTreeError as exc:
            return f"unchecked:{exc}"
        return refusal_of_identities(self._view(), self._policy, found)

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        from yakiire.supplychain.policy import TIERS

        if candidate.kind not in KINDS:
            return GateOutcome("deny", "unsupported_kind", observed={"kind": candidate.kind})
        tier = next((each for each in TIERS if each == candidate.tier), None)
        if tier is None:
            return GateOutcome("deny", "unknown_tier", observed={"tier": candidate.tier})
        try:
            found = self._identities(candidate)
            refused = refusal_of_identities(self._view(), self._policy, found)
        except (HashRefused, OSError) as exc:
            unlisted = {"error": type(exc).__name__}
            return GateOutcome("deny", "tree_unhashable", observed=unlisted)
        except UncheckedTreeError as exc:
            digest = content_of(candidate.tree)[0]
            seen = {"tier": tier, "unchecked": str(exc), "source_sha256": digest}
            return GateOutcome("deny", "scan_incomplete", observed=seen, scanned_hash=digest)
        digest = found.digest
        if refused is not None:
            observed: dict[str, object] = {
                "tier": tier,
                "revoked": refused,
                "source_sha256": digest,
            }
            return GateOutcome("deny", "revoked", observed=observed, scanned_hash=digest)
        scan: ScanResult | None = None
        if not self._no_scan:
            try:
                scanner = self._load_scanner()
                scan = None if scanner is None else scanner(candidate.kind, candidate.tree)
            except ImportError as exc:
                broken = {"error": f"{type(exc).__name__}: {exc}"}
                return GateOutcome("deny", "scanner_broken", observed=broken)
            except (YakiireError, OSError) as exc:
                failed = {"error": type(exc).__name__, "message": str(exc)}
                return GateOutcome("deny", "scan_failed", observed=failed)
        decision = self._evaluate(candidate, tier, found.members, scan)
        unscanned = NO_SCAN_REFUSED if self._no_scan else SCANNER_MISSING
        return _outcome_of(_about(decision, digest), scan, unscanned)

    def _evaluate(
        self,
        candidate: CandidateLike,
        tier: "Tier",
        members: tuple[str, ...],
        scan: "ScanResult | None",
    ) -> "GateDecision":
        from yakiire.supplychain.gate import InstallCandidate, SourceRef, evaluate_install

        subject = InstallCandidate(
            kind="plugin" if candidate.kind == "plugin" else "skill",
            name=candidate.name,
            origin=candidate.origin,
            tier=tier,
            tree=candidate.tree,
            version=candidate.version,
            source=SourceRef(type="marketplace"),
            provenance=None,
            member_hashes=members,
        )
        return evaluate_install(
            subject,
            policy=self._policy,
            ledger=self._approvals,
            scan=scan,
            now=datetime.fromtimestamp(self._clock.now_ms() / _MS_PER_SECOND, tz=UTC),
            revocations=self._view() if self._feed_configured else None,
        )


class _PlannedSource:
    """The resolver `S12LockVerifier` gives `verify_lock`: the release tree of the planned item,
    expected to hold the planned source hash both as its source and as its content. `verify_lock`
    reads it once, so the file hashes it asks about are those of the folder hash it compared."""

    def __init__(self, tree: Path, source_sha256: str) -> None:
        self._tree = tree
        self._source = source_sha256

    def paths(self, entry: "LockEntry") -> Sequence["ResolvedTree"]:
        from yakiire.supplychain.resolver import ResolvedTree

        return (ResolvedTree(self._tree, None, self._source, self._source),)


def _matching(catalog: "Catalog", skill_key: str, source_sha256: str) -> Iterator[Path]:
    """The release tree of each skill or plugin that `skill_key` names and whose source hash is
    `source_sha256`."""
    kind, _, named = skill_key.partition(":")
    name, _, marketplace = named.rpartition("@")
    if marketplace != catalog.name:
        return
    nodes: Sequence[CatalogSkill | CatalogPlugin] = catalog.skills_named(name)
    if kind == "plugin":
        plugin = catalog.plugin(name)
        nodes = () if plugin is None else (plugin,)
    for node in nodes:
        try:
            if catalog.source_sha256(node) == source_sha256:
                yield node.path
        except (HashRefused, OSError):
            continue


def catalog_trees(catalog: "Catalog") -> PlannedTrees:
    """The `PlannedTrees` lookup over the release trees of `catalog`: the skill or plugin that a
    `skills.lock` key names and whose source hash is the planned one, else None."""

    def find(skill_key: str, source_sha256: str) -> Path | None:
        return next(_matching(catalog, skill_key, source_sha256), None)

    return find


class S12LockVerifier:
    """A `LockVerifier` over `skills.lock`: `absent` (no file), `unlocked` (no entry under this
    key), `match` when `trees` finds the planned tree and `verify_lock` agrees with the entry
    over it, else `mismatch` (no tree, another folder hash, a link, revoked, forbidden, below the
    required provenance or scanned with older rules). Every identity of the item is asked too
    (step 1 of the module notes): a revoked or forbidden one, or a plugin.json or SKILL.md that
    step 1 refuses, is a `mismatch`. With a catalog, every tree that the key and the source hash
    name is asked."""

    def __init__(
        self,
        lock_file: Path,
        *,
        trees: PlannedTrees,
        policy: "Policy",
        store: "RevocationView | None" = None,
        ruleset_version: str | None = None,
        catalog: "Catalog | None" = None,
    ) -> None:
        self._lock_file = lock_file
        self._trees = trees
        self._policy = policy
        self._store = store
        self._ruleset_version = ruleset_version
        self._catalog = catalog

    def _identities(self, entry: "LockEntry", tree: Path) -> Identities:
        return identities_of(
            entry.kind,
            entry.name,
            entry.origin,
            tree,
            catalog=self._catalog,
            stated=tuple((entry.skills or {}).values()),
        )

    def check(self, skill_key: str, source_sha256: str) -> LockStatus:
        from yakiire.security.models import RULESET_VERSION
        from yakiire.supplychain.errors import LockCorrupt
        from yakiire.supplychain.lock_verify_cmd import EmptyRevocations
        from yakiire.supplychain.lockfile import Lockfile, load_lock
        from yakiire.supplychain.verify import verify_lock

        try:
            lock = load_lock(self._lock_file)
        except FileNotFoundError:
            return "absent"
        except LockCorrupt as exc:
            raise install_error(
                "E_FROZEN_MISMATCH",
                f"{_SKILLS_LOCK} cannot be read as a lock file",
                {"file": _SKILLS_LOCK, "reason": "unreadable"},
            ) from exc
        entry = lock.entries.get(skill_key)
        if entry is None:
            return "unlocked"
        if _SHA256.fullmatch(source_sha256) is None:
            return "mismatch"
        tree = self._trees(skill_key, source_sha256)
        if tree is None:
            return "mismatch"
        # two plugins can hold the same bytes under one name: a catalog tells every holder
        alike = () if self._catalog is None else _matching(self._catalog, skill_key, source_sha256)
        try:
            found = tuple(self._identities(entry, each) for each in dict.fromkeys((tree, *alike)))
        except (HashRefused, OSError, UncheckedTreeError):
            return "mismatch"
        revocations = EmptyRevocations() if self._store is None else self._store
        report = verify_lock(
            Lockfile(entries={skill_key: entry}),
            _PlannedSource(tree, source_sha256),
            self._policy,
            revocations=revocations,
            ruleset_version=self._ruleset_version or RULESET_VERSION,
        )
        # the skills of a plugin have no row of their own: the plugin tree holds them
        agreed = all(
            each.status == "ok" or (each.status == "missing" and each.skill is not None)
            for each in report.findings
        )
        refused = any(refusal_of_identities(revocations, self._policy, each) for each in found)
        return "match" if agreed and not refused else "mismatch"


@dataclass(frozen=True, slots=True)
class _Inputs:
    policy: "Policy"
    warnings: tuple[str, ...]
    approvals: "ApprovalSource"
    store: "RevocationView | None"


@contextmanager
def _inputs(home: Path, deps: "LockDeps", configured_feeds: Collection[str]) -> Iterator[_Inputs]:
    """What both bindings read of the owner's home, the way the lock commands read it: the
    effective policy, then the ledger and the revocation store, opened read-only."""
    from yakiire.supplychain.lock_context import (
        EmptyApprovals,
        load_effective_policy,
        open_ledger,
        read_home,
    )
    from yakiire.supplychain.revocation import StoreRevocations

    checked = read_home(home, deps)
    policy, warnings = load_effective_policy(checked, deps.cwd, euid=deps.euid)
    handle = None if checked is None else open_ledger(checked, deps, write=False)
    if handle is None:
        yield _Inputs(policy, warnings, EmptyApprovals(), None)
        return
    try:
        store = StoreRevocations(handle.conn, deps.clock, configured_feeds=configured_feeds)
        yield _Inputs(policy, warnings, handle.ledger, store)
    finally:
        handle.close()


@contextmanager
def open_gate(
    home: Path,
    deps: "LockDeps",
    *,
    configured_feeds: Collection[str] = (),
    no_scan: bool = False,
    catalog: "Catalog | None" = None,
) -> Iterator[S12Gate]:
    """An `S12Gate` over the yakiire `home`, closed on exit. `configured_feeds` are the feed state
    keys that are set up (none: no feed). A home that does not exist yet has no approval and
    nothing revoked; nothing is created. `catalog` is used to look up, by tree path,
    the names it has for an item."""
    with _inputs(home, deps, configured_feeds) as found:
        yield S12Gate(
            policy=found.policy,
            approvals=found.approvals,
            clock=deps.clock,
            store=found.store,
            feed_configured=bool(configured_feeds),
            no_scan=no_scan,
            policy_warnings=found.warnings,
            catalog=catalog,
        )


@contextmanager
def open_lock_verifier(
    lock_file: Path,
    home: Path,
    deps: "LockDeps",
    *,
    trees: PlannedTrees,
    catalog: "Catalog | None" = None,
) -> Iterator[S12LockVerifier]:
    """An `S12LockVerifier` for `lock_file` with the policy and revocations of `home`. `trees`
    finds the release tree of a planned item (`catalog_trees(catalog)`); `catalog` is used to look
    up, by tree path, the names it has for the item."""
    with _inputs(home, deps, ()) as found:
        yield S12LockVerifier(
            lock_file, trees=trees, policy=found.policy, store=found.store, catalog=catalog
        )

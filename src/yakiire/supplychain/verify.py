"""`verify_lock`: does what is installed still match what was approved (S12 5.7)?

Per entry the resolver names the trees; per tree `source_sha256` is compared with the lock (the
installed copy came from content the lock never approved: `drift`/`source_changed`) and the hash
of the disk with `installed_sha256` (a local edit: `drift`/`installed_modified`). The lock's
`folder_hash` is never compared with the disk, because the two differ for any skill with
`yakiire-evals/` or an agent overlay. The tree is read once, as a manifest: a symlink, a named pipe
or another special file in an installed tree, or an installed root that is itself a symlink, is
`drift`/`installed_modified` too, because the folder hash does not see links (S12G-7) and the gate
never lets a tree with links in. The other statuses are `missing`, `refused` (the tree cannot be
hashed), `revoked` (the revocation view, or the policy forbids the asset),
`provenance_below_policy`, `scan_stale`, `tier_changed`, `commit_mismatch` and `unlocked`.

An entry has one finding per problem and an `ok` finding only when it has none. The revocation
view is a required argument and an unreadable store raises (S12G-6): "none revoked" is never the
default. `--frozen` is `exit_code(frozen=True)`: any status but `ok` is 1. Nothing is repaired, no
file is written and no ledger event is made here; the command around this function does that.
Standard library only.
"""

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, Literal

from yakiire.core.folderhash import HashRefused, TreeManifest, tree_manifest
from yakiire.supplychain.lockfile import LockEntry, Lockfile
from yakiire.supplychain.policy import AssetView, Policy, Tier, sanction_for
from yakiire.supplychain.resolver import LockResolver, ResolvedTree
from yakiire.supplychain.views import RevocationView

__all__ = [
    "REASONS",
    "STATUSES",
    "CatalogRecord",
    "VerifyFinding",
    "VerifyReport",
    "verify_lock",
]

type Status = Literal[
    "ok",
    "drift",
    "missing",
    "refused",
    "revoked",
    "provenance_below_policy",
    "scan_stale",
    "tier_changed",
    "commit_mismatch",
    "unlocked",
]
type Reason = Literal["source_changed", "installed_modified"]
type Detail = Mapping[str, str | int]

STATUSES: Final[tuple[Status, ...]] = (
    "ok",
    "drift",
    "missing",
    "refused",
    "revoked",
    "provenance_below_policy",
    "scan_stale",
    "tier_changed",
    "commit_mismatch",
    "unlocked",
)
REASONS: Final[tuple[Reason, ...]] = ("source_changed", "installed_modified")
_LOCK_VERSION_RE: Final = re.compile(r"[0-9]+(?:\.[0-9]+){0,3}", re.ASCII)
_VERSION_WIDTH: Final = 4


@dataclass(frozen=True, slots=True)
class CatalogRecord:
    """What the marketplace catalog says today about a locked asset: its tier and its commit."""

    tier: Tier
    sha: str | None


@dataclass(frozen=True, slots=True)
class VerifyFinding:
    """One result. `detail` holds only counts, enum words and hashes, never file content."""

    key: str
    status: Status
    reason: Reason | None = None
    skill: str | None = None
    detail: Detail = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "detail", MappingProxyType(dict(self.detail)))


@dataclass(frozen=True, slots=True)
class VerifyReport:
    findings: tuple[VerifyFinding, ...]

    @property
    def ok(self) -> bool:
        return all(f.status == "ok" for f in self.findings)

    def exit_code(self, *, frozen: bool) -> int:
        """`--frozen` makes any non-`ok` status exit 1; without it this function reports 0 and the
        command decides what else to do."""
        return 1 if frozen and not self.ok else 0


@dataclass(slots=True)
class _Seen:
    """What the trees of one entry showed: the file hashes, for the revocation check."""

    files: set[str] = field(default_factory=set)


def _versions(text: str) -> tuple[int, ...] | None:
    if _LOCK_VERSION_RE.fullmatch(text) is None:
        return None
    numbers = tuple(int(part) for part in text.split("."))
    return numbers + (0,) * (_VERSION_WIDTH - len(numbers))


def _is_stale(recorded: str, current: str) -> bool:
    """A recorded ruleset older than the current one, or one that cannot be read, is stale."""
    now = _versions(current)
    if now is None:
        raise ValueError("the current ruleset version is not a dotted number")
    before = _versions(recorded)
    return before is None or before < now


def _row_findings(
    key: str, entry: LockEntry, row: ResolvedTree, seen: _Seen
) -> list[VerifyFinding]:
    expected = entry.folder_hash if row.skill is None else (entry.skills or {}).get(row.skill)
    if expected is None:
        return [VerifyFinding(key, "unlocked", skill=row.skill)]
    found: list[VerifyFinding] = []
    if row.source_sha256 != expected:
        found.append(VerifyFinding(key, "drift", "source_changed", row.skill))
    if row.path.is_symlink():
        found.append(VerifyFinding(key, "drift", "installed_modified", row.skill, {"links": 1}))
        return found
    if not row.path.is_dir():
        found.append(VerifyFinding(key, "missing", skill=row.skill))
        return found
    try:
        manifest: TreeManifest = tree_manifest(row.path)
    except HashRefused as exc:
        found.append(
            VerifyFinding(key, "refused", skill=row.skill, detail={"reason": exc.reason.value})
        )
        return found
    seen.files.update(f.sha256 for f in manifest.files)
    links = len(manifest.symlinks) + len(manifest.special)
    if manifest.folder_hash != row.installed_sha256 or links:
        detail: Detail = {"links": links} if links else {}
        found.append(VerifyFinding(key, "drift", "installed_modified", row.skill, detail))
    return found


def _tree_findings(
    key: str, entry: LockEntry, resolver: LockResolver, seen: _Seen
) -> list[VerifyFinding]:
    rows = tuple(resolver.paths(entry))
    if not rows:
        return [VerifyFinding(key, "missing")]
    found: list[VerifyFinding] = []
    for row in rows:
        found.extend(_row_findings(key, entry, row, seen))
    present = {row.skill for row in rows if row.skill is not None}
    for skill in sorted(set(entry.skills or {}) - present):
        found.append(VerifyFinding(key, "missing", skill=skill))
    return found


def _revoked(
    key: str, entry: LockEntry, policy: Policy, revocations: RevocationView, seen: _Seen
) -> VerifyFinding | None:
    skills = dict(entry.skills or {})
    asset = AssetView(
        asset_kind=entry.kind,
        name=entry.name,
        catalog_id=f"{entry.name}@{entry.origin}",
        skill_sha256s=(entry.folder_hash, *skills.values()),
        file_sha256s=tuple(sorted(seen.files)),
        origin=entry.origin,
        signer_identity=entry.provenance.identity,
    )
    if sanction_for(asset, policy) == "forbidden":
        return VerifyFinding(key, "revoked", detail={"source": "policy"})
    hit = revocations.is_revoked(
        skill_sha256=entry.folder_hash,
        file_sha256s=tuple(sorted(seen.files)),
        name=entry.name,
        asset_kind=entry.kind,
        origin=entry.origin,
        identity=entry.provenance.identity,
    )
    for digest in skills.values():
        if hit is not None:
            break
        hit = revocations.is_revoked(
            skill_sha256=digest,
            file_sha256s=(),
            name=None,
            asset_kind=None,
            origin=None,
            identity=None,
        )
    if hit is None:
        return None
    return VerifyFinding(key, "revoked", detail={"kind": hit.kind, "source": hit.source})


def _entry_findings(
    key: str,
    entry: LockEntry,
    resolver: LockResolver,
    policy: Policy,
    revocations: RevocationView,
    ruleset_version: str,
    catalog: Mapping[str, CatalogRecord] | None,
) -> list[VerifyFinding]:
    seen = _Seen()
    found = _tree_findings(key, entry, resolver, seen)
    revoked = _revoked(key, entry, policy, revocations, seen)
    if revoked is not None:
        found.append(revoked)
    if entry.provenance.level < policy.required_provenance(entry.approved_at_tier):
        detail: Detail = {"recorded": entry.provenance.level}
        found.append(VerifyFinding(key, "provenance_below_policy", detail=detail))
    if _is_stale(entry.scan.ruleset_version, ruleset_version):
        found.append(VerifyFinding(key, "scan_stale"))
    record = None if catalog is None else catalog.get(key)
    if record is not None and record.tier != entry.approved_at_tier:
        found.append(VerifyFinding(key, "tier_changed", detail={"catalog": record.tier}))
    commit = entry.source.commit
    if (
        record is not None
        and record.sha is not None
        and commit is not None
        and record.sha != commit
    ):
        found.append(VerifyFinding(key, "commit_mismatch"))
    return found or [VerifyFinding(key, "ok")]


def _order(finding: VerifyFinding) -> tuple[str, int, str, str]:
    return (finding.key, STATUSES.index(finding.status), finding.reason or "", finding.skill or "")


def verify_lock(
    lock: Lockfile,
    resolver: LockResolver,
    policy: Policy,
    *,
    revocations: RevocationView,
    ruleset_version: str,
    catalog: Mapping[str, CatalogRecord] | None = None,
    installed: Collection[str] = (),
) -> VerifyReport:
    """Check every entry of `lock` and every key in `installed` that the lock does not hold.

    `revocations` and `ruleset_version` (the current one) are required. `catalog` maps a key to what
    the marketplace says now (None: no catalog, so no tier or commit check). `installed` are the
    keys of the items found installed, for `unlocked`. A store that cannot be read raises."""
    findings: list[VerifyFinding] = []
    for key, entry in lock.entries.items():
        findings.extend(
            _entry_findings(key, entry, resolver, policy, revocations, ruleset_version, catalog)
        )
    findings.extend(VerifyFinding(key, "unlocked") for key in set(installed) - set(lock.entries))
    return VerifyReport(tuple(sorted(findings, key=_order)))

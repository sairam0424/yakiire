"""`lock verify` (wave 2, S12-C, unit U11): drift and revocation findings with their side effects.

Contract sections 3, 6, 8 and 9. The command calls `verify.verify_lock` and prints one line (or one
JSON object) per finding. It repairs nothing and never writes `skills.lock`.

TREES. The resolver is `deps.resolver` (the installer seam) when it is set, else a
`SourceTreeResolver` over `--root`; neither is `ResolverUnavailable` (exit 2, nothing on standard
output). `--offline` is accepted and does nothing, because this build never uses the network.
`--rescan` is `RescanUnavailable` until wave 3. `--quick` drops the `scan_stale` findings; an entry
whose only finding was `scan_stale` is then shown as `ok`. `--frozen` is `VerifyReport.exit_code`.

FACTS READ FROM `verify.py`. A `source_changed` drift has an empty detail, an `installed_modified`
one has `{links: n}` or nothing, a store-sourced `revoked` finding has `{kind, source}` and a
policy-sourced one `{source: policy}` only. So the hashes and the revocation value are recovered
here, not read from the finding:

- expected hash: `entry.folder_hash`, or `entry.skills[skill]` for a per-skill finding;
- observed hash: for `source_changed` the `source_sha256` of the resolved tree; for
  `installed_modified` the hash of the tree on disk, None when its root is a link, not a folder or
  cannot be hashed (PROPOSAL, reversible: a tree whose only difference is a link hashes like the
  approved one, so expected and observed can be equal there);
- the revocation hit: the revocation view is wrapped by `RecordingRevocations`, which keeps every
  hit that a call returned together with the arguments of the call. A store-sourced finding of the
  entry E takes the FIRST recorded hit whose call had `skill_sha256 == E.folder_hash`,
  `name == E.name`, `origin == E.origin` and `asset_kind == E.kind`, else the first whose
  `skill_sha256` is one of the per-skill hashes of E. The kind of that hit must be the kind of the
  finding; if no hit matches, or the kind differs, `VerifyAttributionError` stops the command
  BEFORE any row or event (exit 2, `internal error (VerifyAttributionError)`).

SIDE EFFECTS happen only when there are findings that need them, and only after every finding was
planned, so a planning failure writes nothing. For each `drift` finding, in order: the ledger
`drift` row (`{reason}` plus `observed` when known), THEN `security.integrity.drift` when the
observed hash is known. For each store-sourced `revoked` finding: `security.revocation.hit` and no
row. A policy-sourced `revoked` finding shows and publishes nothing. A run with neither writes
nothing and creates nothing: the home is opened with `read_home`, the store read-only and a missing
store is an empty one. The ledger is opened with `write_home` (`ensure_safe_home`) only when a
drift row is to be written. A failed ledger write exits 2 `ledger_write_failed`; the rows and
events before it stay.

Standard library, `lock_errors`, `lock_read` and `render` at the top level; the engine and `typer`
are imported inside the functions (contract section 10).
"""

from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

from yakiire.supplychain.errors import StoreError
from yakiire.supplychain.lock_errors import (
    LedgerWriteFailed,
    RescanUnavailable,
    ResolverUnavailable,
)
from yakiire.supplychain.lock_read import CommandResult
from yakiire.supplychain.render import compact_json, plain_text, safe

if TYPE_CHECKING:
    import typer

    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lock_txn import LedgerAppender
    from yakiire.supplychain.lockfile import LockEntry, Lockfile
    from yakiire.supplychain.resolver import LockResolver, ResolvedTree
    from yakiire.supplychain.verify import VerifyFinding
    from yakiire.supplychain.views import RevocationHit, RevocationView

__all__ = [
    "EmptyRevocations",
    "HitRecord",
    "RecordingResolver",
    "RecordingRevocations",
    "VerifyAttributionError",
    "attribute_hit",
    "register",
    "run_verify",
]

HASH_SCHEME: Final = "sha256:"
EXIT_FROZEN: Final = 1
STATUS_SCAN_STALE: Final = "scan_stale"
_NO_ENTRIES: Final = "nothing is locked\n"
_DRIFT_EVENT: Final = "drift"
_MISSING_PLAN: Final = "the finding names no entry or no hash of the lock"


class VerifyAttributionError(RuntimeError):
    """A revoked finding could not be matched to a revocation hit. A defect, never user input:
    `lock_errors.describe` prints it as `internal error (VerifyAttributionError)`."""


@dataclass(frozen=True, slots=True)
class HitRecord:
    """One call of the revocation view that returned a hit, with what the call asked about."""

    skill_sha256: str | None
    name: str | None
    asset_kind: str | None
    origin: str | None
    hit: "RevocationHit"


class EmptyRevocations:
    """The revocation view of a home with no store: nothing is revoked because nothing was ever
    recorded. A store that exists but cannot be read is an error, never this view."""

    @property
    def feed_age_hours(self) -> float | None:
        return None

    def is_revoked(
        self,
        *,
        skill_sha256: str | None,
        file_sha256s: Collection[str],
        name: str | None,
        asset_kind: str | None,
        origin: str | None,
        identity: str | None,
    ) -> "RevocationHit | None":
        return None


class RecordingRevocations:
    """A `RevocationView` that asks `inner` and keeps every call that returned a hit."""

    def __init__(self, inner: "RevocationView") -> None:
        self._inner = inner
        self.records: list[HitRecord] = []

    @property
    def feed_age_hours(self) -> float | None:
        return self._inner.feed_age_hours

    def is_revoked(
        self,
        *,
        skill_sha256: str | None,
        file_sha256s: Collection[str],
        name: str | None,
        asset_kind: str | None,
        origin: str | None,
        identity: str | None,
    ) -> "RevocationHit | None":
        hit = self._inner.is_revoked(
            skill_sha256=skill_sha256,
            file_sha256s=file_sha256s,
            name=name,
            asset_kind=asset_kind,
            origin=origin,
            identity=identity,
        )
        if hit is not None:
            self.records.append(HitRecord(skill_sha256, name, asset_kind, origin, hit))
        return hit


class RecordingResolver:
    """A `LockResolver` that keeps the trees it returned for each key, so they are asked once."""

    def __init__(self, inner: "LockResolver") -> None:
        self._inner = inner
        self.rows: dict[str, tuple[ResolvedTree, ...]] = {}

    def paths(self, entry: "LockEntry") -> "Sequence[ResolvedTree]":
        rows = tuple(self._inner.paths(entry))
        self.rows[entry.key] = rows
        return rows


def attribute_hit(
    entry: "LockEntry", finding: "VerifyFinding", records: Sequence[HitRecord]
) -> "RevocationHit":
    """The recorded hit behind the store-sourced revoked `finding` of `entry` (module text)."""
    chosen = next(
        (
            each
            for each in records
            if each.skill_sha256 == entry.folder_hash
            and each.name == entry.name
            and each.origin == entry.origin
            and each.asset_kind == entry.kind
        ),
        None,
    )
    if chosen is None:
        digests = frozenset((entry.skills or {}).values())
        chosen = next((each for each in records if each.skill_sha256 in digests), None)
    if chosen is None or chosen.hit.kind != finding.detail.get("kind"):
        raise VerifyAttributionError("no recorded revocation hit matches the revoked finding")
    return chosen.hit


# --- the plan: what each finding asks to be written and published -------------------------------


@dataclass(frozen=True, slots=True)
class _Drift:
    index: int
    key: str
    tier: str
    reason: str
    expected: str
    observed: str | None


@dataclass(frozen=True, slots=True)
class _Hit:
    index: int
    key: str
    kind: str
    value: str


@dataclass(frozen=True, slots=True)
class _Plan:
    effects: tuple[_Drift | _Hit, ...] = field(default_factory=tuple)

    def drift_at(self, index: int) -> _Drift | None:
        return next(
            (each for each in self.effects if isinstance(each, _Drift) and each.index == index),
            None,
        )

    @property
    def has_drift(self) -> bool:
        return any(isinstance(each, _Drift) for each in self.effects)


def _expected(entry: "LockEntry", skill: str | None) -> str:
    digest = entry.folder_hash if skill is None else (entry.skills or {}).get(skill)
    if digest is None:
        raise VerifyAttributionError(_MISSING_PLAN)
    return digest


def _observed(finding: "VerifyFinding", rows: Sequence["ResolvedTree"]) -> str | None:
    from yakiire.core.folderhash import skill_sha256

    row = next((each for each in rows if each.skill == finding.skill), None)
    if row is None:
        return None
    if finding.reason == "source_changed":
        return row.source_sha256
    if row.path.is_symlink() or not row.path.is_dir():
        return None
    return skill_sha256(row.path)


def _plan(
    findings: "Sequence[VerifyFinding]",
    lock: "Lockfile",
    resolver: RecordingResolver,
    revocations: RecordingRevocations,
) -> _Plan:
    effects: list[_Drift | _Hit] = []
    for index, finding in enumerate(findings):
        entry = lock.entries.get(finding.key)
        if entry is None:
            continue
        if finding.status == "drift" and finding.reason is not None:
            observed = _observed(finding, resolver.rows.get(finding.key, ()))
            effects.append(
                _Drift(
                    index,
                    finding.key,
                    entry.approved_at_tier,
                    finding.reason,
                    _expected(entry, finding.skill),
                    observed,
                )
            )
        elif finding.status == "revoked" and "kind" in finding.detail:
            hit = attribute_hit(entry, finding, revocations.records)
            effects.append(_Hit(index, finding.key, hit.kind, hit.value))
    return _Plan(tuple(effects))


# --- the effects --------------------------------------------------------------------------------


def _apply(plan: _Plan, deps: "LockDeps", home_opt: Path | None) -> None:
    """Write the drift rows and publish the events, in the order of the findings."""
    if not plan.effects:
        return
    if not plan.has_drift:
        for effect in plan.effects:
            if isinstance(effect, _Hit):
                _publish_hit(deps, effect)
        return
    from yakiire.supplychain.ledger import resolve_actor
    from yakiire.supplychain.lock_context import open_ledger, resolve_home, write_home

    actor = plain_text("actor", resolve_actor(None, deps.environ))
    home = write_home(resolve_home(home_opt, deps), deps)
    handle = open_ledger(home, deps, write=True)
    if handle is None:
        raise StoreError("ledger", "the ledger could not be opened for writing")
    try:
        for effect in plan.effects:
            if isinstance(effect, _Hit):
                _publish_hit(deps, effect)
                continue
            _append_drift(handle.ledger, effect, actor)
            if effect.observed is not None:
                _publish_drift(deps, effect.observed, effect)
    finally:
        handle.close()


def _append_drift(ledger: "LedgerAppender", effect: _Drift, actor: str) -> None:
    detail: dict[str, object] = {"reason": effect.reason}
    if effect.observed is not None:
        detail["observed"] = effect.observed
    try:
        ledger.append(
            _DRIFT_EVENT,
            effect.key,
            folder_hash=effect.expected,
            tier=effect.tier,
            actor=actor,
            detail=detail,
        )
    except StoreError as error:
        raise LedgerWriteFailed("", str(error)) from error


def _publish_drift(deps: "LockDeps", observed: str, effect: _Drift) -> None:
    from yakiire.supplychain import events

    payload = events.integrity_drift(
        key=effect.key, expected_hash=effect.expected, observed_hash=observed
    )
    events.publish(deps.sink, events.INTEGRITY_DRIFT, payload)


def _publish_hit(deps: "LockDeps", effect: _Hit) -> None:
    from yakiire.supplychain import events

    payload = events.revocation_hit(kind=effect.kind, value=effect.value, subject_key=effect.key)
    events.publish(deps.sink, events.REVOCATION_HIT, payload)


# --- the report ---------------------------------------------------------------------------------


def _without_stale(findings: "Sequence[VerifyFinding]") -> "tuple[VerifyFinding, ...]":
    """`--quick`: the findings but `scan_stale`; an entry left with none is `ok`."""
    from yakiire.supplychain.verify import VerifyFinding

    kept = [each for each in findings if each.status != STATUS_SCAN_STALE]
    stale = {each.key for each in findings if each.status == STATUS_SCAN_STALE}
    now_clean = sorted(stale - {each.key for each in kept})
    kept.extend(VerifyFinding(key, "ok") for key in now_clean)
    return tuple(sorted(kept, key=lambda each: each.key))


def _entry_object(finding: "VerifyFinding", drift: _Drift | None) -> dict[str, object]:
    row: dict[str, object] = {"key": safe(finding.key), "status": finding.status}
    if finding.reason is not None:
        row["reason"] = finding.reason
    if finding.skill is not None:
        row["skill"] = safe(finding.skill)
    if drift is not None:
        row["expected"] = safe(HASH_SCHEME + drift.expected)
        if drift.observed is not None:
            row["observed"] = safe(HASH_SCHEME + drift.observed)
    return row


def _line(row: dict[str, object]) -> str:
    parts = [str(row["key"]), str(row["status"])]
    if "reason" in row:
        parts.append(str(row["reason"]))
    if "skill" in row:
        parts.append(f"skill={row['skill']}")
    return "  ".join(parts)


def _report(
    findings: "Sequence[VerifyFinding]", plan: _Plan, *, frozen: bool, as_json: bool
) -> tuple[int, str]:
    from yakiire.supplychain.verify import VerifyReport

    report = VerifyReport(tuple(findings))
    code = report.exit_code(frozen=frozen)
    rows = [_entry_object(each, plan.drift_at(index)) for index, each in enumerate(findings)]
    if as_json:
        return code, compact_json({"ok": report.ok, "entries": rows, "exit": code})
    text = "\n".join(_line(row) for row in rows) + "\n" if rows else _NO_ENTRIES
    return code, text


# --- the command --------------------------------------------------------------------------------


def _resolver(deps: "LockDeps", root: Path | None) -> "LockResolver":
    if deps.resolver is not None:
        return deps.resolver
    if root is None:
        raise ResolverUnavailable("--root", "is required when no installer resolver is given")
    from yakiire.supplychain.resolver import SourceTreeResolver

    return SourceTreeResolver(deps.cwd / root)


def run_verify(
    deps: "LockDeps",
    *,
    scope: str,
    root: Path | None,
    offline: bool,
    quick: bool,
    rescan: bool,
    frozen: bool,
    home_opt: Path | None,
    as_json: bool,
) -> CommandResult:
    """Verify the lock of `scope`; side effects only for drift and store revocations."""
    from yakiire.security.models import RULESET_VERSION
    from yakiire.supplychain.lock_context import (
        load_effective_policy,
        lock_path,
        open_ledger,
        read_home,
        resolve_home,
    )
    from yakiire.supplychain.lock_write_cmd import valid_scope
    from yakiire.supplychain.lockfile import load_lock_or_empty
    from yakiire.supplychain.revocation import StoreRevocations
    from yakiire.supplychain.verify import verify_lock

    chosen_scope = valid_scope(scope)
    if rescan:
        raise RescanUnavailable("--rescan", "needs the verifier of a later wave")
    resolver = RecordingResolver(_resolver(deps, root))
    home = resolve_home(home_opt, deps)
    checked = read_home(home, deps)
    policy, warnings = load_effective_policy(checked, deps.cwd, euid=deps.euid)
    lock = load_lock_or_empty(lock_path(chosen_scope, home, deps.cwd))
    handle = (
        None if checked is None or not lock.entries else open_ledger(checked, deps, write=False)
    )
    try:
        view: RevocationView = (
            EmptyRevocations() if handle is None else StoreRevocations(handle.conn, deps.clock)
        )
        revocations = RecordingRevocations(view)
        report = verify_lock(
            lock,
            resolver,
            policy,
            revocations=revocations,
            ruleset_version=RULESET_VERSION,
            catalog=None,
            installed=(),
        )
    finally:
        if handle is not None:
            handle.close()
    findings = _without_stale(report.findings) if quick else report.findings
    plan = _plan(findings, lock, resolver, revocations)
    _apply(plan, deps, home_opt)
    code, out = _report(findings, plan, frozen=frozen, as_json=as_json)
    notes = tuple(f"note: {safe(each)}" for each in warnings)
    return CommandResult(code, out, notes)


def register(app: "typer.Typer", deps: "LockDeps | None") -> None:
    """Add `verify` to the `lock` app."""
    import typer

    from yakiire.supplychain import lock_help, lock_read
    from yakiire.supplychain.cli_lock import emit, resolve_deps

    @app.command("verify", help=lock_help.VERIFY_HELP, short_help=lock_help.VERIFY_SUMMARY)
    def verify_command(
        scope: Annotated[str, typer.Option("--scope", help=lock_help.OPT_SCOPE)] = "user",
        root: Annotated[Path | None, typer.Option("--root", help=lock_help.OPT_VERIFY_ROOT)] = None,
        offline: Annotated[bool, typer.Option("--offline", help=lock_help.OPT_OFFLINE)] = False,
        quick: Annotated[bool, typer.Option("--quick", help=lock_help.OPT_QUICK)] = False,
        rescan: Annotated[bool, typer.Option("--rescan", help=lock_help.OPT_RESCAN)] = False,
        frozen: Annotated[bool, typer.Option("--frozen", help=lock_help.OPT_FROZEN)] = False,
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: run_verify(
                    resolve_deps(deps),
                    scope=scope,
                    root=root,
                    offline=offline,
                    quick=quick,
                    rescan=rescan,
                    frozen=frozen,
                    home_opt=home,
                    as_json=as_json,
                ),
                as_json=as_json,
            )
        )

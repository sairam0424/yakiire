"""The gate inputs the lock commands share: scan, candidate and decision (wave 2, S12-C).

`lock check` (unit U6) asks the install gate what it would do with a folder; `lock add` and
`lock verify` build the same inputs, so they live here once. Three steps, each a function:

  `scan_candidate`   scans the folder `PATH` (static: it reads files, runs nothing, calls no model)
                     and builds the `InstallCandidate` of that tree: kind skill, source type `path`
                     with the PATH text, and no provenance (so the trust level is 0, trust on first
                     use). The scan and the candidate are of the SAME folder: the gate hashes the
                     tree itself and denies `input_mismatch` when the two differ.
  `decide`           runs `evaluate_install` with the effective policy, the approvals of the ledger
                     and the revocation view of the store. The scan goes in as the keyword `scan=`:
                     without it the gate sees no scan at all and denies `scan_incomplete`, so no
                     candidate could ever be allowed. A home with no store gets `EmptyApprovals` and
                     `revocations=None` (no feed configured, nothing revoked); a home with a store
                     gets the real ones. The ledger is opened read-only unless the caller says it is
                     about to write (`write_ledger`), so `lock check` can never create a store.
  the validators     `valid_tier`, `valid_origin` and `valid_text` check an option BEFORE anything
                     is read or written: a character that could drive a terminal is refused
                     (`BadText`, exit 2) and a tier that is not one of the four is `BadUsage`
                     (a PROPOSAL: the
                     gate itself would deny `unknown_tier` with exit 1, but a mistyped option is a
                     usage error and must not look like a policy decision).

Nothing here reads a configuration or settings file: a project cannot change what the gate does
through a file of its own, except by the project policy, which can only tighten (R-INERT, contract
section 11). The engine (gate, scanner, policy, ledger, store, revocation) is imported inside the
functions, so importing this module loads neither `sqlite3`, `typer` nor `ruamel` (contract
section 10).
"""

import os
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Final

from yakiire.supplychain.lock_errors import BadUsage
from yakiire.supplychain.render import plain_text

if TYPE_CHECKING:
    from yakiire.security.models import ScanResult
    from yakiire.supplychain.gate import GateDecision, InstallCandidate
    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.policy import Policy, Tier

__all__ = [
    "DEFAULT_ORIGIN",
    "DEFAULT_TIER",
    "decide",
    "scan_candidate",
    "valid_origin",
    "valid_text",
    "valid_tier",
]

DEFAULT_TIER: Final = "external"
DEFAULT_ORIGIN: Final = "local"
_MS_PER_SECOND: Final = 1000


def valid_text(label: str, value: str) -> str:
    """`value` when it is plain text of at most 200 characters, else `BadText` (exit 2)."""
    return plain_text(label, value)


def valid_tier(value: str) -> "Tier":
    """The tier named by `value` (always-on, core, domain or external), else `BadUsage`."""
    from yakiire.supplychain.policy import TIERS

    text = plain_text("--tier", value)
    for each in TIERS:
        if each == text:
            return each
    raise BadUsage("--tier", "must be one of " + ", ".join(TIERS))


def valid_origin(value: str) -> str:
    """`value` when it is plain text and not empty, else `BadText` or `BadUsage`."""
    text = plain_text("--origin", value)
    if not text.strip():
        raise BadUsage("--origin", "must not be empty")
    return text


def scan_candidate(
    path: Path,
    *,
    tier: "Tier",
    origin: str,
    version: str | None,
    deps: "LockDeps",
) -> "tuple[ScanResult, InstallCandidate]":
    """Scan the folder `path` and describe it as a candidate of `tier` (trust level 0).

    A relative `path` is taken from `deps.cwd`. The name of the candidate is the name of the folder.
    A path that is not a folder is `BadUsage` (exit 2) before anything is scanned.
    """
    from yakiire.security.scanner import scan_skill
    from yakiire.supplychain.gate import InstallCandidate, SourceRef

    folder = Path(os.path.abspath(deps.cwd / path))
    if not folder.name or not os.path.isdir(folder):
        raise BadUsage("PATH", "is not a folder")
    scan = scan_skill(folder)
    candidate = InstallCandidate(
        kind="skill",
        name=folder.name,
        origin=origin,
        tier=tier,
        tree=folder,
        version=version,
        source=SourceRef(type="path", path=str(path)),
        provenance=None,
    )
    return scan, candidate


def decide(
    candidate: "InstallCandidate",
    scan: "ScanResult",
    *,
    home: Path | None,
    deps: "LockDeps",
    write_ledger: bool,
    policy: "Policy | None" = None,
) -> "GateDecision":
    """The decision of the install gate for `candidate`, scanned as `scan`.

    `home` is a home that `read_home` or `write_home` returned (None: it does not exist, so there is
    no ledger and no store). `policy` is the effective policy when the caller already has it; None
    loads it from the home and the current folder. `write_ledger` opens the ledger for writing and
    is only for a caller that has made the home safe for a write; `lock check` passes False.
    """
    from yakiire.supplychain.gate import evaluate_install
    from yakiire.supplychain.lock_context import EmptyApprovals, load_effective_policy, open_ledger
    from yakiire.supplychain.revocation import StoreRevocations
    from yakiire.supplychain.views import ApprovalSource

    effective = policy
    if effective is None:
        effective = load_effective_policy(home, deps.cwd, euid=deps.euid)[0]
    handle = None if home is None else open_ledger(home, deps, write=write_ledger)
    approvals: ApprovalSource = EmptyApprovals() if handle is None else handle.ledger
    try:
        return evaluate_install(
            candidate,
            policy=effective,
            ledger=approvals,
            scan=scan,
            now=_now(deps),
            revocations=None if handle is None else StoreRevocations(handle.conn, deps.clock),
        )
    finally:
        if handle is not None:
            handle.close()


def _now(deps: "LockDeps") -> datetime:
    return datetime.fromtimestamp(deps.clock.now_ms() / _MS_PER_SECOND, tz=UTC)

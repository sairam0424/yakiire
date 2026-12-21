"""The one gated way to stage and place a skill (S03 D-1 option 2).

`install_gated` is the only non-test caller of `skillstore.stage.stage_skill` and
`skillstore.swap.install_staged`; the static test `test_gated_entry_static.py` pins that. It cannot
be reached without a `GateToken`, and it takes the source tree from the token and from nowhere
else, so a caller can neither stage a tree that was not gated nor stage the gated tree at a hash
other than the one the gate named:

1. a token that is not a `GateToken`, is not for a skill, or whose item is not an allow or an
   answered ask is refused as E_SECURITY_GATE (`not_gated`) before any byte is written;
2. a `scanned_sha256` that is not the token's hash is refused as `token_hash_mismatch`, also
   before any write;
3. the stage is copied with a non-None `scanned_sha256` always, so `stage_skill` compares the
   whole copy to the scanned hash BEFORE it prunes `yakiire-evals/` and writes the overlay.
   A source that changed between the gate and the call is `validate_to_scan_mismatch`; a copy
   that differs from the scanned bytes is `scan_to_copy_race` (with `scanned` and `observed` in
   the details), its stage is deleted and nothing is placed;
4. `install_staged` places, adopts or leaves the folder; a dry run never stages, so there is no
   `dry_run` parameter here.

Recording the row is the caller's job (`apply_plan`), after this function returned.
"""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import FsJail
from yakiire.install.gate_token import GateToken
from yakiire.install.skillstore.stage import BeforeOpen, stage_skill
from yakiire.install.skillstore.swap import (
    PhaseHook,
    SwapOutcome,
    install_staged,
    prepare_stage_dir,
)

_PASSED = frozenset({"allow", "ask"})


@dataclass(frozen=True, slots=True)
class GatedPlacement:
    """What a gated install did: the swap outcome and the two hashes the row binds."""

    outcome: SwapOutcome
    source_sha256: str
    installed_sha256: str


def install_gated(
    jail: FsJail,
    token: GateToken,
    scanned_sha256: str,
    *,
    skills_root: str,
    stage_id: str,
    recorded_sha256: str | None = None,
    force: bool = False,
    on_phase: PhaseHook | None = None,
    after_gate: Callable[[], None] | None = None,
    before_open: BeforeOpen | None = None,
) -> GatedPlacement:
    """Stage the gated skill of `token` at `scanned_sha256` and place it under `skills_root`.

    `after_gate` and `before_open` are the test seams of `stage_skill` (a race between the gate
    and the copy); production passes neither. Raises E_SECURITY_GATE (exit 3) as described in the
    module text, and every error `stage_skill` and `install_staged` raise.
    """
    _require_gated(token)
    if scanned_sha256 != token.source_sha256:
        raise _refusal("token_hash_mismatch", token, "the hash is not the one the gate named")
    source = Path(token.candidate.tree)
    stage_dir = prepare_stage_dir(jail, stage_id)
    staged = stage_skill(
        source,
        stage_dir,
        scanned_sha256=scanned_sha256,
        after_gate=after_gate,
        before_open=before_open,
    )
    outcome = install_staged(
        jail,
        staged,
        skills_root=skills_root,
        recorded_sha256=recorded_sha256,
        force=force,
        on_phase=on_phase,
    )
    return GatedPlacement(
        outcome=outcome,
        source_sha256=staged.source_sha256,
        installed_sha256=outcome.installed_sha256,
    )


def _require_gated(token: object) -> None:
    """Refuse (not_gated) anything that is not the gated token of a skill that may be installed."""
    if not isinstance(token, GateToken):
        raise install_error(
            "E_SECURITY_GATE",
            "the item was not gated: it has no gate token",
            {"reason": "not_gated", "found": type(token).__name__},
        )
    if token.candidate.kind != "skill":
        raise _refusal("not_gated", token, "only a gated skill folder is staged here")
    if token.item.outcome.decision not in _PASSED:
        raise _refusal("not_gated", token, "the gate did not allow the item")


def _refusal(reason: str, token: GateToken, message: str) -> InstallError:
    return install_error(
        "E_SECURITY_GATE",
        f"{token.candidate.kind} {token.candidate.name} was not staged: {message}",
        {
            "reason": reason,
            "item": token.candidate.name,
            "kind": token.candidate.kind,
            "decision": token.item.outcome.decision,
        },
    )

"""The pure part of the update bridge: which ops of a plan an update sync may apply (W10-U9a).

After a sync the updater plans a reconcile for the scope roots that hold rows of this marketplace
and applies ONLY the `update` ops of this marketplace in those roots: never an install, a repair,
a remove or a noop, never another marketplace, never a scope root with no recorded row. The three
functions here hold that rule as data in, data out; nothing reads a disk, a clock, the database or
the environment, and nothing in a plan, a row or a report is changed (each result is a new value).

- `update_ops_only` is the filter. A kept op is the SAME object the planner built: `declared_by`,
  `notes` (the `experiment:<exp_id>:candidate` note included) and every other field stay as
  planned, so a relabelled op keeps the layers that asked for it. Warnings are kept whole.
- `scopes_of` lists the scope roots of the recorded rows of one marketplace. A removed row names
  an item that is no longer installed, so a root with only removed rows is not a root to update.
- `failure_map` turns the failed ops of an apply report into `{exp_id: E_CODE}`. Only a failed op
  whose note names a candidate arm that the feed decided counts; the first failure of an
  experiment (plan order) names the code (PROPOSAL, the spec is silent). A failure with no error
  code (`record_failed`: the swap worked, the database write did not) has nothing to map.
"""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Final

from yakiire.core.arms import ArmDecision
from yakiire.install.apply_report import ApplyReport
from yakiire.install.plan_model import InstallPlan
from yakiire.install.seam import InstalledRow, PlannedOp

__all__ = ["failure_map", "scopes_of", "update_ops_only"]

UPDATE_OP: Final = "update"
REMOVED_ROW_STATUS: Final = "removed"
CANDIDATE_ARM: Final = "candidate"
CANDIDATE_NOTE_HEAD: Final = "experiment:"
CANDIDATE_NOTE_TAIL: Final = ":candidate"


def _is_update_of(op: PlannedOp, marketplace: str, scope_roots: frozenset[Path]) -> bool:
    return op.op == UPDATE_OP and op.marketplace == marketplace and op.scope_root in scope_roots


def update_ops_only(
    plan: InstallPlan, marketplace: str, scope_roots: Collection[Path]
) -> InstallPlan:
    """`plan` with only the `update` ops of `marketplace` in `scope_roots`, warnings kept."""
    roots = frozenset(scope_roots)
    kept = tuple(op for op in plan.ops if _is_update_of(op, marketplace, roots))
    return replace(plan, ops=kept)


def scopes_of(rows: Sequence[InstalledRow], marketplace: str) -> tuple[Path, ...]:
    """The distinct scope roots of the not-removed rows of `marketplace`, sorted by text."""
    roots = {
        row.scope_root
        for row in rows
        if row.marketplace == marketplace and row.status != REMOVED_ROW_STATUS
    }
    return tuple(sorted(roots, key=str))


def _candidate_exp_id(op: PlannedOp) -> str | None:
    """The experiment id of the ONE `experiment:<exp_id>:candidate` note of `op`, else None."""
    named: set[str] = set()
    for note in op.notes:
        if not (note.startswith(CANDIDATE_NOTE_HEAD) and note.endswith(CANDIDATE_NOTE_TAIL)):
            continue
        exp_id = note[len(CANDIDATE_NOTE_HEAD) : len(note) - len(CANDIDATE_NOTE_TAIL)]
        if exp_id and ":" not in exp_id:
            named.add(exp_id)
    return next(iter(named)) if len(named) == 1 else None


def failure_map(report: ApplyReport, decisions: Mapping[str, ArmDecision]) -> Mapping[str, str]:
    """`{exp_id: E_CODE}` for the failed candidate ops of `report` (see the module text).

    `decisions` is what the feed decided (keyed by skill key); an experiment id that the feed did
    not put on the candidate arm is never reported, so a stale or forged note names nothing.
    """
    candidates = frozenset(
        decision.exp_id for decision in decisions.values() if decision.arm == CANDIDATE_ARM
    )
    found: dict[str, str] = {}
    for outcome in report.outcomes:
        if outcome.status != "failed" or outcome.error is None:
            continue
        exp_id = _candidate_exp_id(outcome.op)
        if exp_id is not None and exp_id in candidates:
            found.setdefault(exp_id, outcome.error.code)
    return MappingProxyType(found)

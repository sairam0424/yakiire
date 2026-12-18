"""The value a plan is: ordered ops, the warnings the degrade policy and the dependency walk gave,
and the grouping the text view uses (one line for the consecutive ops of one item)."""

from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.install.seam import AgentId, PlannedOp

type RowKey = tuple[str, str, str, str, str, str, str]

CHANGE_OPS: Final = frozenset({"install", "update", "repair", "remove"})
GAP_CODE: Final = "W_COMPONENT_NOT_INSTALLED"
DRIFTED_NOTE: Final = "drifted"


@dataclass(frozen=True, slots=True)
class PlanWarning:
    """One `W_*` line of a plan; `agent` is None for a warning that is not about one agent."""

    code: str
    agent: AgentId | None
    item: str
    subject: str = ""


def op_key(op: PlannedOp) -> RowKey:
    """The columns of the `ins_install` unique index (`InstalledRow.key`) for a planned op."""
    return (
        op.scope,
        str(op.scope_root),
        op.agent,
        op.kind,
        op.marketplace,
        op.plugin or "",
        op.skill or "",
    )


@dataclass(frozen=True, slots=True)
class OpGroup:
    """Consecutive ops that differ only in what they target: one line of the text view."""

    first: PlannedOp
    ops: tuple[PlannedOp, ...]

    @property
    def targets(self) -> tuple[Path, ...]:
        return tuple(target for op in self.ops for target in op.targets)


def _group_key(op: PlannedOp) -> tuple[object, ...]:
    return (
        op.op,
        op.agent,
        op.kind,
        op.name,
        op.marketplace,
        op.version,
        op.mode,
        op.scope,
        op.scope_root,
        op.notes,
    )


def group_ops(ops: tuple[PlannedOp, ...]) -> tuple[OpGroup, ...]:
    groups: list[list[PlannedOp]] = []
    for op in ops:
        if groups and _group_key(groups[-1][0]) == _group_key(op):
            groups[-1].append(op)
        else:
            groups.append([op])
    return tuple(OpGroup(group[0], tuple(group)) for group in groups)


@dataclass(frozen=True, slots=True)
class InstallPlan:
    """What `plan_reconcile` returns: nothing in it has touched a disk."""

    ops: tuple[PlannedOp, ...] = ()
    warnings: tuple[PlanWarning, ...] = ()

    @property
    def groups(self) -> tuple[OpGroup, ...]:
        return group_ops(self.ops)

    @property
    def changes(self) -> int:
        return sum(1 for group in self.groups if group.first.op in CHANGE_OPS)

    @property
    def gaps(self) -> int:
        return sum(1 for warning in self.warnings if warning.code == GAP_CODE)

    @property
    def other_warnings(self) -> int:
        return len(self.warnings) - self.gaps

"""The run's native policy `refuse`: which native ops are held back and how a run reports them.

Library code: nothing here reads a file, the environment or the store.

A held-back op reaches no adapter and no CLI, and nothing is recorded for it. Its outcome is
`failed` with `E_UNENFORCED_CONTROL`, a policy refusal and not a security failure, so it halts
nothing: the other ops run, and a run in which any of them completed exits 4
(`exitmap.EXIT_PARTIAL`). A run that held an op back therefore never exits 0, which keeps
`run_items.reconcile_config` from running `--prune` after it: a prune could remove the copy an
earlier mode installed while nothing replaces it. A plan in which every op that is not a `skip` is
held back is refused whole (`E_SECURITY_GATE`), so it cannot end as a partial result.
"""

from yakiire.install.apply_report import OpOutcome
from yakiire.install.errors import install_error, scrub_text
from yakiire.install.gate_plan import GATED_OPS
from yakiire.install.native_gate import REASON_REFUSED, NativePolicy
from yakiire.install.plan_model import PlanWarning
from yakiire.install.seam import OpResult, PlannedOp

HELD_WARNING = "W_COMPONENT_NOT_INSTALLED"
HELD_CODE = "E_UNENFORCED_CONTROL"


def held_back_ops(
    ops: tuple[PlannedOp, ...], policy: NativePolicy, *, has_registry: bool
) -> tuple[tuple[PlannedOp, ...], tuple[PlanWarning, ...]]:
    """The ops of the plan that must not run, and their warnings.

    A native change op needs a registry reader to verify its copy (ValueError without one). Under
    the policy `refuse` it is held back instead.
    """
    natives = tuple(op for op in ops if op.mode == "native" and op.op in GATED_OPS)
    if not natives:
        return (), ()
    if policy != "refuse":
        if not has_registry:
            raise ValueError("a native install, update or repair needs ctx.registry_for")
        return (), ()
    if len(natives) == sum(op.op != "skip" for op in ops):
        first = natives[0]
        raise install_error(
            "E_SECURITY_GATE",
            f"{first.name}: native installs are refused by the run's policy: nothing was written",
            {"reason": REASON_REFUSED, "plugin": _plugin_of(first), "item": _plugin_of(first)},
        )
    warnings = dict.fromkeys(
        PlanWarning(
            HELD_WARNING,
            op.agent,
            scrub_text(f"{_plugin_of(op)}@{op.marketplace}"),
            f"{REASON_REFUSED}: {op.op} not done",
        )
        for op in natives
    )
    return natives, tuple(warnings)


def held_outcome(op: PlannedOp) -> OpOutcome:
    """The outcome of a held-back op, the same for a dry run as for a real one."""
    error = install_error(
        HELD_CODE,
        f"{op.name}: native installs are refused by the run's policy: {op.op} not done",
        {"reason": REASON_REFUSED, "item": _plugin_of(op), "agent": op.agent},
    )
    result = OpResult(op, False, error_code=error.code, notes=(REASON_REFUSED,))
    return OpOutcome(op, "failed", result=result, error=error)


def _plugin_of(op: PlannedOp) -> str:
    return op.plugin or op.name

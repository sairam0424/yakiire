"""What applying a plan produced: one outcome per op and the one exit status of the whole run.

Pure data and pure functions: nothing here reads a clock, a file, the environment or the store, and
nothing imports the gate or the applier, so the applier (S03 step 16) builds on it, never the
other way round.

`exitmap.exit_status(code)` maps ONE error code to a status. The plan has no function that maps a
list of outcomes, so `ApplyReport.exit_status` is it (PROPOSAL of W8, labelled in the spec of this
wave; the owner may change the rules in this file):

- no failed outcome: 0 (a dry run only has `would_apply` outcomes, so it is 0 too);
- a failed outcome whose error is a security failure (see `is_security_failure`): the highest
  status among those, so a gate refusal exits 3 and is never hidden by the partial status 4;
- other failures next to at least one op that completed (applied, noop or would_apply): 4, partial;
- other failures and nothing completed: the status of the first failure.

A skipped op did not complete, so failures next to skipped ops only take the last rule.
`record_failed` is an outcome reason, not an error code: the swap succeeded, the database write did
not, the directory stays and a rerun adopts it; it exits 1.
"""

from dataclasses import dataclass
from typing import Final, Literal

from yakiire.install import exitmap
from yakiire.install.errors import InstallError
from yakiire.install.plan_model import PlanWarning
from yakiire.install.seam import InstalledRow, OpResult, PlannedOp, ReloadHint

OpStatus = Literal["applied", "noop", "skipped", "would_apply", "failed"]

SECURITY_CODES: Final = frozenset({"E_SECURITY_GATE", "E_PATH_ESCAPE"})

LOCK_BUSY: Final = "lock_busy"
REASON_RECORD_FAILED: Final = "record_failed"

# The failure reasons that are not an error code, and the status each one exits with.
_REASON_STATUS: Final[dict[str, int]] = {REASON_RECORD_FAILED: exitmap.EXIT_FAILURE}
_COMPLETED: Final[frozenset[str]] = frozenset({"applied", "noop", "would_apply"})


def is_security_failure(error: InstallError) -> bool:
    """True for a refusal of the gate or of the path rules, which no other failure may hide.

    `E_PATH_ESCAPE` with `details.reason == 'lock_busy'` is only a busy lock (another run holds it),
    not a path attack, so it is an ordinary failure.
    """
    if error.code not in SECURITY_CODES:
        return False
    return not (error.code == "E_PATH_ESCAPE" and error.details.get("reason") == LOCK_BUSY)


@dataclass(frozen=True, slots=True)
class OpOutcome:
    """What happened to one planned op.

    `failed` carries the typed `error`, or only a `reason` from the table above (`record_failed`).
    Any other status carries no error. `rows` are the rows recorded for the op; `reload` tells the
    caller how the agent picks the change up.
    """

    op: PlannedOp
    status: OpStatus
    result: OpResult | None = None
    error: InstallError | None = None
    reason: str | None = None
    rows: tuple[InstalledRow, ...] = ()
    reload: ReloadHint | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "rows", tuple(self.rows))
        if self.status == "failed":
            if self.error is None and self.reason not in _REASON_STATUS:
                raise ValueError("a failed outcome needs an error or a reason with a known status")
        elif self.error is not None:
            raise ValueError(f"a {self.status} outcome cannot carry an error")

    @property
    def failure_status(self) -> int:
        """The exit status of this failure alone (ValueError for an outcome that did not fail)."""
        if self.status != "failed":
            raise ValueError(f"a {self.status} outcome is not a failure")
        if self.error is not None:
            return exitmap.exit_status(self.error.code)
        status = _REASON_STATUS.get(self.reason or "")
        if status is None:  # unreachable: __post_init__ refuses a failure without either
            raise ValueError("a failed outcome has neither an error nor a known reason")
        return status


@dataclass(frozen=True, slots=True)
class ApplyReport:
    """The outcomes of one apply run, in plan order, plus what the run learned on the way."""

    outcomes: tuple[OpOutcome, ...] = ()
    warnings: tuple[PlanWarning, ...] = ()
    event_ids: tuple[str, ...] = ()
    state_refreshed: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "outcomes", tuple(self.outcomes))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        object.__setattr__(self, "event_ids", tuple(self.event_ids))

    @property
    def exit_status(self) -> int:
        """The exit status of the run (the rules are in the module docstring)."""
        failed = [outcome for outcome in self.outcomes if outcome.status == "failed"]
        if not failed:
            return 0
        security = [
            outcome.failure_status
            for outcome in failed
            if outcome.error is not None and is_security_failure(outcome.error)
        ]
        if security:
            return max(security)
        if any(outcome.status in _COMPLETED for outcome in self.outcomes):
            return exitmap.EXIT_PARTIAL
        return failed[0].failure_status

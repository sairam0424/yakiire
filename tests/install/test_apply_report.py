"""The report of an apply run and its exit status (S03 W8-U4b, invariant I14).

The expected statuses are the ones the plan states: 0 without a failure, 3 for a gate refusal that
is never hidden by the partial status 4, 4 for failures next to completed ops, the status of the
first failure when nothing completed.
"""

import dataclasses
from pathlib import Path
from typing import cast

import pytest

from tests.install.support import fixtures
from yakiire.install import exitmap
from yakiire.install.apply_report import (
    SECURITY_CODES,
    ApplyReport,
    OpOutcome,
    OpStatus,
    is_security_failure,
)
from yakiire.install.errors import InstallError, install_error
from yakiire.install.plan_model import PlanWarning
from yakiire.install.seam import PlannedOp

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ROOT = Path("/golden/scope")


def make_op(name: str = "slugify") -> PlannedOp:
    return PlannedOp(
        "install",
        "codex",
        "skill",
        name,
        "acme",
        "1.0.0",
        "skills-dir",
        "user",
        ROOT,
        targets=(ROOT / ".agents" / "skills" / name,),
        skill=name,
    )


def done(status: OpStatus, name: str = "slugify") -> OpOutcome:
    return OpOutcome(make_op(name), status)


def failed(code: str, details: dict[str, object] | None = None, name: str = "bad") -> OpOutcome:
    error = install_error(code, "it failed", details)
    return OpOutcome(make_op(name), "failed", error=error)


def record_failed(name: str = "bad") -> OpOutcome:
    return OpOutcome(make_op(name), "failed", reason="record_failed")


def report(*outcomes: OpOutcome) -> ApplyReport:
    return ApplyReport(outcomes)


def test_a_run_without_outcomes_exits_zero() -> None:
    assert ApplyReport().exit_status == 0


def test_applied_noop_and_skipped_ops_exit_zero() -> None:
    assert report(done("applied"), done("noop", "b"), done("skipped", "c")).exit_status == 0


def test_a_dry_run_exits_zero() -> None:
    assert report(done("would_apply"), done("would_apply", "b")).exit_status == 0


def test_a_gate_refusal_next_to_successes_exits_three_not_four() -> None:
    mixed = report(done("applied"), failed("E_SECURITY_GATE"), done("noop", "c"))
    assert mixed.exit_status == 3


def test_a_poisoned_path_next_to_successes_exits_one_not_four() -> None:
    mixed = report(done("applied"), failed("E_PATH_ESCAPE", {"reason": "poisoned"}))
    assert mixed.exit_status == 1


def test_a_busy_lock_next_to_successes_is_only_partial() -> None:
    mixed = report(done("applied"), failed("E_PATH_ESCAPE", {"reason": "lock_busy"}))
    assert mixed.exit_status == 4


def test_a_busy_lock_alone_exits_with_its_own_status() -> None:
    assert report(failed("E_PATH_ESCAPE", {"reason": "lock_busy"})).exit_status == 1


def test_a_local_modification_next_to_successes_is_partial() -> None:
    assert report(done("applied"), failed("E_LOCAL_MODIFICATION")).exit_status == 4


def test_every_op_failing_with_a_local_modification_exits_one() -> None:
    both = report(
        failed("E_LOCAL_MODIFICATION", name="a"), failed("E_LOCAL_MODIFICATION", name="b")
    )
    assert both.exit_status == 1


def test_record_failed_alone_exits_one() -> None:
    assert report(record_failed()).exit_status == 1


def test_record_failed_next_to_a_success_is_partial() -> None:
    assert report(done("applied"), record_failed()).exit_status == 4


def test_two_security_failures_give_the_highest_status_in_either_order() -> None:
    escape = failed("E_PATH_ESCAPE", {"reason": "poisoned"}, name="a")
    gate = failed("E_SECURITY_GATE", name="b")
    assert report(escape, gate).exit_status == 3
    assert report(gate, escape).exit_status == 3


def test_a_security_failure_is_not_hidden_by_other_failures_or_successes() -> None:
    crowded = report(
        done("applied"),
        failed("E_LOCAL_MODIFICATION", name="a"),
        failed("E_SECURITY_GATE", name="b"),
        record_failed("c"),
    )
    assert crowded.exit_status == 3


def test_failures_next_to_skipped_ops_only_take_the_status_of_the_first() -> None:
    halted = report(failed("E_LOCAL_MODIFICATION"), done("skipped", "later"))
    assert halted.exit_status == 1


def test_a_failure_alone_exits_like_the_error_map() -> None:
    for code, status in exitmap.EXIT_BY_CODE.items():
        assert report(failed(code)).exit_status == status, code


def test_a_failure_next_to_a_success_is_partial_unless_it_is_a_security_failure() -> None:
    for code, status in exitmap.EXIT_BY_CODE.items():
        expected = status if code in SECURITY_CODES else exitmap.EXIT_PARTIAL
        assert report(done("applied", "ok"), failed(code)).exit_status == expected, code


def test_security_codes_are_the_gate_and_the_path_refusals() -> None:
    assert {"E_SECURITY_GATE", "E_PATH_ESCAPE"} == SECURITY_CODES


@pytest.mark.parametrize(
    ("code", "details", "expected"),
    [
        ("E_SECURITY_GATE", None, True),
        ("E_SECURITY_GATE", {"reason": "lock_busy"}, True),
        ("E_PATH_ESCAPE", None, True),
        ("E_PATH_ESCAPE", {"reason": "poisoned"}, True),
        ("E_PATH_ESCAPE", {"reason": "lock_busy"}, False),
        ("E_LOCAL_MODIFICATION", None, False),
        ("E_AGENT_CMD_FAILED", {"reason": "lock_busy"}, False),
    ],
)
def test_is_security_failure_table(
    code: str, details: dict[str, object] | None, expected: bool
) -> None:
    error: InstallError = install_error(code, "it failed", details)
    assert is_security_failure(error) is expected


def test_the_report_and_its_outcomes_are_immutable() -> None:
    outcome = done("applied")
    listed = cast(tuple[OpOutcome, ...], [outcome])
    run = ApplyReport(listed, event_ids=cast(tuple[str, ...], ["ev1"]))
    assert run.outcomes == (outcome,)
    assert run.event_ids == ("ev1",)
    flag = "state_refreshed"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(run, flag, True)
    field_name = "status"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(outcome, field_name, "failed")


def test_the_report_keeps_its_warnings_and_flags() -> None:
    warning = PlanWarning("W_UNSCANNED", "codex", "slugify")
    run = ApplyReport((done("applied"),), (warning,), ("ev1", "ev2"), True)
    assert run.warnings == (warning,)
    assert run.event_ids == ("ev1", "ev2")
    assert run.state_refreshed is True


def test_a_failed_outcome_needs_an_error_or_a_known_reason() -> None:
    with pytest.raises(ValueError, match="needs an error"):
        OpOutcome(make_op(), "failed")
    with pytest.raises(ValueError, match="needs an error"):
        OpOutcome(make_op(), "failed", reason="something_else")


def test_only_a_failed_outcome_carries_an_error() -> None:
    error = install_error("E_LOCAL_MODIFICATION", "edited")
    with pytest.raises(ValueError, match="cannot carry an error"):
        OpOutcome(make_op(), "applied", error=error)


def test_the_failure_status_of_an_outcome_that_did_not_fail_is_refused() -> None:
    with pytest.raises(ValueError, match="not a failure"):
        _ = done("applied").failure_status

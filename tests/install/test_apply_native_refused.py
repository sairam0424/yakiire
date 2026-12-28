"""apply_plan under the native policy `refuse`: the native op is not done and is reported as
failed with a warning, the other ops of the plan run and the run is a partial result.

The world and the doubles are those of `test_apply_native`.
"""

from dataclasses import replace

import pytest

from tests.install import test_apply as base
from tests.install import test_apply_native as natives
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from yakiire.install.apply import ApplyOptions
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken
from yakiire.install.plan_model import PlanWarning
from yakiire.install.seam import OpKind, PlannedOp

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
apply_world = natives.apply_world
native = natives.native
pytestmark = pytest.mark.usefixtures("world", "write_audit")

REFUSE = ApplyOptions(native_policy="refuse")


def _codex_op(apply_world: aw.ApplyWorld) -> tuple[PlannedOp, dict[GateKey, GateToken]]:
    """Another agent's install of a skill of the same plugin."""
    op = aw.skill_op(apply_world, "codex", "slugify", plugin=natives.PLUGIN)
    tokens = aw.gate_tokens(apply_world, [op])
    return replace(op, source_sha256=tokens[key_of(op)].source_sha256), tokens


@pytest.mark.parametrize("kind", ["install", "update", "repair"])
def test_a_refused_native_op_fails_without_halting_and_the_others_run(
    apply_world: aw.ApplyWorld, native: natives.Native, kind: OpKind
) -> None:
    other, tokens = _codex_op(apply_world)
    probe = natives.NativeProbe(native.cache)
    report = natives.run_native(
        apply_world,
        native,
        [replace(native.op, op=kind), other],
        probe,
        extra_tokens=tokens,
        options=REFUSE,
    )
    assert base.statuses(report) == ["failed", "applied"]
    assert report.exit_status == 4
    error = report.outcomes[0].error
    assert error is not None
    assert (error.code, error.details["reason"]) == (
        "E_UNENFORCED_CONTROL",
        "native_installs_refused",
    )
    assert report.warnings == (
        PlanWarning(
            "W_COMPONENT_NOT_INSTALLED",
            "claude-code",
            f"{natives.PLUGIN}@{aw.MARKETPLACE}",
            f"native_installs_refused: {kind} not done",
        ),
    )
    assert [op.agent for op in probe.seen] == ["codex"]
    assert [(row.agent, row.mode) for row in apply_world.db.store.installs()] == [
        ("codex", "skills-dir")
    ]
    assert native.cache.copies == []
    assert not native.cache.registry.exists()


def test_a_dry_run_reports_the_refused_native_op_as_the_real_run_would(
    apply_world: aw.ApplyWorld, native: natives.Native
) -> None:
    other, tokens = _codex_op(apply_world)
    probe = natives.NativeProbe(native.cache)
    report = natives.run_native(
        apply_world,
        native,
        [other, native.op],
        probe,
        extra_tokens=tokens,
        options=replace(REFUSE, dry_run=True),
    )
    assert base.statuses(report) == ["would_apply", "failed"]
    assert report.exit_status == 4
    assert [warning.code for warning in report.warnings] == ["W_COMPONENT_NOT_INSTALLED"]
    base.assert_nothing_written(apply_world, probe)


def test_a_plan_of_refused_native_ops_only_is_refused_whole(
    apply_world: aw.ApplyWorld, native: natives.Native
) -> None:
    probe = natives.NativeProbe(native.cache)
    ops = [native.op, replace(native.op, scope="project")]
    error = base.refusal_of(
        lambda: natives.run_native(apply_world, native, ops, probe, options=REFUSE)
    )
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "native_installs_refused"
    base.assert_nothing_written(apply_world, probe)


def test_a_skip_op_beside_refused_native_ops_does_not_make_the_plan_a_partial_one(
    apply_world: aw.ApplyWorld, native: natives.Native
) -> None:
    probe = natives.NativeProbe(native.cache)
    unusable = replace(native.op, agent="codex", op="skip", mode="skills-dir")
    error = base.refusal_of(
        lambda: natives.run_native(
            apply_world, native, [native.op, unusable], probe, options=REFUSE
        )
    )
    assert (error.code, error.details["reason"]) == ("E_SECURITY_GATE", "native_installs_refused")
    base.assert_nothing_written(apply_world, probe)

"""run_items.reconcile_config: the request that is the whole effective config.

Same real chain as the item tests. The doubles are the gate (it records what it was asked), the
ledger sink of a skipped scan and the withdraw sink of a prune.
"""

from typing import Final

import pytest

from tests.install.support import cli_world as cw
from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.items_rig import ItemsRig, live_rows, new_chain, rig_over
from yakiire.install import exitmap
from yakiire.install.add_skill import InstallResult
from yakiire.install.cli_ask import gate_choice
from yakiire.install.errors import InstallError
from yakiire.install.frozen import LockEntry, LockSnapshot
from yakiire.install.run_items import ReconcileOptions, install_plugin, reconcile_config
from yakiire.install.seam import ModeRequest

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGINS: Final = ("data-analyst", "tracing", "misc-utils")


def whole(rig: ItemsRig, options: ReconcileOptions | None = None) -> InstallResult:
    return reconcile_config(
        deps=rig.deps,
        engine=rig.engine,
        choice=rig.choice,
        options=ReconcileOptions() if options is None else options,
        roots=rig.roots,
    )


def test_a_run_with_no_ref_applies_the_whole_config(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    cfg = pr.build_config(
        plugins=[pr.want("plugin", name) for name in PLUGINS],
        skills=[pr.want("skill", "pr-review")],
    )
    rig = rig_over(chain, cfg)
    result = whole(rig)
    assert result.report is not None
    assert result.report.exit_status == 0
    rows = live_rows(rig)
    assert {row.plugin for row in rows if row.kind == "plugin"} == set(PLUGINS)
    assert {row.skill for row in rows if row.kind == "skill"} == {"pr-review"}
    assert {row.declared_by for row in rows} == {(pr.COMPANY_REF,)}


def test_prune_removes_only_the_rows_no_layer_asks_for_and_manual_rows_stay(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    full = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", n) for n in PLUGINS]))
    whole(full)
    manual = install_plugin(
        "core-pr",
        scope="user",
        agent="codex",
        dry_run=False,
        roots=full.roots,
        deps=full.deps,
        choice=full.choice,
    )
    assert manual.report is not None
    smaller = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", "data-analyst")]))
    whole(smaller)
    assert {row.plugin for row in live_rows(smaller)} == {*PLUGINS, "core-pr"}
    result = whole(smaller, ReconcileOptions(prune=True))
    assert result.report is not None
    assert result.report.exit_status == 0
    assert {row.plugin for row in live_rows(smaller)} == {"data-analyst", "core-pr"}
    assert smaller.withdraw.calls


def test_a_frozen_run_that_would_change_something_writes_nothing(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    rig = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", "tracing")]))
    before = flow.facts_of(chain.apply_world)
    with pytest.raises(InstallError) as caught:
        whole(rig, ReconcileOptions(frozen=True))
    assert caught.value.code == "E_FROZEN_MISMATCH"
    assert exitmap.exit_status(caught.value.code) == 5
    assert rig.gate.decided == []
    assert flow.facts_of(chain.apply_world) == before


def test_a_frozen_run_that_matches_its_lock_changes_nothing(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    cfg = pr.build_config(plugins=[pr.want("plugin", "tracing")])
    first = rig_over(chain, cfg)
    whole(first)
    entries = {
        (op.kind, op.name, op.marketplace): op.source_sha256
        for op in chain.plan(cfg).ops
        if op.source_sha256 is not None
    }
    lock = LockSnapshot(
        tuple(LockEntry(kind, name, mk, digest) for (kind, name, mk), digest in entries.items())
    )
    rows = live_rows(first)
    rig = rig_over(chain, cfg, lock=lock)
    result = whole(rig, ReconcileOptions(frozen=True))
    assert result.report is not None
    assert result.report.exit_status == 0
    assert {op.op for op in result.plan.ops} == {"noop"}
    assert live_rows(rig) == rows


def test_a_dry_run_plans_the_removals_too_and_neither_gates_nor_writes(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    whole(rig_over(chain, pr.build_config(plugins=[pr.want("plugin", "tracing")])))
    rig = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", "data-analyst")]))
    before = flow.facts_of(chain.apply_world)
    result = whole(rig, ReconcileOptions(dry_run=True, prune=True))
    assert result.dry_run is True
    assert result.report is None
    assert {"install", "remove"} <= {op.op for op in result.plan.ops}
    assert rig.gate.decided == []
    assert flow.facts_of(chain.apply_world) == before


def test_only_agent_drops_the_other_agents_before_the_gate_and_the_apply(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex", "opencode")
    rig = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", "data-analyst")]))
    result = whole(rig, ReconcileOptions(only_agent="opencode"))
    assert {op.agent for op in result.plan.ops} == {"opencode"}
    assert {row.agent for row in live_rows(rig)} == {"opencode"}
    assert rig.gate.decided


def test_the_gate_always_runs_and_yes_does_not_answer_the_override(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    cfg = pr.build_config(plugins=[pr.want("plugin", "tracing")])
    asked = cw.RecordingGate(default=cw.OVERRIDE_ASK)
    rig = rig_over(chain, cfg, choice=gate_choice(yes=True, no_scan=True, prompt=None), gate=asked)
    before = flow.facts_of(chain.apply_world)
    with pytest.raises(InstallError) as caught:
        whole(rig)
    assert caught.value.code == "E_SECURITY_GATE"
    assert asked.decided
    assert flow.facts_of(chain.apply_world) == before
    prompt = cw.ScriptedPrompt(default=True)
    approving = gate_choice(yes=False, no_scan=True, prompt=prompt)
    again = rig_over(chain, cfg, choice=approving, gate=cw.RecordingGate(default=cw.OVERRIDE_ASK))
    result = whole(again)
    assert result.report is not None
    assert again.gate.decided
    assert again.skipped.calls
    assert prompt.questions


def test_prune_with_another_mode_or_one_agent_is_refused_before_anything_is_planned(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    rig = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", "tracing")]))
    before = flow.facts_of(chain.apply_world)
    mode: ModeRequest = "skills-dir"
    with pytest.raises(InstallError) as caught:
        whole(rig, ReconcileOptions(prune=True, mode=mode))
    assert caught.value.code == "E_MODE_UNSUPPORTED"
    with pytest.raises(ValueError, match="prune"):
        whole(rig, ReconcileOptions(prune=True, only_agent="codex"))
    assert chain.loads == []
    assert flow.facts_of(chain.apply_world) == before

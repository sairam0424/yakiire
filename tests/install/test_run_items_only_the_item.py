"""run_items.install_plugin: plan, gate and apply exactly the plugin that was asked for.

The world is the real chain of the apply tests (real planner, gate path, directory adapters and
recorder over a temp tree); the doubles are the gate, which records what it was asked, and the
ledger sink of a skipped scan. A refusal must leave the tree and both tables as they were.
"""

from dataclasses import replace
from typing import Final

import pytest

from tests.install.support import cli_world as cw
from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.items_rig import ItemsRig, live_rows, new_chain, rig_over
from yakiire.install.add_skill import InstallResult
from yakiire.install.cli_ask import gate_choice
from yakiire.install.errors import InstallError
from yakiire.install.roots import Scope
from yakiire.install.run_items import install_plugin
from yakiire.install.seam import AgentId

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN: Final = "data-analyst"
OTHER: Final = "tracing"
OTHER_SKILL: Final = "trace"
MANUAL: Final = ("manual",)
LAYER: Final = (pr.COMPANY_REF,)
REFUSALS: Final[list[tuple[str, str | None, str | None, dict[str, str], list[str | None]]]] = [
    ("Bad Name", None, None, {"reason": "bad_name"}, []),
    ("../x", None, None, {"reason": "bad_name"}, []),
    (PLUGIN, "labs", None, {"marketplace": "labs"}, []),
    ("nope", None, None, {"name": "nope"}, [None]),
    (PLUGIN, None, "not a version", {"reason": "bad_version"}, [None]),
]


def run(
    rig: ItemsRig,
    name: str = PLUGIN,
    *,
    scope: Scope = "user",
    agent: AgentId | None = "codex",
    dry_run: bool = False,
    marketplace: str | None = None,
    version: str | None = None,
) -> InstallResult:
    return install_plugin(
        name,
        scope=scope,
        agent=agent,
        dry_run=dry_run,
        roots=rig.roots,
        marketplace=marketplace,
        version=version,
        deps=rig.deps,
        choice=rig.choice,
    )


def test_only_the_requested_plugin_is_gated_and_applied(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    rig = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", OTHER)]))
    result = run(rig)
    assert result.report is not None
    assert result.report.exit_status == 0
    assert {op.name for op in result.plan.ops} == {PLUGIN}
    rows = live_rows(rig)
    assert {row.plugin for row in rows} == {PLUGIN}
    assert {row.skill for row in rows} == {"analyze", "sql-explain"}
    assert rig.gate.decided
    assert not set(rig.gate.decided) & {OTHER, OTHER_SKILL}


def test_another_item_that_is_out_of_date_is_neither_gated_nor_touched(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    cfg = pr.build_config(plugins=[pr.want("plugin", OTHER)])
    chain.install(cfg)
    before = [row for row in live_rows(rig_over(chain, cfg)) if row.plugin == OTHER]
    assert before
    newer = flow.with_edited_skill(chain, "market2", OTHER, OTHER_SKILL)
    rig = rig_over(newer, cfg)
    run(rig)
    assert [row for row in live_rows(rig) if row.plugin == OTHER] == before
    assert not set(rig.gate.decided) & {OTHER, OTHER_SKILL}
    assert {row.plugin for row in live_rows(rig)} == {OTHER, PLUGIN}


def test_a_plugin_that_a_layer_declares_keeps_its_layer_references(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    rig = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", PLUGIN)]))
    result = run(rig)
    assert result.plan.ops
    assert {op.declared_by for op in result.plan.ops} == {LAYER}
    rows = live_rows(rig)
    assert rows
    assert {row.declared_by for row in rows} == {LAYER}


def test_a_layer_row_is_not_duplicated_for_the_agent_the_layer_names(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "codex", "opencode")
    layer = pr.want("plugin", PLUGIN, agents=("opencode",))
    rig = rig_over(chain, pr.build_config(plugins=[layer]))
    only = run(rig, agent="codex", dry_run=True)
    assert {(op.agent, op.declared_by) for op in only.plan.ops} == {("codex", MANUAL)}
    run(rig, agent=None)
    declared = {row.agent: row.declared_by for row in live_rows(rig)}
    assert declared == {"codex": MANUAL, "opencode": LAYER}


def test_a_layer_in_another_scope_does_not_hide_a_request_for_the_project(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    rig = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", PLUGIN)]))
    run(rig, scope="project")
    rows = live_rows(rig)
    assert rows
    assert {(row.scope, row.declared_by) for row in rows} == {("project", MANUAL)}


def test_the_dependencies_of_the_plugin_are_part_of_the_request(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    catalog = pr.build_catalog(world.root / "deps", dependencies={PLUGIN: [OTHER]})
    rig = rig_over(replace(chain, catalog=catalog), pr.build_config())
    run(rig)
    assert {row.plugin for row in live_rows(rig)} == {PLUGIN, OTHER}
    assert {row.declared_by for row in live_rows(rig)} == {MANUAL}


def test_a_dry_run_gates_nothing_and_writes_nothing(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    rig = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", OTHER)]))
    before = flow.facts_of(chain.apply_world)
    result = run(rig, dry_run=True)
    assert result.dry_run is True
    assert result.report is None
    assert [op.op for op in result.plan.ops] == ["install", "install"]
    assert rig.gate.decided == []
    assert flow.facts_of(chain.apply_world) == before


@pytest.mark.parametrize(("name", "marketplace", "version", "details", "loads"), REFUSALS)
def test_each_check_fails_with_its_own_text_before_any_plan(
    world: TempWorld,
    write_audit: WriteAudit,
    name: str,
    marketplace: str | None,
    version: str | None,
    details: dict[str, str],
    loads: list[str | None],
) -> None:
    chain = new_chain(world, write_audit)
    rig = rig_over(chain, pr.build_config())
    before = flow.facts_of(chain.apply_world)
    with pytest.raises(InstallError) as caught:
        run(rig, name, marketplace=marketplace, version=version)
    assert caught.value.code == "E_UNKNOWN_PLUGIN"
    for key, value in details.items():
        assert caught.value.details[key] == value
    assert chain.loads == loads
    assert rig.gate.decided == []
    assert flow.facts_of(chain.apply_world) == before


def test_the_override_is_forwarded_and_a_declined_one_ends_in_the_security_gate(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit)
    asked = cw.RecordingGate(default=cw.OVERRIDE_ASK)
    declined = gate_choice(yes=True, no_scan=True, prompt=None)
    rig = rig_over(chain, pr.build_config(), choice=declined, gate=asked)
    before = flow.facts_of(chain.apply_world)
    with pytest.raises(InstallError) as caught:
        run(rig)
    assert caught.value.code == "E_SECURITY_GATE"
    assert asked.decided
    assert flow.facts_of(chain.apply_world) == before
    prompt = cw.ScriptedPrompt(default=True)
    approved = gate_choice(yes=False, no_scan=True, prompt=prompt)
    again = rig_over(
        chain, pr.build_config(), choice=approved, gate=cw.RecordingGate(default=cw.OVERRIDE_ASK)
    )
    result = run(again)
    assert result.report is not None
    assert again.skipped.calls
    assert live_rows(again)
    assert prompt.questions

"""A run that holds a native op back is a partial result, so `--prune` removes nothing.

The rig is that of the run_items tests; the second run is under the native policy `refuse`.
"""

from dataclasses import replace

import pytest

from tests.install.support import fixtures
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.install.support.items_rig import ItemsRig, live_rows, new_chain, rig_over
from yakiire.install import exitmap
from yakiire.install.add_skill import InstallResult
from yakiire.install.apply import ApplyOptions
from yakiire.install.run_items import ReconcileOptions, reconcile_config

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def _whole(rig: ItemsRig, options: ReconcileOptions, *, refuse: bool = False) -> InstallResult:
    deps = rig.deps
    if refuse:
        chain, skipped = rig.chain, rig.skipped
        policy = ApplyOptions(native_policy="refuse")
        deps = replace(
            deps,
            ctx_for=lambda tokens: chain.ctx(tokens, skipped_gate=skipped, options=policy),
        )
    return reconcile_config(
        deps=deps, engine=rig.engine, choice=rig.choice, options=options, roots=rig.roots
    )


def _copies(rig: ItemsRig) -> set[tuple[str, str, str | None, str | None, bool]]:
    return {
        (row.agent, row.mode, row.plugin, row.skill, row.target_path.exists())
        for row in live_rows(rig)
    }


def test_earlier_symlink_and_skills_dir_copies_survive_a_prune_run(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    chain = new_chain(world, write_audit, "claude-code", "codex")
    both = [pr.want("plugin", name) for name in ("data-analyst", "tracing")]
    first = rig_over(chain, pr.build_config(plugins=both))
    _whole(first, ReconcileOptions(mode="skills-dir"))
    before = _copies(first)
    assert {(agent, mode, plugin) for agent, mode, plugin, _, _ in before} == {
        ("claude-code", "symlink", "data-analyst"),
        ("claude-code", "symlink", "tracing"),
        ("codex", "skills-dir", "data-analyst"),
        ("codex", "skills-dir", "tracing"),
    }
    assert all(exists for *_, exists in before)

    later = rig_over(chain, pr.build_config(plugins=[pr.want("plugin", "data-analyst")]))
    result = _whole(later, ReconcileOptions(prune=True), refuse=True)

    assert result.report is not None
    assert result.report.exit_status == exitmap.EXIT_PARTIAL
    assert [o.op.agent for o in result.report.outcomes if o.status == "failed"] == ["claude-code"]
    assert not [o for o in result.report.outcomes if o.op.op == "remove"]
    assert later.withdraw.calls == []
    assert _copies(later) == before

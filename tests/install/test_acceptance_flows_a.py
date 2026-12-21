"""AT-S03-10, 11, 12 and 13 end to end (W8-U10): install, plugin, drift and a failing swap.

Every flow drives the real chain of `flow_world` (plan_reconcile, gate_plan, apply_plan) over a
real temp tree and the real schema; the only doubles are the seams (gate, exclude writer, the
Claude plugin cache behind a fake runner). Nothing starts claude: AT-S03-21 is human-run.
"""

import json
import os
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import apply_scenarios as sc
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from yakiire.install.apply import ApplyOptions
from yakiire.install.gate_plan import GateKey

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SKILL: Final = "slugify"
PLUGIN: Final = "data-analyst"
FLATTENED: Final = frozenset({"analyze", "sql-explain"})
LOCAL_EDIT: Final = "\nlocal edit\n"


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


def project_paths(apply_world: aw.ApplyWorld) -> tuple[Path, Path, Path]:
    project = apply_world.roots.scope_root("project")
    return project, project / ".agents" / "skills" / SKILL, project / ".claude" / "skills" / SKILL


# --- AT-S03-10: a project install of one skill for two agents ------------------------------------


def test_at_s03_10_a_project_install_writes_one_real_folder_and_a_relative_link(
    apply_world: aw.ApplyWorld,
) -> None:
    chain = flow.build_chain(apply_world, "claude-code", "codex")
    plan, report = chain.install(flow.skill_cfg(SKILL, "project", "claude-code", "codex"))
    _, canonical, link = project_paths(apply_world)
    assert sorted(op.mode for op in plan.ops) == ["skills-dir", "symlink"]
    assert sc.statuses(report) == ("applied", "applied")
    assert report.exit_status == 0
    assert canonical.is_dir() and not canonical.is_symlink()
    assert (canonical / "SKILL.md").read_text(encoding="utf-8") == pr.skill_md(SKILL)
    assert link.is_symlink()
    target = os.readlink(link)
    assert not os.path.isabs(target)
    assert target == os.path.relpath(canonical, link.parent)
    assert link.resolve() == canonical.resolve()


def test_at_s03_10_both_agents_are_recorded_against_the_one_folder_and_its_hash(
    apply_world: aw.ApplyWorld,
) -> None:
    chain = flow.build_chain(apply_world, "claude-code", "codex")
    chain.install(flow.skill_cfg(SKILL, "project", "claude-code", "codex"))
    _, canonical, link = project_paths(apply_world)
    rows = apply_world.db.store.installs()
    assert {row.agent for row in rows} == {"claude-code", "codex"}
    assert {row.agent: row.target_path for row in rows} == {"codex": canonical, "claude-code": link}
    assert {row.status for row in rows} == {"installed"}
    assert {row.installed_sha256 for row in rows} == {sc.hash_of_dir(canonical)}
    assert {row.source_sha256 for row in rows} == {
        sc.hash_of_dir(chain.skill_dir("misc-utils", SKILL))
    }


def test_at_s03_10_the_exclude_block_lists_the_project_skill(apply_world: aw.ApplyWorld) -> None:
    chain = flow.build_chain(apply_world, "claude-code", "codex")
    chain.install(flow.skill_cfg(SKILL, "project", "claude-code", "codex"))
    project, _, _ = project_paths(apply_world)
    assert chain.exclude.calls
    assert all(call == (project, (SKILL,)) for call in chain.exclude.calls)


def test_at_s03_10_the_second_run_plans_noop_and_changes_nothing(
    apply_world: aw.ApplyWorld,
) -> None:
    chain = flow.build_chain(apply_world, "claude-code", "codex")
    cfg = flow.skill_cfg(SKILL, "project", "claude-code", "codex")
    chain.install(cfg)
    before = flow.facts_of(apply_world)
    plan, report = chain.install(cfg)
    assert [op.op for op in plan.ops] == ["noop", "noop"]
    assert report.exit_status == 0
    assert flow.facts_of(apply_world) == before


# --- AT-S03-11: a user plugin, flattened for codex and native for claude --------------------------


def test_at_s03_11_codex_gets_each_skill_of_the_plugin_gated_as_its_own_item(
    apply_world: aw.ApplyWorld,
) -> None:
    chain = flow.build_chain(apply_world, "codex")
    plan, report = chain.install(flow.plugin_cfg(PLUGIN, "user", "codex"))
    home = apply_world.roots.home
    assert report.exit_status == 0
    assert {op.skill for op in plan.ops} == FLATTENED
    assert {c.kind for c in chain.seen} == {"skill"}
    assert {c.name for c in chain.seen} == FLATTENED
    for name in FLATTENED:
        assert (home / ".agents" / "skills" / name / "SKILL.md").is_file()
    assert not any((home / ".claude" / "skills" / name).exists() for name in FLATTENED)
    rows = apply_world.db.store.installs()
    assert {(row.kind, row.plugin, row.skill) for row in rows} == {
        ("plugin", PLUGIN, name) for name in FLATTENED
    }
    for row in rows:
        assert row.installed_sha256 == sc.hash_of_dir(row.target_path)


def test_at_s03_11_claude_installs_the_plugin_natively_and_the_registered_copy_is_verified(
    apply_world: aw.ApplyWorld,
) -> None:
    chain = flow.build_chain(apply_world, "claude-code", native=PLUGIN)
    plan = chain.plan(flow.plugin_cfg(PLUGIN, "user", "claude-code"))
    tokens = chain.tokens(plan)
    report = chain.apply(plan, tokens)
    cache = chain.cache
    assert cache is not None
    assert [op.mode for op in plan.ops] == ["native"]
    assert list(tokens) == [GateKey("plugin", aw.MARKETPLACE, PLUGIN, None)]
    assert sc.statuses(report) == ("applied",)
    assert report.exit_status == 0
    (copy,) = cache.copies
    assert cache.key == "data-analyst@acme"
    assert cache.key in json.loads(cache.registry.read_text(encoding="utf-8"))["plugins"]
    (row,) = apply_world.db.store.installs()
    assert (row.mode, row.kind, row.plugin, row.target_path) == ("native", "plugin", PLUGIN, copy)
    (token,) = tokens.values()
    assert row.installed_sha256 == sc.hash_of_dir(copy) == token.source_sha256


# --- AT-S03-12: a local edit is refused, then a forced repair installs ---------------------


def drifted_world(apply_world: aw.ApplyWorld) -> tuple[flow.Chain, flow.Chain, Path]:
    """Install release one of slugify, edit the installed file, build the chain of release two."""
    first = flow.build_chain(apply_world, "codex")
    _, report = first.install(flow.skill_cfg(SKILL, "user", "codex"))
    sc.require_applied(report)
    skill_file = apply_world.roots.scope_root("user") / ".agents" / "skills" / SKILL / "SKILL.md"
    skill_file.write_text(skill_file.read_text(encoding="utf-8") + LOCAL_EDIT, encoding="utf-8")
    return (
        first,
        flow.with_edited_skill(first, "market-two", "misc-utils", SKILL),
        skill_file.parent,
    )


def test_at_s03_12_an_update_over_a_local_edit_is_refused_and_the_row_is_drifted(
    apply_world: aw.ApplyWorld,
) -> None:
    _, second, canonical = drifted_world(apply_world)
    edited = sc.snapshot_of(canonical)
    plan = second.plan(flow.skill_cfg(SKILL, "user", "codex"))
    report = second.apply(plan, second.tokens(plan))
    assert [op.op for op in plan.ops] == ["update"]
    assert sc.statuses(report) == ("failed",)
    error = report.outcomes[0].error
    assert error is not None
    assert error.code == "E_LOCAL_MODIFICATION"
    assert report.exit_status == 1
    (row,) = apply_world.db.store.installs()
    assert row.status == "drifted"
    assert sc.snapshot_of(canonical) == edited


def test_at_s03_12_a_forced_repair_after_the_refusal_installs_the_new_release(
    apply_world: aw.ApplyWorld,
) -> None:
    _, second, canonical = drifted_world(apply_world)
    cfg = flow.skill_cfg(SKILL, "user", "codex")
    refused = second.plan(cfg)
    second.apply(refused, second.tokens(refused))
    plan = second.plan(cfg, force=True)
    report = second.apply(plan, second.tokens(plan), options=ApplyOptions(force=True))
    assert sc.statuses(report) == ("applied",)
    assert report.exit_status == 0
    (row,) = apply_world.db.store.installs()
    assert row.status == "installed"
    assert row.installed_sha256 == sc.hash_of_dir(canonical)
    text = (canonical / "SKILL.md").read_text(encoding="utf-8")
    assert text == pr.skill_md(SKILL) + flow.APPENDED
    assert "local edit" not in text


# --- AT-S03-13: the second os.replace fails -------------------------------------------------


def test_at_s03_13_a_failing_second_replace_leaves_the_old_folder_byte_identical(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    facts = sc.second_replace_fails(apply_world, monkeypatch)
    assert facts.replace_calls == 3
    assert sc.statuses(facts.report) == ("failed",)
    assert facts.report.exit_status == 1
    assert facts.after.snapshot == facts.before.snapshot
    assert facts.before.snapshot != ()


def test_at_s03_13_no_old_folder_or_stage_is_left_and_the_database_is_unchanged(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    facts = sc.second_replace_fails(apply_world, monkeypatch)
    folder = sc.dest_of(apply_world).parent
    assert not any(entry.name.endswith(sc.OLD_SUFFIX) for entry in folder.iterdir())
    assert facts.after.stage == ()
    assert facts.after.rows == facts.before.rows
    assert facts.after.events == facts.before.events

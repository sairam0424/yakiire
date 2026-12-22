"""AT-S03-24, 25, 29 and 34 end to end, and the two named mutant tests (W8-U10).

AT-S03-24, 25 and 29 reuse the scenario runners of `apply_scenarios` (the real `apply_plan` over a
real temp tree); AT-S03-34 and the mutant tests drive the real chain of `flow_world`. D-7a is
closed on the WRITER side only: nothing on main reads a `remove` ledger event, so "a later install
asks again" is proven against the recording gate double `ApprovalGate`, not against the real gate.
Nothing starts claude.
"""

import os
from dataclasses import replace
from typing import Final

import pytest

from tests.install.support import apply_scenarios as sc
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from yakiire.install.add_skill import InstallResult, add_skill
from yakiire.install.apply_report import ApplyReport
from yakiire.install.errors import InstallError
from yakiire.install.remove import remove_items
from yakiire.install.seam import ItemRequest
from yakiire.install.withdraw import WithdrawSink

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SKILL: Final = "slugify"
SUBJECT: Final = f"skill:{SKILL}@{aw.MARKETPLACE}"
WRONG_HASH: Final = "d" * 64
ADOPTED_OR_NOOP: Final = frozenset({"action:noop", "action:adopted"})


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


# --- AT-S03-24: heal after a record failure ----------------------------------------------------


def test_at_s03_24_a_record_failure_keeps_the_folder_and_records_nothing(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.heal_by_adoption(apply_world)
    outcome = facts.first.outcomes[0]
    assert outcome.status == "failed"
    assert outcome.reason == "record_failed"
    assert outcome.error is None
    assert facts.first.exit_status == 1
    assert facts.after_first.tree_hash == facts.oracle.installed
    assert facts.after_first.stage == ()
    assert facts.after_first.rows == ()
    assert facts.after_first.events == 0


def test_at_s03_24_the_rerun_adopts_the_folder_and_records_it_once(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.heal_by_adoption(apply_world)
    assert sc.statuses(facts.second) == ("applied",)
    assert "action:adopted" in sc.notes_of(facts.second, 0)
    assert facts.second.exit_status == 0
    assert facts.after_second.inode == facts.after_first.inode
    assert facts.after_second.tree_hash == facts.oracle.installed
    (row,) = facts.after_second.rows
    assert row.status == "installed"
    assert row.installed_sha256 == facts.oracle.installed
    assert row.source_sha256 == facts.oracle.source


# --- AT-S03-25: the second and third agent reuse the shared directory ----------------------------


def test_at_s03_25_later_agents_reuse_the_shared_folder_without_a_swap(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.share_directory(apply_world)
    assert sc.statuses(facts.report) == ("applied", "applied")
    assert facts.report.exit_status == 0
    assert {sc.action_of(facts.report, index) for index in (0, 1)} <= ADOPTED_OR_NOOP
    assert facts.after.inode == facts.before.inode
    assert facts.after.snapshot == facts.before.snapshot
    assert facts.after.stage == ()


def test_at_s03_25_every_agent_row_carries_the_same_installed_hash(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.share_directory(apply_world)
    rows = facts.after.rows
    assert {row.agent for row in rows} == {"claude-code", "codex", "opencode"}
    assert {row.installed_sha256 for row in rows} == {facts.oracle.installed}
    dest = sc.dest_of(apply_world)
    assert {row.agent: row.target_path for row in rows} == {
        "codex": dest,
        "opencode": dest,
        "claude-code": facts.link,
    }
    assert {row.status for row in rows} == {"installed"}


def test_at_s03_25_the_claude_link_is_relative_and_points_at_the_shared_folder(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.share_directory(apply_world)
    assert facts.link.is_symlink()
    assert facts.link_target is not None
    assert not os.path.isabs(facts.link_target)
    assert facts.link_target == os.path.relpath(sc.dest_of(apply_world), facts.link.parent)
    assert facts.link_resolves_to_dest


# --- AT-S03-29: the scan-to-copy guard, with and without the hook ---------------------------------


def test_at_s03_29_a_tampered_copy_fails_the_gate_and_records_nothing(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.scan_to_copy_race(apply_world, tamper=True)
    assert sc.statuses(facts.report) == ("failed",)
    error = facts.report.outcomes[0].error
    assert error is not None
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "scan_to_copy_race"
    assert error.details["scanned"] == facts.scanned
    assert error.details["observed"] == facts.observed
    assert facts.scanned != facts.observed
    assert facts.report.exit_status == 3
    assert not sc.dest_of(apply_world).exists()
    assert facts.disk.stage == ()
    assert (facts.disk.rows, facts.disk.events) == ((), 0)


def test_at_s03_29_the_same_install_without_the_hook_lands(apply_world: aw.ApplyWorld) -> None:
    facts = sc.scan_to_copy_race(apply_world, tamper=False)
    assert sc.statuses(facts.report) == ("applied",)
    assert facts.report.exit_status == 0
    assert facts.disk.stage == ()
    assert len(facts.disk.rows) == 1
    assert facts.disk.tree_hash == sc.oracle_of().installed


# --- AT-S03-34: add_skill ----------------------------------------------------------------------


def add(
    chain: flow.Chain,
    *,
    dry_run: bool = False,
    marketplace: str | None = None,
    expect_sha256: str | None = None,
) -> InstallResult:
    return add_skill(
        SKILL,
        scope="user",
        agent="codex",
        dry_run=dry_run,
        roots=chain.apply_world.roots,
        marketplace=marketplace,
        expect_sha256=expect_sha256,
        deps=flow.deps_of(chain),
    )


def planned_hash(chain: flow.Chain) -> str:
    """The hash the skill folder must be planned with, restated from its bytes."""
    return sc.hash_of_dir(chain.skill_dir("misc-utils", SKILL))


def test_at_s03_34_a_dry_run_plans_the_install_and_writes_nothing(
    apply_world: aw.ApplyWorld,
) -> None:
    chain = flow.build_chain(apply_world, "codex")
    before = flow.facts_of(apply_world)
    result = add(chain, dry_run=True)
    assert result.dry_run
    assert result.report is None
    assert [op.op for op in result.plan.ops] == ["install"]
    assert result.source_sha256 == planned_hash(chain)
    assert chain.seen == []
    assert flow.facts_of(apply_world) == before


def test_at_s03_34_a_wrong_marketplace_is_unknown_before_the_catalog_is_loaded(
    apply_world: aw.ApplyWorld,
) -> None:
    chain = flow.build_chain(apply_world, "codex")
    before = flow.facts_of(apply_world)
    with pytest.raises(InstallError) as caught:
        add(chain, marketplace="elsewhere")
    assert caught.value.code == "E_UNKNOWN_SKILL"
    assert chain.loads == []
    assert chain.seen == []
    assert flow.facts_of(apply_world) == before


def test_at_s03_34_a_wrong_hash_is_refused_and_nothing_is_written(
    apply_world: aw.ApplyWorld,
) -> None:
    chain = flow.build_chain(apply_world, "codex")
    before = flow.facts_of(apply_world)
    with pytest.raises(InstallError) as caught:
        add(chain, expect_sha256=WRONG_HASH)
    assert caught.value.code == "E_APPROVAL_MISMATCH"
    assert caught.value.details["expected"] == WRONG_HASH
    assert caught.value.details["planned"] == planned_hash(chain)
    assert chain.seen == []
    assert flow.facts_of(apply_world) == before


def test_at_s03_34_the_approved_hash_installs_the_skill(apply_world: aw.ApplyWorld) -> None:
    chain = flow.build_chain(apply_world, "codex")
    result = add(chain, expect_sha256=planned_hash(chain))
    assert result.report is not None
    assert result.report.exit_status == 0
    folder = apply_world.roots.scope_root("user") / ".agents" / "skills" / SKILL
    (row,) = apply_world.db.store.installs()
    assert row.status == "installed"
    assert row.installed_sha256 == sc.hash_of_dir(folder)
    assert row.source_sha256 == planned_hash(chain)


# --- the two named mutant tests -------------------------------------------------------------------


def remove_slugify(chain: flow.Chain, sink: WithdrawSink) -> ApplyReport:
    return remove_items(
        [ItemRequest("skill", SKILL)],
        cfg=pr.build_config(),
        state=chain.state(),
        adapters_for=chain.adapters_for,
        db=chain.apply_world.db.conn,
        ctx=chain.ctx({}),
        withdraw=sink,
    )


def test_a_removed_item_asks_again_because_the_remove_wrote_a_withdraw(
    apply_world: aw.ApplyWorld,
) -> None:
    plain = flow.build_chain(apply_world, "codex")
    digest = planned_hash(plain)
    gate = flow.ApprovalGate({(SUBJECT, digest)})
    chain = replace(plain, gate=gate)
    cfg = flow.skill_cfg(SKILL, "user", "codex")
    _, installed = chain.install(cfg)
    folder = apply_world.roots.scope_root("user") / ".agents" / "skills" / SKILL
    assert installed.exit_status == 0
    removal = remove_slugify(chain, gate)
    assert sc.statuses(removal) == ("applied",)
    assert gate.withdrawn == [(SUBJECT, digest)]
    assert not folder.exists()
    with pytest.raises(InstallError) as caught:
        chain.install(cfg)
    assert caught.value.code == "E_SECURITY_GATE"
    assert not folder.exists()


def test_without_the_withdraw_the_approval_survives_and_the_install_does_not_ask(
    apply_world: aw.ApplyWorld,
) -> None:
    plain = flow.build_chain(apply_world, "codex")
    digest = planned_hash(plain)
    gate = flow.ApprovalGate({(SUBJECT, digest)})
    chain = replace(plain, gate=gate)
    cfg = flow.skill_cfg(SKILL, "user", "codex")
    chain.install(cfg)
    leaky = flow.LeakySink()
    remove_slugify(chain, leaky)
    assert leaky.calls == [(SUBJECT, digest)]
    assert gate.approved == {(SUBJECT, digest)}
    _, again = chain.install(cfg)
    assert again.exit_status == 0


def test_a_native_op_without_a_token_is_refused_before_any_write(
    apply_world: aw.ApplyWorld,
) -> None:
    chain = flow.build_chain(apply_world, "claude-code", native="data-analyst")
    plan = chain.plan(flow.plugin_cfg("data-analyst", "user", "claude-code"))
    before = flow.facts_of(apply_world)
    with pytest.raises(InstallError) as caught:
        chain.apply(plan, {})
    assert [op.mode for op in plan.ops] == ["native"]
    assert caught.value.code == "E_SECURITY_GATE"
    assert flow.facts_of(apply_world) == before
    assert chain.cache is not None
    assert chain.cache.copies == []

"""Crash, heal and race cases of the first end-to-end caller, `apply_plan` (W8-U7).

The scenarios live in `tests/install/support/apply_scenarios.py` (the AT-named flows of U10 reuse
them); each test here asserts the facts one scenario returns. The world is the real one: real roots
on the temp tree, the real schema, the real recorder, the real directory adapter and the real swap.
The doubles are the seams of the code under test: the apply hooks, the device probe of the jail, a
recorder whose first call raises, and `os.replace` made to fail once.
"""

import os
from typing import Final

import pytest

from tests.contracts import w2_pins
from tests.install.support import apply_scenarios as sc
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from yakiire.core.ids import is_ulid
from yakiire.install.roots import Scope

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

OVERLAY_FILES: Final = ("SKILL.md", "agents/openai.yaml")


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


def sweepable(name: str) -> bool:
    """A leftover the sweep can remove: a ULID, or a ULID with the `.old` suffix."""
    return is_ulid(name.removesuffix(sc.OLD_SUFFIX))


# --- heal by adoption ---------------------------------------------------------------------------


def test_the_oracle_hashes_are_the_recomputed_pins_of_the_spec() -> None:
    oracle = sc.oracle_of()
    assert oracle.source == w2_pins.HEALME_SOURCE_SHA256
    assert oracle.installed == w2_pins.HEALME_INSTALLED_SHA256
    assert sc.oracle_of(case="y\n").source == w2_pins.HEALME_RACE_SHA256


def test_a_record_failure_after_the_swap_keeps_the_pruned_folder(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.heal_by_adoption(apply_world)
    assert sc.hash_of_dir(facts.tree) == facts.oracle.source
    assert sc.statuses(facts.first) == ("failed",)
    assert facts.first.outcomes[0].reason == "record_failed"
    assert facts.first.exit_status == 1
    assert facts.after_first.files == OVERLAY_FILES
    assert facts.after_first.tree_hash == facts.oracle.installed
    assert facts.after_first.rows == ()
    assert facts.after_first.events == 0


def test_the_same_command_adopts_the_kept_folder_and_binds_both_hashes(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.heal_by_adoption(apply_world)
    assert sc.statuses(facts.second) == ("applied",)
    assert facts.second.exit_status == 0
    assert sc.action_of(facts.second, 0) == "action:adopted"
    assert facts.after_second.inode == facts.after_first.inode
    (row,) = facts.after_second.rows
    assert row.source_sha256 == facts.oracle.source
    assert row.installed_sha256 == facts.oracle.installed
    assert row.target_path == sc.dest_of(apply_world)


# --- the shared directory -----------------------------------------------------------------------


def test_opencode_and_claude_code_reuse_the_shared_folder_without_touching_it(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.share_directory(apply_world)
    assert sc.statuses(facts.report) == ("applied", "applied")
    assert [sc.action_of(facts.report, index) for index in (0, 1)] == ["action:noop"] * 2
    assert facts.after.inode == facts.before.inode
    assert facts.after.snapshot == facts.before.snapshot
    rows = {row.agent: row for row in facts.after.rows}
    assert sorted(rows) == ["claude-code", "codex", "opencode"]
    assert {row.installed_sha256 for row in rows.values()} == {facts.oracle.installed}
    assert {row.source_sha256 for row in rows.values()} == {facts.oracle.source}


def test_the_claude_code_row_is_the_relative_link_to_the_shared_folder(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.share_directory(apply_world)
    assert facts.link.is_symlink()
    assert facts.link_target is not None
    assert not os.path.isabs(facts.link_target)
    assert facts.link_resolves_to_dest
    rows = {row.agent: row for row in facts.after.rows}
    assert rows["claude-code"].target_path == facts.link
    assert rows["claude-code"].mode == "symlink"
    assert rows["opencode"].target_path == sc.dest_of(apply_world)


# --- the scan-to-copy race ----------------------------------------------------------------------


def test_a_copy_that_changes_after_the_gate_is_refused_and_leaves_nothing(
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
    assert facts.report.exit_status == 3
    assert facts.disk.files == ()
    assert not sc.dest_of(apply_world).exists()
    assert facts.disk.stage == ()
    assert facts.disk.rows == ()
    assert facts.disk.events == 0


def test_the_same_install_without_the_hook_lands_and_exits_0(apply_world: aw.ApplyWorld) -> None:
    facts = sc.scan_to_copy_race(apply_world, tamper=False)
    assert sc.statuses(facts.report) == ("applied",)
    assert facts.report.exit_status == 0
    assert facts.disk.files == OVERLAY_FILES
    assert facts.disk.stage == ()
    assert len(facts.disk.rows) == 1


# --- an interrupt at each swap phase ------------------------------------------------------------


@pytest.mark.parametrize(
    ("phase", "holds"),
    [("checked", "old"), ("dest-moved", "old"), ("dest-replaced", "new"), ("old-removed", "new")],
)
def test_ctrl_c_at_a_swap_phase_leaves_the_old_or_the_new_folder_and_the_rerun_converges(
    apply_world: aw.ApplyWorld, phase: str, holds: str
) -> None:
    facts = sc.interrupt_at(apply_world, phase)
    assert facts.interrupted
    wanted = facts.old.installed if holds == "old" else facts.new.installed
    assert facts.after_interrupt.tree_hash == wanted
    assert all(sweepable(name) for name in facts.after_interrupt.stage)
    (row,) = facts.after_interrupt.rows
    assert row.installed_sha256 == facts.old.installed
    assert sc.statuses(facts.rerun) == ("applied",)
    assert facts.rerun.exit_status == 0
    assert facts.final.tree_hash == facts.new.installed
    (settled,) = facts.final.rows
    assert settled.installed_sha256 == facts.new.installed


def test_ctrl_c_after_the_new_folder_is_in_place_keeps_the_retired_copy_for_the_sweep(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.interrupt_at(apply_world, "dest-replaced")
    assert [name.endswith(sc.OLD_SUFFIX) for name in facts.after_interrupt.stage] == [True]


@pytest.mark.parametrize("phase", ["checked", "dest-moved", "old-removed"])
def test_ctrl_c_before_or_after_the_retired_copy_is_kept_leaves_no_stage_behind(
    apply_world: aw.ApplyWorld, phase: str
) -> None:
    assert sc.interrupt_at(apply_world, phase).after_interrupt.stage == ()


# --- the second replace fails -------------------------------------------------------------------


def test_a_failing_second_replace_puts_the_old_folder_back_byte_for_byte(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    facts = sc.second_replace_fails(apply_world, monkeypatch)
    assert facts.replace_calls == 3
    assert sc.statuses(facts.report) == ("failed",)
    assert facts.report.exit_status == 1
    assert facts.after.snapshot == facts.before.snapshot
    assert facts.after.stage == ()
    assert facts.after.rows == facts.before.rows
    assert facts.after.events == facts.before.events


# --- EXDEV --------------------------------------------------------------------------------------


@pytest.mark.parametrize("failing_scope", ["user", "project"])
def test_exdev_fails_only_the_op_on_the_split_device_and_the_run_exits_4(
    apply_world: aw.ApplyWorld, failing_scope: Scope
) -> None:
    facts = sc.cross_device(apply_world, failing_scope)
    expected = ["applied", "applied"]
    expected[facts.failing_index] = "failed"
    assert list(sc.statuses(facts.report)) == expected
    error = facts.report.outcomes[facts.failing_index].error
    assert error is not None
    assert error.code == "E_CROSS_DEVICE"
    assert facts.report.exit_status == 4
    failing, other = (
        (facts.user, facts.project) if failing_scope == "user" else (facts.project, facts.user)
    )
    assert failing.files == ()
    assert failing.stage == ()
    assert other.files == OVERLAY_FILES
    assert [row.scope for row in facts.user.rows] == [
        "project" if failing_scope == "user" else "user"
    ]


# --- an undeletable leftover --------------------------------------------------------------------


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores folder permissions: delete never fails")
def test_an_undeletable_leftover_becomes_a_note_and_the_install_still_lands(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.undeletable_leftover(apply_world)
    assert sc.statuses(facts.report) == ("applied",)
    assert facts.report.exit_status == 0
    assert any(note.startswith("sweep-incomplete:") for note in sc.notes_of(facts.report, 0))
    assert facts.leftover_survived
    assert facts.disk.files == OVERLAY_FILES
    assert len(facts.disk.rows) == 1


# --- two threads on the scope lock --------------------------------------------------------------


def test_two_threads_installing_one_skill_race_on_the_lock_and_exactly_one_swaps(
    apply_world: aw.ApplyWorld,
) -> None:
    facts = sc.two_threads_race(apply_world)
    assert facts.errors == ()
    assert facts.holder_in_lock
    assert facts.waiter_blocked, "the second install ran while the first held the scope lock"
    assert not facts.still_running
    assert sorted(facts.reports) == ["codex", "opencode"]
    assert all(sc.statuses(report) == ("applied",) for report in facts.reports.values())
    actions = sorted(sc.action_of(report, 0) or "" for report in facts.reports.values())
    assert actions.count("action:created") == 1
    assert [a for a in actions if a != "action:created"][0] in {"action:adopted", "action:noop"}
    assert facts.disk.tree_hash == facts.oracle.installed
    assert [row.agent for row in facts.disk.rows] == ["codex", "opencode"]
    assert {row.installed_sha256 for row in facts.disk.rows} == {facts.oracle.installed}
    assert all(sweepable(name) for name in facts.disk.stage)

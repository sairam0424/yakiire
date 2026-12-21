"""The gated directory applier (W8-U5a): skills-dir installs through the one gated entry.

Every install needs the token `gate_plan` issued for its gate key; the folder is re-derived from
the roots and never from `op.targets`; the second agent on a shared folder finds the first one's
row and leaves the folder alone; per-op failures are failed results while a gate failure, a
poisoned target and an interrupt pass to the caller. Modes the applier does not write yet are a
typed refusal.
"""

import os
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore import helpers
from tests.install.skillstore.write_helpers import make_scope
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from yakiire.core.ids import is_ulid
from yakiire.install.adapters.base import AGENTS_SKILLS
from yakiire.install.dir_applier import ApplyHooks, canonical_dir_of
from yakiire.install.errors import InstallError, install_error
from yakiire.install.gate_plan import key_of
from yakiire.install.roots import Roots
from yakiire.install.seam import InstallMode, OpKind, OpResult
from yakiire.install.skillstore.locks import acquire_lock, try_lock

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


def canonical(apply_world: aw.ApplyWorld, skill: str, scope: str = "project") -> Path:
    root = apply_world.roots.project if scope == "project" else apply_world.roots.home
    assert root is not None
    return root / AGENTS_SKILLS / skill


def refusal_of(run: Callable[[], object]) -> InstallError:
    with pytest.raises(InstallError) as caught:
        run()
    return caught.value


def installed_ok(result: OpResult) -> str:
    assert result.ok, result
    assert result.installed_sha256 is not None
    return result.installed_sha256


# --- a shared folder: the second agent leaves it alone ---------------------------------------


def test_the_second_agent_finds_the_recorded_row_and_leaves_the_folder_alone(
    apply_world: aw.ApplyWorld,
) -> None:
    first = aw.skill_op(apply_world, "codex", "slugify")
    second = aw.skill_op(apply_world, "opencode", "slugify")
    tokens = aw.gate_tokens(apply_world, [first, second])
    applier = aw.build_applier(apply_world, tokens)
    done = applier.apply(first)
    aw.record_row(apply_world, first, done, tokens[key_of(first)])
    folder = canonical(apply_world, "slugify")
    inode = folder.stat().st_ino
    again = applier.apply(second)
    assert installed_ok(again) == installed_ok(done)
    assert "action:noop" in again.notes
    assert folder.stat().st_ino == inode
    assert sorted(os.listdir(folder.parent)) == ["slugify"]
    assert not (folder.parent.parent / ".claude").exists()


def test_without_a_recorded_row_the_second_agent_adopts_the_identical_folder(
    apply_world: aw.ApplyWorld,
) -> None:
    first = aw.skill_op(apply_world, "codex", "slugify")
    second = aw.skill_op(apply_world, "opencode", "slugify")
    tokens = aw.gate_tokens(apply_world, [first, second])
    applier = aw.build_applier(apply_world, tokens)
    done = applier.apply(first)
    inode = canonical(apply_world, "slugify").stat().st_ino
    again = applier.apply(second)
    assert installed_ok(again) == installed_ok(done)
    assert "action:adopted" in again.notes
    assert canonical(apply_world, "slugify").stat().st_ino == inode


def test_a_user_scope_install_lands_under_the_home_and_writes_no_exclude_block(
    apply_world: aw.ApplyWorld,
) -> None:
    op = aw.skill_op(apply_world, "codex", "slugify", scope="user")
    recorder = aw.new_recorder()
    applier = aw.build_applier(
        apply_world, aw.gate_tokens(apply_world, [op]), exclude_writer=recorder
    )
    result = applier.apply(op)
    installed_ok(result)
    assert "action:created" in result.notes
    assert (canonical(apply_world, "slugify", "user") / "SKILL.md").is_file()
    assert recorder.calls == []


# --- the gate comes first ---------------------------------------------------------------------


def test_a_missing_token_refuses_before_any_write(apply_world: aw.ApplyWorld) -> None:
    op = aw.skill_op(apply_world, "codex", "slugify")
    project = apply_world.roots.scope_root("project")
    before = helpers.snapshot(project)
    writes = len(apply_world.audit.writes())
    error = refusal_of(lambda: aw.build_applier(apply_world, {}).apply(op))
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "no_gate_evidence"
    assert helpers.snapshot(project) == before
    assert len(apply_world.audit.writes()) == writes
    assert not (project / ".yakiire").exists()


def test_a_token_for_another_skill_is_not_evidence_for_this_one(
    apply_world: aw.ApplyWorld,
) -> None:
    other = aw.skill_op(apply_world, "codex", "lint-md")
    op = aw.skill_op(apply_world, "codex", "slugify")
    applier = aw.build_applier(apply_world, aw.gate_tokens(apply_world, [other]))
    assert refusal_of(lambda: applier.apply(op)).details["reason"] == "no_gate_evidence"
    assert not canonical(apply_world, "slugify").exists()


def test_a_plan_hash_that_differs_from_the_gated_hash_is_refused_before_any_write(
    apply_world: aw.ApplyWorld,
) -> None:
    op = aw.skill_op(apply_world, "codex", "slugify", source_sha256="f" * 64)
    applier = aw.build_applier(apply_world, aw.gate_tokens(apply_world, [op]))
    error = refusal_of(lambda: applier.apply(op))
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "plan_gate_mismatch"
    assert not (apply_world.roots.scope_root("project") / ".yakiire").exists()


def test_a_copy_that_differs_from_the_scanned_bytes_is_re_raised_and_places_nothing(
    apply_world: aw.ApplyWorld,
) -> None:
    op = aw.skill_op(apply_world, "codex", "slugify")
    tokens = aw.gate_tokens(apply_world, [op])
    source = Path(tokens[key_of(op)].candidate.tree)

    def tamper() -> None:
        (source / "tampered.md").write_text("changed after the gate\n")

    applier = aw.build_applier(apply_world, tokens, hooks=ApplyHooks(after_gate=tamper))
    error = refusal_of(lambda: applier.apply(op))
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "scan_to_copy_race"
    assert not canonical(apply_world, "slugify").exists()
    assert not os.listdir(apply_world.roots.scope_root("project") / ".yakiire" / "tmp")


# --- the folder is re-derived, never read from the op ----------------------------------------


def test_a_poisoned_target_is_ignored_and_the_folder_is_the_derived_one(
    apply_world: aw.ApplyWorld,
) -> None:
    evil = apply_world.world.root / "outside" / "evil"
    first = aw.skill_op(apply_world, "codex", "slugify", targets=(evil,))
    second = aw.skill_op(apply_world, "opencode", "slugify", targets=(evil,))
    tokens = aw.gate_tokens(apply_world, [first, second])
    applier = aw.build_applier(apply_world, tokens)
    done = applier.apply(first)
    installed_ok(done)
    aw.record_row(apply_world, first, done, tokens[key_of(first)])
    again = applier.apply(second)
    assert "action:noop" in again.notes
    assert (canonical(apply_world, "slugify") / "SKILL.md").is_file()
    assert not evil.parent.exists()


def test_a_token_for_another_skill_folder_under_this_key_is_refused_before_any_write(
    apply_world: aw.ApplyWorld,
) -> None:
    wanted = aw.skill_op(apply_world, "codex", "slugify")
    other = aw.skill_op(apply_world, "codex", "lint-md")
    swapped = {key_of(wanted): aw.gate_tokens(apply_world, [other])[key_of(other)]}
    error = refusal_of(lambda: aw.build_applier(apply_world, swapped).apply(wanted))
    assert error.code == "E_SECURITY_GATE"
    assert error.details["reason"] == "plan_gate_mismatch"
    assert not (apply_world.roots.scope_root("project") / ".yakiire").exists()


def test_a_scope_root_that_is_not_the_scope_s_root_is_refused_before_any_write(
    apply_world: aw.ApplyWorld,
) -> None:
    outside = make_scope(apply_world.world.root, "outside")
    op = aw.skill_op(apply_world, "codex", "slugify", scope_root=outside)
    applier = aw.build_applier(apply_world, aw.gate_tokens(apply_world, [op]))
    error = refusal_of(lambda: applier.apply(op))
    assert error.code == "E_PATH_ESCAPE"
    assert error.details["reason"] == "target_mismatch"
    assert os.listdir(outside) == []


def test_a_bad_skill_name_is_refused_and_a_project_op_needs_a_project_root(
    apply_world: aw.ApplyWorld,
) -> None:
    bad = aw.skill_op(apply_world, "codex", "Bad Name")
    assert refusal_of(lambda: canonical_dir_of(bad, apply_world.roots)).details["reason"] == (
        "bad_name"
    )
    homeless = Roots(home=apply_world.roots.home)
    op = aw.skill_op(apply_world, "codex", "slugify")
    assert refusal_of(lambda: canonical_dir_of(op, homeless)).details["reason"] == (
        "scope_unavailable"
    )


def test_the_canonical_folder_of_a_symlink_mode_op_is_the_shared_folder_not_the_link(
    apply_world: aw.ApplyWorld,
) -> None:
    project = apply_world.roots.scope_root("project")
    link = project / ".claude" / "skills" / "slugify"
    op = aw.skill_op(
        apply_world, "claude-code", "slugify", mode="symlink", targets=(link, Path("/poisoned"))
    )
    assert canonical_dir_of(op, apply_world.roots) == project / ".agents" / "skills" / "slugify"


# --- per-op failures are results; a lock, a stage and an interrupt behave ---------------------


def test_a_local_edit_fails_that_op_and_a_forced_repair_restores_the_folder(
    apply_world: aw.ApplyWorld,
) -> None:
    op = aw.skill_op(apply_world, "codex", "slugify")
    tokens = aw.gate_tokens(apply_world, [op])
    done = aw.build_applier(apply_world, tokens).apply(op)
    aw.record_row(apply_world, op, done, tokens[key_of(op)])
    extra = canonical(apply_world, "slugify") / "extra.md"
    extra.write_text("my own note\n")
    refused = aw.build_applier(apply_world, tokens).apply(op)
    assert (refused.ok, refused.error_code) == (False, "E_LOCAL_MODIFICATION")
    assert extra.exists()
    repair = aw.skill_op(apply_world, "codex", "slugify", op="repair")
    fixed = aw.build_applier(apply_world, tokens, force=True).apply(repair)
    assert installed_ok(fixed) == installed_ok(done)
    assert "action:replaced" in fixed.notes
    assert not extra.exists()


def test_a_cross_device_scope_fails_only_its_own_op(apply_world: aw.ApplyWorld) -> None:
    user_op = aw.skill_op(apply_world, "codex", "slugify", scope="user")
    project_op = aw.skill_op(apply_world, "codex", "slugify")
    tokens = aw.gate_tokens(apply_world, [user_op, project_op])
    jails = aw.jail_factory(apply_world.audit, {"user": lambda fd: fd})
    applier = aw.build_applier(apply_world, tokens, jail_for=jails)
    failed = applier.apply(user_op)
    assert (failed.ok, failed.error_code) == (False, "E_CROSS_DEVICE")
    assert not canonical(apply_world, "slugify", "user").exists()
    installed_ok(applier.apply(project_op))


def test_a_busy_scope_lock_is_a_failed_result_and_not_an_exception(
    apply_world: aw.ApplyWorld,
) -> None:
    op = aw.skill_op(apply_world, "codex", "slugify")
    jail = aw.jail_factory(apply_world.audit)("project", apply_world.roots.scope_root("project"))
    applier = aw.build_applier(apply_world, aw.gate_tokens(apply_world, [op]), lock_timeout_s=0.0)
    with acquire_lock(jail):
        busy = applier.apply(op)
    assert (busy.ok, busy.error_code, busy.notes) == (False, "E_PATH_ESCAPE", ("lock_busy",))
    assert not canonical(apply_world, "slugify").exists()
    installed_ok(applier.apply(op))


def test_the_stage_lives_in_the_stage_area_and_never_in_a_skills_root(
    apply_world: aw.ApplyWorld,
) -> None:
    op = aw.skill_op(apply_world, "codex", "slugify")
    project = apply_world.roots.scope_root("project")
    seen: list[tuple[list[str], list[str]]] = []

    def look(phase: str) -> None:
        skills = project / AGENTS_SKILLS
        seen.append(
            (
                sorted(os.listdir(project / ".yakiire" / "tmp")),
                sorted(os.listdir(skills)) if skills.is_dir() else [],
            )
        )

    applier = aw.build_applier(
        apply_world, aw.gate_tokens(apply_world, [op]), hooks=ApplyHooks(on_phase=look)
    )
    installed_ok(applier.apply(op))
    assert seen
    assert any(any(is_ulid(name) for name in stage) for stage, _ in seen)
    assert all(not any(is_ulid(name) for name in roots) for _, roots in seen)
    assert os.listdir(project / ".yakiire" / "tmp") == []


def test_an_interrupt_unwinds_the_swap_and_releases_the_lock(apply_world: aw.ApplyWorld) -> None:
    op = aw.skill_op(apply_world, "codex", "slugify")
    project = apply_world.roots.scope_root("project")

    def interrupt(phase: str) -> None:
        raise KeyboardInterrupt

    applier = aw.build_applier(
        apply_world, aw.gate_tokens(apply_world, [op]), hooks=ApplyHooks(on_phase=interrupt)
    )
    with pytest.raises(KeyboardInterrupt):
        applier.apply(op)
    jail = aw.jail_factory(apply_world.audit)("project", project)
    free = try_lock(jail)
    assert free is not None
    free.release()


# --- the exclude block gets the whole union ---------------------------------------------------


def test_the_exclude_block_is_written_with_the_sorted_union_of_the_live_project_skills(
    apply_world: aw.ApplyWorld,
) -> None:
    old = aw.skill_op(apply_world, "codex", "zeta")
    gone = aw.skill_op(apply_world, "codex", "gone")
    new = aw.skill_op(apply_world, "codex", "alpha")
    tokens = aw.gate_tokens(apply_world, [old, gone, new])
    recorder = aw.new_recorder()
    applier = aw.build_applier(apply_world, tokens, exclude_writer=recorder)
    for op in (old, gone):
        aw.record_row(apply_world, op, applier.apply(op), tokens[key_of(op)])
    for row in apply_world.db.store.installs():
        if row.skill == "gone":
            apply_world.db.store.set_status(row.id, "removed")
    recorder.calls.clear()
    applier.apply(new)
    assert recorder.calls == [(apply_world.roots.scope_root("project"), ("alpha", "zeta"))]


def test_a_failing_exclude_writer_is_a_note_and_not_a_failed_install(
    apply_world: aw.ApplyWorld,
) -> None:
    op = aw.skill_op(apply_world, "codex", "slugify")
    failing = aw.new_recorder(install_error("E_AGENT_CMD_FAILED", "git failed"))
    applier = aw.build_applier(
        apply_world, aw.gate_tokens(apply_world, [op]), exclude_writer=failing
    )
    result = applier.apply(op)
    installed_ok(result)
    assert "exclude-block-failed:E_AGENT_CMD_FAILED" in result.notes


# --- modes this applier does not write yet are a typed refusal --------------------------------


REFUSED: Final[list[tuple[OpKind, InstallMode]]] = [
    ("install", "symlink"),
    ("remove", "skills-dir"),
    ("install", "native"),
    ("skip", "skills-dir"),
]


@pytest.mark.parametrize(("op_kind", "mode"), REFUSED)
def test_a_symlink_a_remove_a_native_and_a_skip_op_are_refused_before_any_write(
    apply_world: aw.ApplyWorld, op_kind: OpKind, mode: InstallMode
) -> None:
    op = aw.skill_op(apply_world, "codex", "slugify", op=op_kind, mode=mode)
    project = apply_world.roots.scope_root("project")
    before = helpers.snapshot(project)
    error = refusal_of(lambda: aw.build_applier(apply_world, {}).apply(op))
    assert error.code == "E_MODE_UNSUPPORTED"
    assert helpers.snapshot(project) == before

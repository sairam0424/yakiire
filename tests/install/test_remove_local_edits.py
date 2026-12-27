"""Removing a locally edited skill folder keeps a copy of it (S03 findings jail-2 and jail-5).

remove, prune and purge delete the shared folder only while it still holds what yakiire installed
there. A changed folder, or one that cannot be hashed, is moved to `<scope root>/.yakiire/removed`.
`force` deletes, a poisoned stored target moves nothing, and a stale link row neither keeps a clean
folder aside nor refuses an update.
"""

import errno
import os
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install import test_dir_applier_links as links
from tests.install import test_remove as verbs
from tests.install.support import apply_scenarios as sc
from tests.install.support import apply_world as aw
from tests.install.support import fixtures, pure_reconcile
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from yakiire.core.ids import is_ulid
from yakiire.install.adapters.base import AGENTS_SKILLS
from yakiire.install.apply_report import ApplyReport
from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import FsJail
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken
from yakiire.install.remove import prune_items, purge_scope
from yakiire.install.seam import AgentId, InstalledRow, PlannedOp
from yakiire.install.skillstore.hashroles import strict_folder_hash
from yakiire.install.skillstore.swap import KeepEdits, remove_skill_dir

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SKILL: Final = "slugify"
CLAUDE: Final[AgentId] = "claude-code"
CODEX: Final[AgentId] = "codex"


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


# --- helpers ----------------------------------------------------------------------------------


def project_of(apply_world: aw.ApplyWorld) -> Path:
    return apply_world.roots.scope_root("project")


def removed_area(apply_world: aw.ApplyWorld) -> Path:
    return project_of(apply_world) / ".yakiire" / "removed"


def kept_copies(apply_world: aw.ApplyWorld) -> list[Path]:
    area = removed_area(apply_world)
    if not area.is_dir():
        return []
    return sorted(entry for entry in area.iterdir() if entry.name != ".gitignore")


def change_folder(folder: Path, change: str) -> Path:
    """Change the installed folder the way a user would; return the changed file."""
    relative = {
        "edited": "SKILL.md",
        "added": "notes.md",
        "pycache": "__pycache__/tool.cpython-313.pyc",
    }[change]
    target = folder / relative
    target.parent.mkdir(exist_ok=True)
    before = target.read_text(encoding="utf-8") if target.exists() else ""
    target.write_text(f"{before}mine\n", encoding="utf-8")
    return Path(relative)


def install_both(
    apply_world: aw.ApplyWorld,
) -> tuple[list[PlannedOp], list[InstalledRow], dict[GateKey, GateToken]]:
    """Claude (a link row) and Codex (a folder row) on one shared folder."""
    ops = [links.agent_op(apply_world, agent, SKILL) for agent in (CLAUDE, CODEX)]
    tokens = aw.gate_tokens(apply_world, ops)
    applier = aw.build_applier(apply_world, tokens)
    rows = [links.record(apply_world, op, applier.apply(op), tokens[key_of(op)]) for op in ops]
    return ops, rows, tokens


def update_codex_only(apply_world: aw.ApplyWorld, codex_row: InstalledRow) -> InstalledRow:
    """What a Codex update leaves behind: new folder bytes, and a Claude row still at the old."""
    folder = links.canonical(apply_world, SKILL)
    change_folder(folder, "added")
    fresh = replace(codex_row, installed_sha256=strict_folder_hash(folder))
    return apply_world.db.store.upsert_install(fresh)


def run_verb(apply_world: aw.ApplyWorld, verb: str) -> ApplyReport:
    sink = verbs.RecordingSink()
    if verb == "remove":
        return verbs.remove_named(apply_world, sink, SKILL)
    if verb == "prune":
        return prune_items(
            pure_reconcile.build_config(),
            pure_reconcile.build_catalog(apply_world.world.root / "market"),
            pure_reconcile.hosts_for("codex"),
            verbs.state_of(apply_world),
            sc.adapters_for,
            apply_world.db.conn,
            verbs.remove_ctx(apply_world),
            sink,
        )
    return purge_scope(
        "project",
        state=verbs.state_of(apply_world),
        adapters_for=sc.adapters_for,
        db=apply_world.db.conn,
        ctx=verbs.remove_ctx(apply_world),
        withdraw=sink,
        now=lambda: verbs.FAR_FUTURE,
    )


# --- a changed folder is kept -----------------------------------------------------------------


@pytest.mark.parametrize("change", ["edited", "added"])
@pytest.mark.parametrize("verb", ["remove", "prune", "purge"])
def test_a_changed_folder_survives_under_removed(
    apply_world: aw.ApplyWorld, verb: str, change: str
) -> None:
    declared = ("persona:gone",) if verb == "prune" else ("manual",)
    verbs.install(apply_world, [(CODEX, SKILL)], declared=declared)
    folder = verbs.canonical(apply_world, SKILL)
    changed = change_folder(folder, change)
    wanted = (folder / changed).read_text(encoding="utf-8")

    report = run_verb(apply_world, verb)

    assert report.exit_status == 0
    assert sc.statuses(report) == ("applied",)
    assert not folder.exists()
    (copy,) = kept_copies(apply_world)
    assert copy.name.startswith(f"{SKILL}-")
    assert is_ulid(copy.name.removeprefix(f"{SKILL}-"))
    assert (copy / changed).read_text(encoding="utf-8") == wanted
    assert (removed_area(apply_world) / ".gitignore").read_text(encoding="utf-8") == "*\n"
    assert verbs.statuses_by_agent(apply_world) == {(CODEX, SKILL): "removed"}
    result = report.outcomes[0].result
    assert result is not None
    assert "dir:moved" in result.notes
    assert f"kept-copy:{copy}" in result.notes


def test_a_folder_that_only_gained_a_pycache_leaves_the_skills_root_and_is_kept(
    apply_world: aw.ApplyWorld,
) -> None:
    verbs.install(apply_world, [(CODEX, SKILL)])
    folder = verbs.canonical(apply_world, SKILL)
    changed = change_folder(folder, "pycache")
    assert run_verb(apply_world, "remove").exit_status == 0
    assert not folder.exists()
    (copy,) = kept_copies(apply_world)
    assert (copy / changed).is_file()
    assert (copy / "SKILL.md").is_file()


def test_a_folder_that_cannot_be_hashed_is_kept(apply_world: aw.ApplyWorld) -> None:
    verbs.install(apply_world, [(CODEX, SKILL)])
    folder = verbs.canonical(apply_world, SKILL)
    os.symlink("SKILL.md", folder / "alias.md")
    assert run_verb(apply_world, "remove").exit_status == 0
    assert not folder.exists()
    (copy,) = kept_copies(apply_world)
    assert (copy / "alias.md").is_symlink()


def test_a_second_kept_copy_lands_beside_the_first_in_an_existing_area(
    apply_world: aw.ApplyWorld,
) -> None:
    removed_area(apply_world).mkdir(parents=True)
    for _ in range(2):
        verbs.install(apply_world, [(CODEX, SKILL)])
        change_folder(verbs.canonical(apply_world, SKILL), "added")
        assert run_verb(apply_world, "remove").exit_status == 0
    assert len(kept_copies(apply_world)) == 2
    assert (removed_area(apply_world) / ".gitignore").read_text(encoding="utf-8") == "*\n"


# --- what is still deleted, or not touched at all ----------------------------------------------


@pytest.mark.parametrize("verb", ["remove", "prune", "purge"])
def test_a_clean_folder_is_deleted_and_nothing_is_kept(
    apply_world: aw.ApplyWorld, verb: str
) -> None:
    declared = ("persona:gone",) if verb == "prune" else ("manual",)
    verbs.install(apply_world, [(CODEX, SKILL)], declared=declared)
    report = run_verb(apply_world, verb)
    assert sc.statuses(report) == ("applied",)
    assert not verbs.canonical(apply_world, SKILL).exists()
    assert not removed_area(apply_world).exists()
    result = report.outcomes[0].result
    assert result is not None
    assert "dir:removed" in result.notes


def test_a_row_that_is_not_the_last_removes_only_its_link_and_the_edits_stay(
    apply_world: aw.ApplyWorld,
) -> None:
    ops, rows, _ = install_both(apply_world)
    folder = links.canonical(apply_world, SKILL)
    change_folder(folder, "added")
    applier = links.fresh_applier(apply_world, aw.new_recorder())
    done = links.remove_one(apply_world, applier, ops[0], rows[0])
    assert done.ok and done.notes[:2] == ("link:removed", "dir:kept")
    assert not os.path.lexists(links.link_of(apply_world, SKILL))
    assert (folder / "notes.md").is_file()
    assert not removed_area(apply_world).exists()


def test_force_deletes_a_changed_folder(apply_world: aw.ApplyWorld) -> None:
    op = links.agent_op(apply_world, CODEX, SKILL)
    rows = links.install_ops(apply_world, [op], aw.new_recorder())
    folder = links.canonical(apply_world, SKILL)
    change_folder(folder, "edited")
    applier = aw.build_applier(apply_world, {}, force=True)
    done = links.remove_one(apply_world, applier, op, rows[0])
    assert done.ok and "dir:removed" in done.notes
    assert not folder.exists()
    assert not removed_area(apply_world).exists()


@pytest.mark.parametrize("agent", [CODEX, CLAUDE])
def test_a_poisoned_stored_target_moves_nothing(apply_world: aw.ApplyWorld, agent: AgentId) -> None:
    op = links.agent_op(apply_world, agent, SKILL)
    links.install_ops(apply_world, [op], aw.new_recorder())
    folder = links.canonical(apply_world, SKILL)
    change_folder(folder, "added")
    victim = apply_world.world.root / "victim"
    victim.mkdir()
    applier = links.fresh_applier(apply_world, aw.new_recorder())
    with pytest.raises(InstallError) as caught:
        applier.apply(links.removal(op, targets=(victim,)))
    assert caught.value.details["reason"] == "poisoned_target"
    assert (folder / "notes.md").is_file()
    assert victim.is_dir()
    assert not removed_area(apply_world).exists()


def test_the_store_checks_the_stored_target_before_it_moves_a_changed_folder(
    apply_world: aw.ApplyWorld,
) -> None:
    op = links.agent_op(apply_world, CODEX, SKILL)
    links.install_ops(apply_world, [op], aw.new_recorder())
    folder = links.canonical(apply_world, SKILL)
    change_folder(folder, "added")
    jail = aw.jail_factory(apply_world.audit)("project", project_of(apply_world))
    with pytest.raises(InstallError) as caught:
        remove_skill_dir(
            jail,
            skills_root=AGENTS_SKILLS,
            name=SKILL,
            stored_target=apply_world.world.root / "victim",
            is_last_row=True,
            keep=KeepEdits(frozenset(), apply_world.ids.new()),
        )
    assert caught.value.code == "E_PATH_ESCAPE"
    assert (folder / "notes.md").is_file()
    assert not removed_area(apply_world).exists()


# --- a move that fails ------------------------------------------------------------------------


@pytest.mark.parametrize("failure", ["another_device", "linked_area"])
def test_a_move_that_fails_fails_the_op_and_leaves_the_folder(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    op = links.agent_op(apply_world, CODEX, SKILL)
    rows = links.install_ops(apply_world, [op], aw.new_recorder())
    folder = links.canonical(apply_world, SKILL)
    change_folder(folder, "added")
    outside = apply_world.world.root / "outside"
    outside.mkdir()
    if failure == "linked_area":
        removed_area(apply_world).parent.mkdir(exist_ok=True)
        os.symlink(outside, removed_area(apply_world))
    else:
        real_replace = os.replace

        def refuse(src: str, dst: str, **fds: int) -> None:
            if dst.startswith(f"{SKILL}-"):
                raise OSError(errno.EXDEV, "cross-device link")
            real_replace(src, dst, **fds)

        monkeypatch.setattr(os, "replace", refuse)
    applier = links.fresh_applier(apply_world, aw.new_recorder())
    done = links.remove_one(apply_world, applier, op, rows[0])
    assert not done.ok
    assert done.error_code == ("E_CROSS_DEVICE" if failure == "another_device" else "E_PATH_ESCAPE")
    assert "left in place" in done.notes[-1]
    assert (folder / "notes.md").is_file()
    assert list(outside.iterdir()) == []
    assert apply_world.db.store.get_install(rows[0].id) == rows[0]


def test_a_failure_to_delete_a_clean_folder_is_still_not_reported_as_a_move(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    op = links.agent_op(apply_world, CODEX, SKILL)
    rows = links.install_ops(apply_world, [op], aw.new_recorder())

    def refuse(self: FsJail, parent_fd: int, name: str, *, shown: str) -> None:
        raise install_error("E_PATH_ESCAPE", f"cannot write {shown}", {"reason": "not_writable"})

    monkeypatch.setattr(FsJail, "rmtree_at", refuse)
    applier = links.fresh_applier(apply_world, aw.new_recorder())
    done = links.remove_one(apply_world, applier, op, rows[0])
    assert not done.ok
    assert "left in place" not in done.notes[-1]


# --- a stale link row (jail-5) ----------------------------------------------------------------


@pytest.mark.parametrize("first", [0, 1], ids=["claude_first", "codex_first"])
def test_a_stale_link_row_does_not_keep_a_clean_folder_aside(
    apply_world: aw.ApplyWorld, first: int
) -> None:
    ops, rows, _ = install_both(apply_world)
    rows[1] = update_codex_only(apply_world, rows[1])
    applier = links.fresh_applier(apply_world, aw.new_recorder())
    assert links.remove_one(apply_world, applier, ops[first], rows[first]).ok
    last = links.remove_one(apply_world, applier, ops[1 - first], rows[1 - first])
    assert last.ok and "dir:removed" in last.notes
    assert not links.canonical(apply_world, SKILL).exists()
    assert not removed_area(apply_world).exists()


@pytest.mark.parametrize("codex_removed", [False, True], ids=["codex_live", "codex_removed"])
def test_a_stale_link_row_does_not_refuse_an_update(
    apply_world: aw.ApplyWorld, codex_removed: bool
) -> None:
    ops, rows, tokens = install_both(apply_world)
    rows[1] = update_codex_only(apply_world, rows[1])
    if codex_removed:
        applier = links.fresh_applier(apply_world, aw.new_recorder())
        assert links.remove_one(apply_world, applier, ops[1], rows[1]).ok
    done = aw.build_applier(apply_world, tokens).apply(replace(ops[0], op="update"))
    assert done.ok, done
    assert "action:replaced" in done.notes


def test_an_edit_that_matches_no_row_still_refuses_an_update(apply_world: aw.ApplyWorld) -> None:
    ops, _, tokens = install_both(apply_world)
    change_folder(links.canonical(apply_world, SKILL), "edited")
    done = aw.build_applier(apply_world, tokens).apply(replace(ops[0], op="update"))
    assert not done.ok
    assert done.error_code == "E_LOCAL_MODIFICATION"

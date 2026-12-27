"""The Claude link is checked before the shared folder is placed (S03 review, jail-3).

An entry of the user's own at `.claude/skills/<name>` must leave nothing in `.agents/skills`: a
folder that no row records cannot be removed or updated by the tool. The two skills folders may
also be one folder, linked in either direction; a per-skill link has no place then, and both the
install and the removal work.
"""

import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install import test_apply as base
from tests.install.skillstore import helpers
from tests.install.skillstore.write_helpers import (
    CANONICAL,
    LINK_ROOT,
    Recorder,
    make_scope,
    new_jail,
)
from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from yakiire.install import dir_applier
from yakiire.install.apply import apply_plan
from yakiire.install.dir_applier import ApplyHooks
from yakiire.install.dir_links import link_claude
from yakiire.install.errors import InstallError, install_error
from yakiire.install.gate import GateCandidate
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.plan_model import InstallPlan
from yakiire.install.seam import AgentId, InstallMode, PlannedOp
from yakiire.install.skillstore import links

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SLUG: Final = "slugify"
CLAUDE: Final[AgentId] = "claude-code"
CODEX: Final[AgentId] = "codex"
WHERE: Final = {"link_root": LINK_ROOT, "canonical_root": CANONICAL, "name": SLUG}
SHAPES: Final = ("folder", "file", "link")
# (the skills folder that is a link, the real folder it names)
ALIASES: Final = {"forward": (LINK_ROOT, CANONICAL), "reverse": (CANONICAL, LINK_ROOT)}


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


def op_for(apply_world: aw.ApplyWorld, agent: AgentId) -> PlannedOp:
    """The project op the adapter plans: Claude is a `symlink` row aimed at its link."""
    mode: InstallMode = "symlink" if agent == CLAUDE else "skills-dir"
    folder = LINK_ROOT if mode == "symlink" else CANONICAL
    target = apply_world.roots.scope_root("project") / folder / SLUG
    return aw.skill_op(apply_world, agent, SLUG, mode=mode, targets=(target,))


def own_entry(entry: Path, shape: str) -> None:
    """An entry the user made at the link path: a folder, a file or a link of their own."""
    entry.parent.mkdir(parents=True)
    if shape == "folder":
        entry.mkdir()
        (entry / "SKILL.md").write_text("mine", encoding="utf-8")
    elif shape == "file":
        entry.write_text("mine", encoding="utf-8")
    else:
        os.symlink("../../elsewhere", entry)


def make_alias(scope: Path, link_rel: str, real_rel: str) -> None:
    (scope / real_rel).mkdir(parents=True)
    (scope / link_rel).parent.mkdir()
    os.symlink(f"../{real_rel}", scope / link_rel)


# --- an entry of the user's own: nothing is placed --------------------------------------------


@pytest.mark.parametrize("shape", SHAPES)
def test_an_entry_of_the_users_own_at_the_link_path_leaves_no_shared_folder(
    apply_world: aw.ApplyWorld, shape: str
) -> None:
    op = op_for(apply_world, CLAUDE)
    project = apply_world.roots.scope_root("project")
    own_entry(project / LINK_ROOT / SLUG, shape)
    before = helpers.snapshot(project / ".claude")
    recorder = aw.new_recorder()
    applier = aw.build_applier(
        apply_world, aw.gate_tokens(apply_world, [op]), exclude_writer=recorder
    )
    result = applier.apply(op)
    assert (result.ok, result.error_code) == (False, "E_TARGET_NOT_MANAGED")
    assert not os.path.lexists(project / CANONICAL / SLUG)
    assert helpers.snapshot(project / ".claude") == before
    assert recorder.calls == []


def test_a_link_folder_that_leaves_the_scope_is_refused_before_anything_is_placed(
    apply_world: aw.ApplyWorld,
) -> None:
    op = op_for(apply_world, CLAUDE)
    project = apply_world.roots.scope_root("project")
    outside = apply_world.work / "outside"
    outside.mkdir(parents=True)
    (project / ".claude").mkdir()
    os.symlink(outside, project / LINK_ROOT)
    applier = aw.build_applier(apply_world, aw.gate_tokens(apply_world, [op]))
    with pytest.raises(InstallError) as caught:
        applier.apply(op)
    assert caught.value.code == "E_PATH_ESCAPE"
    assert not os.path.lexists(project / CANONICAL / SLUG)
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize("shape", SHAPES)
def test_a_skills_dir_install_is_not_held_to_the_claude_link_check(
    apply_world: aw.ApplyWorld, shape: str
) -> None:
    op = op_for(apply_world, CODEX)
    assert op.mode == "skills-dir"
    project = apply_world.roots.scope_root("project")
    own_entry(project / LINK_ROOT / SLUG, shape)
    before = helpers.snapshot(project / ".claude")
    applier = aw.build_applier(apply_world, aw.gate_tokens(apply_world, [op]))
    result = applier.apply(op)
    assert result.ok, result
    assert "action:created" in result.notes
    assert (project / CANONICAL / SLUG / "SKILL.md").is_file()
    assert helpers.snapshot(project / ".claude") == before


# --- one skills folder under two names --------------------------------------------------------


@pytest.mark.parametrize("alias", ALIASES)
def test_an_aliased_skills_folder_installs_and_removes_cleanly(
    apply_world: aw.ApplyWorld, alias: str
) -> None:
    link_rel, real_rel = ALIASES[alias]
    project = apply_world.roots.scope_root("project")
    make_alias(project, link_rel, real_rel)
    claude, codex = op_for(apply_world, CLAUDE), op_for(apply_world, CODEX)
    tokens = aw.gate_tokens(apply_world, [claude, codex])
    applier = aw.build_applier(apply_world, tokens)
    first = applier.apply(claude)
    assert first.ok, first
    assert {"action:created", "link:aliased"} <= set(first.notes)
    claude_row = aw.record_row(apply_world, claude, first, tokens[key_of(claude)])
    folder = project / real_rel / SLUG
    assert (folder / "SKILL.md").is_file() and not folder.is_symlink()
    second = applier.apply(codex)
    assert second.ok and "action:noop" in second.notes
    codex_row = aw.record_row(apply_world, codex, second, tokens[key_of(codex)])

    early = applier.apply(replace(codex, op="remove"))
    assert early.ok and "dir:kept" in early.notes
    assert apply_world.db.store.set_status(codex_row.id, "removed")
    assert (folder / "SKILL.md").is_file()
    late = applier.apply(replace(claude, op="remove"))
    assert late.ok, late
    assert late.notes[:2] == ("link:aliased", "dir:removed")
    assert apply_world.db.store.set_status(claude_row.id, "removed")

    assert not os.path.lexists(folder)
    assert os.readlink(project / link_rel) == f"../{real_rel}"
    assert (project / real_rel).is_dir()


@pytest.mark.parametrize("alias", ALIASES)
def test_the_three_link_verbs_answer_aliased_in_both_directions_and_write_nothing(
    tmp_path: Path, alias: str
) -> None:
    scope = make_scope(tmp_path)
    make_alias(scope, *ALIASES[alias])
    (scope / CANONICAL / SLUG).mkdir()
    sink = Recorder()
    jail = new_jail(scope, sink)
    before = helpers.snapshot(scope)
    for verb in (links.check_link, links.ensure_link, links.remove_link):
        assert verb(jail, **WHERE) == "aliased", verb.__name__
    assert helpers.snapshot(scope) == before
    assert sink.writes == []


# --- the read-only check ----------------------------------------------------------------------


def test_the_check_says_absent_or_ours_and_writes_nothing(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    sink = Recorder()
    jail = new_jail(scope, sink)
    assert links.check_link(jail, **WHERE) == "absent"
    assert not os.path.lexists(scope / ".claude")
    (scope / LINK_ROOT).mkdir(parents=True)
    os.symlink("../../.agents/skills/slugify", scope / LINK_ROOT / SLUG)
    assert links.check_link(jail, **WHERE) == "ours"
    assert sink.writes == []


@pytest.mark.parametrize("shape", SHAPES)
def test_the_check_refuses_an_entry_we_did_not_make(tmp_path: Path, shape: str) -> None:
    scope = make_scope(tmp_path)
    own_entry(scope / LINK_ROOT / SLUG, shape)
    sink = Recorder()
    with pytest.raises(InstallError) as caught:
        links.check_link(new_jail(scope, sink), **WHERE)
    assert caught.value.code == "E_TARGET_NOT_MANAGED"
    assert sink.writes == []


# --- a link that fails after the folder was placed --------------------------------------------

# Failures of the link call that are not the op's own result: all pass to the caller. Factories,
# so a note added to one test's error never reaches the next test.
LINK_RAISES: Final[tuple[Callable[[], BaseException], ...]] = (
    lambda: FileExistsError("taken"),
    lambda: install_error("E_PATH_ESCAPE", "refused", {"reason": "final_symlink"}),
    KeyboardInterrupt,
)
LINK_RAISE_IDS: Final = ("os-error", "path-refusal", "interrupt")


def taken_after_the_check(project: Path, shape: str) -> ApplyHooks:
    """An entry of the user's own that appears after the preflight looked and found nothing."""
    return ApplyHooks(after_gate=lambda: own_entry(project / LINK_ROOT / SLUG, shape))


def test_a_read_only_claude_skills_folder_leaves_no_shared_folder_and_no_row(
    apply_world: aw.ApplyWorld,
) -> None:
    planned = op_for(apply_world, CLAUDE)
    tokens = aw.gate_tokens(apply_world, [planned])
    op = replace(planned, source_sha256=tokens[key_of(planned)].source_sha256)
    project = apply_world.roots.scope_root("project")
    (project / LINK_ROOT).mkdir(parents=True)
    (project / LINK_ROOT).chmod(0o500)
    try:
        report = apply_plan(
            InstallPlan((op,)),
            base.Probe().adapters_for,
            apply_world.db.conn,
            ctx=base.build_ctx(apply_world, tokens),
        )
    finally:
        (project / LINK_ROOT).chmod(0o755)
    (outcome,) = report.outcomes
    assert outcome.status == "failed"
    error = outcome.error
    assert error is not None
    assert (error.code, error.details["reason"]) == ("E_PATH_ESCAPE", "not_writable")
    assert not os.path.lexists(project / CANONICAL / SLUG)
    assert apply_world.db.store.installs() == ()


@pytest.mark.parametrize("shape", SHAPES)
def test_an_entry_that_appears_after_the_check_takes_the_new_folder_back(
    apply_world: aw.ApplyWorld, shape: str
) -> None:
    op = op_for(apply_world, CLAUDE)
    project = apply_world.roots.scope_root("project")
    recorder = aw.new_recorder()
    applier = aw.build_applier(
        apply_world,
        aw.gate_tokens(apply_world, [op]),
        hooks=taken_after_the_check(project, shape),
        exclude_writer=recorder,
    )
    result = applier.apply(op)
    assert (result.ok, result.error_code) == (False, "E_TARGET_NOT_MANAGED")
    assert not os.path.lexists(project / CANONICAL / SLUG)
    assert os.path.lexists(project / LINK_ROOT / SLUG)
    assert recorder.calls == []


def newer_tokens(apply_world: aw.ApplyWorld, op: PlannedOp) -> dict[GateKey, GateToken]:
    """A token for `op` over a tree that differs from the one `aw.gate_tokens` builds."""
    tree = helpers.build_good(apply_world.work / "newer", SLUG, {"notes.md": "new\n"})
    candidate = GateCandidate(
        kind="skill", name=SLUG, origin="market", tier="domain", tree=tree, version=None
    )
    return dict(zip([key_of(op)], gate_to_tokens(aw.AllowGate(), [candidate]), strict=True))


# What the claude op finds in place: the codex row's folder as it is, the user's identical folder
# that has no row, and the codex row's folder that this op brings new content to.
@pytest.mark.parametrize("found", ["noop", "adopted", "replaced"])
def test_a_folder_that_was_there_before_survives_a_failing_link(
    apply_world: aw.ApplyWorld, found: str
) -> None:
    claude, codex = op_for(apply_world, CLAUDE), op_for(apply_world, CODEX)
    project = apply_world.roots.scope_root("project")
    folder = project / CANONICAL / SLUG
    tokens = aw.gate_tokens(apply_world, [claude, codex])
    first = aw.build_applier(apply_world, tokens).apply(codex)
    if found != "adopted":
        aw.record_row(apply_world, codex, first, tokens[key_of(codex)])
    if found == "replaced":
        tokens = newer_tokens(apply_world, claude)
    before = helpers.snapshot(folder)
    hooks = taken_after_the_check(project, "folder")
    result = aw.build_applier(apply_world, tokens, hooks=hooks).apply(claude)
    assert (result.ok, result.error_code) == (False, "E_TARGET_NOT_MANAGED")
    assert (folder / "SKILL.md").is_file()
    if found == "replaced":
        assert (folder / "notes.md").is_file()
    else:
        assert helpers.snapshot(folder) == before


def test_a_new_folder_that_cannot_be_removed_keeps_the_link_error_and_is_named(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    op = op_for(apply_world, CLAUDE)
    project = apply_world.roots.scope_root("project")
    folder = project / CANONICAL / SLUG

    def lock_the_folder_then_link(*args: Any) -> Any:
        folder.chmod(0o500)
        return link_claude(*args)

    monkeypatch.setattr(dir_applier, "link_claude", lock_the_folder_then_link)
    applier = aw.build_applier(
        apply_world,
        aw.gate_tokens(apply_world, [op]),
        hooks=taken_after_the_check(project, "folder"),
    )
    try:
        result = applier.apply(op)
    finally:
        folder.chmod(0o755)
    assert (result.ok, result.error_code) == (False, "E_TARGET_NOT_MANAGED")
    assert f"folder-left:{folder}" in result.notes
    assert result.notes[-1].startswith(f"{LINK_ROOT}/{SLUG} exists")
    assert (folder / "SKILL.md").is_file()


@pytest.mark.parametrize("make", LINK_RAISES, ids=LINK_RAISE_IDS)
def test_a_link_call_that_raises_takes_the_new_folder_back_and_passes_the_error_on(
    apply_world: aw.ApplyWorld,
    monkeypatch: pytest.MonkeyPatch,
    make: Callable[[], BaseException],
) -> None:
    raised = make()

    def refuse(*args: Any) -> Any:
        raise raised

    monkeypatch.setattr(dir_applier, "link_claude", refuse)
    op = op_for(apply_world, CLAUDE)
    project = apply_world.roots.scope_root("project")
    applier = aw.build_applier(apply_world, aw.gate_tokens(apply_world, [op]))
    with pytest.raises(type(raised)) as caught:
        applier.apply(op)
    assert caught.value is raised
    assert not os.path.lexists(project / CANONICAL / SLUG)
    assert getattr(raised, "__notes__", []) == []


@pytest.mark.parametrize("make", LINK_RAISES, ids=LINK_RAISE_IDS)
def test_a_folder_left_behind_is_named_on_the_error_that_passes_on(
    apply_world: aw.ApplyWorld,
    monkeypatch: pytest.MonkeyPatch,
    make: Callable[[], BaseException],
) -> None:
    raised = make()
    op = op_for(apply_world, CLAUDE)
    project = apply_world.roots.scope_root("project")
    folder = project / CANONICAL / SLUG

    def lock_the_folder_then_raise(*args: Any) -> Any:
        folder.chmod(0o500)
        raise raised

    monkeypatch.setattr(dir_applier, "link_claude", lock_the_folder_then_raise)
    applier = aw.build_applier(apply_world, aw.gate_tokens(apply_world, [op]))
    try:
        with pytest.raises(type(raised)) as caught:
            applier.apply(op)
    finally:
        folder.chmod(0o755)
    assert caught.value is raised
    assert getattr(raised, "__notes__", []) == [f"folder-left:{folder}"]
    assert (folder / "SKILL.md").is_file()

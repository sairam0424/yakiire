"""The Claude link: `.claude/skills/<name>` is a RELATIVE symlink to the shared real folder.

Project install of one skill for claude-code and codex gives one real folder under
`.agents/skills` and one link under `.claude/skills`; a second run changes nothing. The dotfiles
shape (`.claude/skills` itself a link to the canonical folder) needs no per-skill link. A foreign
entry at the link path is never replaced or removed.
"""

import os
from pathlib import Path

import pytest

from tests.install.skillstore.helpers import snapshot
from tests.install.skillstore.write_helpers import (
    CANONICAL,
    LINK_ROOT,
    Recorder,
    make_scope,
    new_jail,
    staged,
)
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.links import ensure_link, link_text, remove_link
from yakiire.install.skillstore.swap import install_staged

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

WHERE = {"link_root": LINK_ROOT, "canonical_root": CANONICAL, "name": "slugify"}


def test_the_link_text_is_relative_to_the_link_folder() -> None:
    assert link_text(LINK_ROOT, CANONICAL, "slugify") == "../../.agents/skills/slugify"
    assert link_text("a/skills", "b/c/skills", "x") == "../../b/c/skills/x"


def test_a_project_install_for_claude_and_codex_is_one_folder_and_one_link_then_a_noop(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    skill = staged(jail, tmp_path / "w1")
    assert install_staged(jail, skill, skills_root=CANONICAL).action == "created"
    assert ensure_link(jail, **WHERE) == "created"
    folder, link = scope / ".agents/skills/slugify", scope / ".claude/skills/slugify"
    assert (folder / "SKILL.md").is_file() and not folder.is_symlink()
    assert os.readlink(link) == "../../.agents/skills/slugify"
    assert link.resolve() == folder.resolve()
    again = staged(jail, tmp_path / "w2")
    outcome = install_staged(
        jail, again, skills_root=CANONICAL, recorded_sha256=skill.installed_sha256
    )
    assert outcome.action == "noop"
    assert ensure_link(jail, **WHERE) == "noop"


def test_a_second_agent_reuses_the_shared_folder_and_only_adds_the_link(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    install_staged(jail, staged(jail, tmp_path / "w1"), skills_root=CANONICAL)
    folder = scope / ".agents/skills/slugify"
    inode = folder.stat().st_ino
    assert ensure_link(jail, **WHERE) == "created"
    assert folder.stat().st_ino == inode


def test_the_dotfiles_shape_needs_no_per_skill_link(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    (scope / ".agents" / "skills" / "slugify").mkdir(parents=True)
    (scope / ".claude").mkdir()
    os.symlink("../.agents/skills", scope / ".claude" / "skills")
    sink = Recorder()
    before = snapshot(scope)
    assert ensure_link(new_jail(scope, sink), **WHERE) == "aliased"
    assert remove_link(new_jail(scope, sink), **WHERE) == "aliased"
    assert snapshot(scope) == before
    assert sink.writes == []


def test_a_real_folder_or_a_foreign_link_at_the_link_path_is_not_managed(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    for shape in ("folder", "link"):
        scope = make_scope(tmp_path, shape)
        jail = new_jail(scope, write_audit)
        (scope / ".claude" / "skills").mkdir(parents=True)
        entry = scope / ".claude" / "skills" / "slugify"
        if shape == "folder":
            entry.mkdir()
            (entry / "mine.txt").write_text("mine")
        else:
            os.symlink("../../elsewhere", entry)
        before = snapshot(scope)
        for action in (ensure_link, remove_link):
            with pytest.raises(InstallError) as info:
                action(jail, **WHERE)
            assert info.value.code == "E_TARGET_NOT_MANAGED"
        assert snapshot(scope) == before


def test_remove_link_removes_our_link_and_reports_an_absent_one(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    install_staged(jail, staged(jail, tmp_path / "w1"), skills_root=CANONICAL)
    ensure_link(jail, **WHERE)
    assert remove_link(jail, **WHERE) == "removed"
    assert not os.path.lexists(scope / ".claude/skills/slugify")
    assert (scope / ".agents/skills/slugify").is_dir()
    assert remove_link(jail, **WHERE) == "absent"


def test_a_link_folder_that_leaves_the_scope_is_refused_naming_the_link(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    outside = tmp_path / "home" / ".ssh"
    outside.mkdir(parents=True)
    (scope / ".claude").mkdir()
    os.symlink(outside, scope / ".claude" / "skills")
    with pytest.raises(InstallError) as info:
        ensure_link(new_jail(scope, write_audit), **WHERE)
    assert info.value.code == "E_PATH_ESCAPE"
    assert LINK_ROOT in str(info.value)
    assert list(outside.iterdir()) == []

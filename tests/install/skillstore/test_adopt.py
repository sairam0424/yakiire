"""Adoption (spec 5.5 step 3), drift and the refusal of anything a folder hash cannot see.

An unrecorded folder is adopted only when its hash equals the INSTALLED hash (never the source
hash) AND it is a plain folder of regular files with the exact modes. A link, a special file, a
link in place of the folder or a mode off 0755/0644 is refused and the folder is left untouched
(LENS-1). A recorded folder that no longer hashes to the recorded value is a local modification:
refused without `force`, restored with it.
"""

import os
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.install.skillstore.helpers import snapshot
from tests.install.skillstore.write_helpers import (
    CANONICAL,
    content_map,
    count_replaces,
    make_scope,
    new_jail,
    staged,
    tmp_entries,
)
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.stage import StagedSkill
from yakiire.install.skillstore.swap import drift_state, install_staged

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def seed(skill: StagedSkill, scope: Path, source: Path | None = None) -> Path:
    """Copy the stage (or `source`) to the installed place, keeping modes and links."""
    dest = scope / ".agents" / "skills" / skill.name
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source or skill.stage_dir, dest, symlinks=True)
    return dest


def test_an_unrecorded_folder_with_the_installed_hash_is_adopted_without_a_swap(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    skill = staged(jail, tmp_path / "w1")
    dest = seed(skill, scope)
    inode, before = dest.stat().st_ino, content_map(dest)
    calls = count_replaces(monkeypatch)
    outcome = install_staged(jail, skill, skills_root=CANONICAL)
    assert outcome.action == "adopted"
    assert calls == []
    assert dest.stat().st_ino == inode
    assert content_map(dest) == before
    assert tmp_entries(scope) == []


def test_an_unrecorded_folder_with_other_bytes_is_not_managed_and_untouched(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    skill = staged(jail, tmp_path / "w1")
    dest = seed(skill, scope)
    (dest / "SKILL.md").write_text("someone else's bytes\n")
    before = snapshot(dest)
    with pytest.raises(InstallError) as info:
        install_staged(jail, skill, skills_root=CANONICAL)
    assert info.value.code == "E_TARGET_NOT_MANAGED"
    assert snapshot(dest) == before
    assert tmp_entries(scope) == []


def test_adoption_compares_with_the_installed_hash_never_the_source_hash(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    source_scope, installed_scope = make_scope(tmp_path, "a"), make_scope(tmp_path, "b")
    for scope, use_source in ((source_scope, True), (installed_scope, False)):
        jail = new_jail(scope, write_audit)
        skill = staged(jail, tmp_path / f"w-{scope.name}", optout=True)
        assert skill.installed_sha256 != skill.source_sha256
        source = tmp_path / f"w-{scope.name}" / "src" / skill.name
        dest = seed(skill, scope, source if use_source else None)
        if use_source:
            with pytest.raises(InstallError) as info:
                install_staged(jail, skill, skills_root=CANONICAL)
            assert info.value.code == "E_TARGET_NOT_MANAGED"
        else:
            assert install_staged(jail, skill, skills_root=CANONICAL).action == "adopted"
        assert dest.is_dir()


def link_inside(dest: Path, _: Path) -> None:
    os.symlink("SKILL.md", dest / "link")


def link_out(dest: Path, base: Path) -> None:
    os.symlink(base / "outside", dest / "link")


def link_dangling(dest: Path, _: Path) -> None:
    os.symlink("nowhere", dest / "link")


def fifo(dest: Path, _: Path) -> None:
    os.mkfifo(dest / "pipe")


@pytest.mark.parametrize(
    ("shape", "code"),
    [
        (link_inside, "E_SYMLINK_IN_SKILL"),
        (link_out, "E_SYMLINK_IN_SKILL"),
        (link_dangling, "E_SYMLINK_IN_SKILL"),
        (fifo, "E_SKILL_INVALID"),
    ],
)
def test_a_folder_that_hashes_equal_but_holds_a_link_or_special_file_is_refused(
    tmp_path: Path, write_audit: WriteAudit, shape: Callable[[Path, Path], None], code: str
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    skill = staged(jail, tmp_path / "w1")
    dest = seed(skill, scope)
    shape(dest, tmp_path)
    before = snapshot(dest)
    with pytest.raises(InstallError) as info:
        install_staged(jail, skill, skills_root=CANONICAL)
    assert info.value.code == code
    assert snapshot(dest) == before
    assert tmp_entries(scope) == []


def test_a_folder_that_is_itself_a_link_to_a_clean_copy_is_refused(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    skill = staged(jail, tmp_path / "w1")
    clean = tmp_path / "clean-copy"
    shutil.copytree(skill.stage_dir, clean)
    dest = scope / ".agents" / "skills" / skill.name
    dest.parent.mkdir(parents=True)
    os.symlink(clean, dest)
    inode = os.lstat(dest).st_ino
    with pytest.raises(InstallError) as info:
        install_staged(jail, skill, skills_root=CANONICAL)
    assert info.value.code == "E_SYMLINK_IN_SKILL"
    assert (os.lstat(dest).st_ino, os.readlink(dest)) == (inode, str(clean))
    assert tmp_entries(scope) == []


@pytest.mark.parametrize(("member", "mode"), [("SKILL.md", 0o666), ("SKILL.md", 0o4644)])
def test_a_folder_with_a_mode_off_the_exact_modes_is_refused(
    tmp_path: Path, write_audit: WriteAudit, member: str, mode: int
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    skill = staged(jail, tmp_path / "w1")
    dest = seed(skill, scope)
    (dest / member).chmod(mode)
    before = snapshot(dest)
    with pytest.raises(InstallError) as info:
        install_staged(jail, skill, skills_root=CANONICAL)
    assert info.value.code.startswith("E_")
    assert snapshot(dest) == before


def test_a_recorded_clean_folder_is_a_noop_that_keeps_its_inode(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = staged(jail, tmp_path / "w1")
    install_staged(jail, first, skills_root=CANONICAL)
    dest = scope / ".agents" / "skills" / first.name
    inode = dest.stat().st_ino
    again = staged(jail, tmp_path / "w2")
    calls = count_replaces(monkeypatch)
    outcome = install_staged(
        jail, again, skills_root=CANONICAL, recorded_sha256=first.installed_sha256
    )
    assert outcome.action == "noop"
    assert calls == []
    assert dest.stat().st_ino == inode
    assert tmp_entries(scope) == []


def test_an_edited_folder_is_a_local_modification_unless_forced(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = staged(jail, tmp_path / "w1")
    install_staged(jail, first, skills_root=CANONICAL)
    dest = scope / ".agents" / "skills" / first.name
    original = (dest / "SKILL.md").read_bytes()
    (dest / "SKILL.md").write_text("edited by hand\n")
    recorded = first.installed_sha256
    with pytest.raises(InstallError) as info:
        install_staged(
            jail, staged(jail, tmp_path / "w2"), skills_root=CANONICAL, recorded_sha256=recorded
        )
    assert info.value.code == "E_LOCAL_MODIFICATION"
    assert (dest / "SKILL.md").read_text() == "edited by hand\n"
    assert tmp_entries(scope) == []
    forced = install_staged(
        jail,
        staged(jail, tmp_path / "w3"),
        skills_root=CANONICAL,
        recorded_sha256=recorded,
        force=True,
    )
    assert forced.action == "replaced"
    assert (dest / "SKILL.md").read_bytes() == original


def test_drift_state_reports_clean_modified_missing_and_refuses_a_link(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = staged(jail, tmp_path / "w1")
    install_staged(jail, first, skills_root=CANONICAL)
    dest = scope / ".agents" / "skills" / first.name
    recorded = first.installed_sha256
    where = {"skills_root": CANONICAL, "name": first.name, "recorded_sha256": recorded}
    assert drift_state(jail, **where) == "clean"
    (dest / "SKILL.md").write_text("edited\n")
    assert drift_state(jail, **where) == "modified"
    os.symlink("SKILL.md", dest / "link")
    with pytest.raises(InstallError) as info:
        drift_state(jail, **where)
    assert info.value.code == "E_SYMLINK_IN_SKILL"
    shutil.rmtree(dest)
    assert drift_state(jail, **where) == "missing"

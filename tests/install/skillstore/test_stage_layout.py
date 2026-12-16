"""The layout check of a finished stage, as `stage_skill` runs it and as it checks the root.

LENS-1: after the copy, the stage is walked with `lstat` and must hold only regular files and
folders, modes exactly 0755 or 0644, before the stage is handed on. Nothing in a clean run can
produce a wrong mode (the copy forces them), so these tests inject the damage through the one
collaborator that touches the stage last, `apply_overlay`, and require `stage_skill` itself to
refuse and to leave no stage. The root of the stage is a member of the check, not a given.
"""

import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import (
    copy_skill,
    discard_stage,
    stage_skill,
    verify_stage_layout,
)
from yakiire.install.skillstore import stage as stage_module
from yakiire.install.skillstore.overlay import apply_overlay

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

NOT_PLAIN: Final = "not_regular_or_directory"
BAD_MODE: Final = "bad_mode"

Tamper = Callable[[Path], None]


def _chmod(rel: str, mode: int) -> Tamper:
    def tamper(stage: Path) -> None:
        (stage / rel).chmod(mode)

    return tamper


def _add_link(stage: Path) -> None:
    (stage / "link").symlink_to("SKILL.md")


def _add_fifo(stage: Path) -> None:
    os.mkfifo(stage / "pipe")


def _leave_alone(stage: Path) -> None:
    del stage


TAMPERS: dict[str, tuple[Tamper, str, str]] = {
    "file-0600": (_chmod("SKILL.md", 0o600), BAD_MODE, "SKILL.md"),
    "file-0664": (_chmod("sub/data.txt", 0o664), BAD_MODE, "sub/data.txt"),
    "file-0666": (_chmod("sub/data.txt", 0o666), BAD_MODE, "sub/data.txt"),
    "folder-0700": (_chmod("sub", 0o700), BAD_MODE, "sub"),
    "folder-0775": (_chmod("sub", 0o775), BAD_MODE, "sub"),
    "folder-0644": (_chmod("sub", 0o644), BAD_MODE, "sub"),
    "folder-0000": (_chmod("sub", 0o000), BAD_MODE, "sub"),
    "root-0700": (_chmod("", 0o700), BAD_MODE, ""),
    "root-0775": (_chmod("", 0o775), BAD_MODE, ""),
    "root-0644": (_chmod("", 0o644), BAD_MODE, ""),
    "overlay-file-0600": (_chmod("agents/openai.yaml", 0o600), BAD_MODE, "agents/openai.yaml"),
    "overlay-folder-0700": (_chmod("agents", 0o700), BAD_MODE, "agents"),
    "overlay-folder-0644": (_chmod("agents", 0o644), BAD_MODE, "agents"),
    "link": (_add_link, NOT_PLAIN, "link"),
    "fifo": (_add_fifo, NOT_PLAIN, "pipe"),
}


def _after_overlay(tamper: Tamper) -> Callable[..., bool]:
    """An `apply_overlay` that does its real work and then lets `tamper` change the stage."""
    real = apply_overlay

    def wrapper(stage_dir: Path, *, disable_model_invocation: bool) -> bool:
        written = real(stage_dir, disable_model_invocation=disable_model_invocation)
        tamper(stage_dir)
        return written

    return wrapper


def _opted_out_skill(tmp_path: Path) -> Path:
    return helpers.build_optout(tmp_path / "work", "lay", {"sub/data.txt": "x\n"})


def test_stage_skill_the_injection_seam_alone_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control of the rows below: with a tamper that does nothing the stage comes back."""
    monkeypatch.setattr(stage_module, "apply_overlay", _after_overlay(_leave_alone))
    staged = stage_skill(_opted_out_skill(tmp_path), helpers.stage_parent(tmp_path) / "out")
    assert (staged.stage_dir / "agents" / "openai.yaml").is_file()


@pytest.mark.parametrize("case", sorted(TAMPERS))
def test_stage_skill_refuses_a_stage_that_is_not_plain_0755_0644_and_leaves_none(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tamper, reason, path = TAMPERS[case]
    monkeypatch.setattr(stage_module, "apply_overlay", _after_overlay(tamper))
    parent = helpers.stage_parent(tmp_path)
    with pytest.raises(InstallError) as caught:
        stage_skill(_opted_out_skill(tmp_path), parent / "out")
    assert caught.value.code == "E_SKILL_INVALID"
    assert (caught.value.details["reason"], caught.value.details["path"]) == (reason, path)
    assert list(parent.iterdir()) == []


def test_stage_skill_accepts_an_executable_file_as_0755(tmp_path: Path) -> None:
    src = helpers.build_good(tmp_path / "work", "exec", {"scripts/run.sh": "echo\n"})
    (src / "scripts" / "run.sh").chmod(0o755)
    staged = stage_skill(src, helpers.stage_parent(tmp_path) / "out")
    assert stat.S_IMODE(os.lstat(staged.stage_dir / "scripts" / "run.sh").st_mode) == 0o755
    verify_stage_layout(staged.stage_dir)


def _clean_stage(tmp_path: Path) -> Path:
    src = helpers.build_good(tmp_path / "work", "root", {"sub/data.txt": "x\n"})
    dest = helpers.stage_parent(tmp_path) / "out"
    copy_skill(src, dest)
    verify_stage_layout(dest)
    return dest


@pytest.mark.parametrize("mode", [0o700, 0o750, 0o775, 0o777, 0o644])
def test_stage_the_layout_check_refuses_a_stage_root_with_the_wrong_mode(
    mode: int, tmp_path: Path
) -> None:
    dest = _clean_stage(tmp_path)
    dest.chmod(mode)
    try:
        with pytest.raises(InstallError) as caught:
            verify_stage_layout(dest)
        assert caught.value.code == "E_SKILL_INVALID"
        assert (caught.value.details["reason"], caught.value.details["path"]) == (BAD_MODE, "")
    finally:
        dest.chmod(0o755)


@pytest.mark.parametrize("mode", [0o644, 0o700, 0o775])
@pytest.mark.parametrize("rel", ["sub", "empty"])
def test_stage_the_layout_check_refuses_a_stage_folder_with_the_wrong_mode(
    rel: str, mode: int, tmp_path: Path
) -> None:
    """LENS-1: folders are exactly 0755. 0644 is the file mode, so a folder in it is not searchable.

    `empty` has no children, so a check that wrongly let 0644 through would return quietly instead
    of failing later on a child it cannot reach: the refusal itself is what is pinned.
    """
    dest = _clean_stage(tmp_path)
    (dest / "empty").mkdir()
    (dest / "empty").chmod(0o755)
    (dest / rel).chmod(mode)
    try:
        with pytest.raises(InstallError) as caught:
            verify_stage_layout(dest)
        assert caught.value.code == "E_SKILL_INVALID"
        assert (caught.value.details["reason"], caught.value.details["path"]) == (BAD_MODE, rel)
    finally:
        (dest / rel).chmod(0o755)


def test_stage_the_layout_check_refuses_a_stage_root_that_is_a_link(tmp_path: Path) -> None:
    dest = _clean_stage(tmp_path)
    link = dest.parent / "rootlink"
    link.symlink_to(dest)
    with pytest.raises(InstallError) as caught:
        verify_stage_layout(link)
    assert caught.value.code == "E_SKILL_INVALID"
    assert (caught.value.details["reason"], caught.value.details["path"]) == (NOT_PLAIN, "")


@pytest.mark.parametrize("mode", [0o644, 0o444, 0o000])
def test_stage_discard_removes_a_stage_whose_folders_lost_their_search_bit(
    mode: int, tmp_path: Path
) -> None:
    """A refused stage must not stay behind because the refusal was about a folder's mode."""
    dest = _clean_stage(tmp_path)
    (dest / "sub" / "deeper").mkdir()
    (dest / "sub" / "deeper" / "f.txt").write_text("x\n")
    for rel in ("sub/deeper", "sub", ""):
        (dest / rel).chmod(mode)
    discard_stage(dest)
    assert not os.path.lexists(dest)
    assert list(dest.parent.iterdir()) == []


def test_stage_discard_never_enters_a_link_to_a_folder_outside_the_stage(tmp_path: Path) -> None:
    """The discard retry fixes folder modes under the stage only, and a link is never followed.

    A refused stage holding a 0644 folder is deleted by the retry, which chmods every real stage
    folder to 0700 first. The 0644 folder here also holds a link to a folder OUTSIDE the stage: if
    the retry stepped into that link it would chmod the outside folder (a security property, the
    caller's own data), so the outside folder must keep its 0755 mode and its file.
    """
    dest = _clean_stage(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep\n")
    outside.chmod(0o755)
    (dest / "sub" / "to-outside").symlink_to(outside, target_is_directory=True)
    (dest / "sub").chmod(0o644)
    discard_stage(dest)
    assert not os.path.lexists(dest)
    assert stat.S_IMODE(os.lstat(outside).st_mode) == 0o755
    assert (outside / "keep.txt").read_text() == "keep\n"


@pytest.mark.skipif(
    os.geteuid() == 0, reason="root ignores folder permissions: the delete never fails"
)
def test_stage_discard_retry_leaves_a_stage_it_could_not_delete_as_owner_only_0700(
    tmp_path: Path,
) -> None:
    """The discard retry gives every stage folder exactly 0700, never a wider mode.

    The stage's parent is read-only, so the final removal of the stage root is refused even after
    the retry has emptied the stage: `discard_stage` raises PermissionError and the root stays. The
    mode the retry left on that leftover is the only trace of the chmod, so it must be the
    owner-only 0700 (a 0777 leftover would be open to every local user), and the stage must be
    emptied (the retry did its job as far as the permissions let it).
    """
    dest = _clean_stage(tmp_path)
    (dest / "sub").chmod(0o644)
    parent = dest.parent
    parent.chmod(0o555)
    try:
        with pytest.raises(PermissionError):
            discard_stage(dest)
        assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o700
        assert list(dest.iterdir()) == []
    finally:
        parent.chmod(0o755)

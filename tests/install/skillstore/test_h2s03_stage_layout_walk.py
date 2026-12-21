"""R-10 part 1 (H2-S03): the layout check of a stage walks on directory descriptors.

`verify_stage_layout` used to walk path strings (`os.scandir(path)`, `os.lstat(path)` on every
entry), so a deep stage ended in a bare `OSError` (ENAMETOOLONG) and a folder swapped for a link
after it was listed was still followed. The walk now opens the stage root once and everything
below it relative to a directory descriptor, with `O_NOFOLLOW | O_DIRECTORY`.

The first block characterises what must NOT change (it is green on main and stays green): the
refusals, their reasons, `path` text and `mode` text, and the order in which the first refusal is
met. The second block pins the new walk: no path string reaches `os.scandir` or `os.lstat`, every
`os.stat` and child `os.open` is relative to a descriptor, an `OSError` of the walk is a typed
E_SKILL_INVALID without an absolute path, a swap between the listing and the open is refused, and
every descriptor that was opened is closed, also after a refusal.
"""

import errno
import os
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, NoReturn

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import copy_skill, verify_stage_layout
from yakiire.install.skillstore.stage import MAX_FOLDER_DEPTH

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

NOT_PLAIN: Final = "not_regular_or_directory"
BAD_MODE: Final = "bad_mode"
STAGE_UNREADABLE: Final = "stage_unreadable"
NAME_TOO_LONG: Final = "name_too_long"

OpenHook = Callable[[str | os.PathLike[str], int | None], None]
Tamper = Callable[[Path], None]


def _stage(tmp_path: Path, files: dict[str, str] | None = None) -> Path:
    src = helpers.build_good(tmp_path / "work", "walk", files)
    dest = helpers.stage_parent(tmp_path) / "out"
    copy_skill(src, dest)
    return dest


def _chmod(rel: str, mode: int) -> Tamper:
    def tamper(stage: Path) -> None:
        (stage / rel).chmod(mode)

    return tamper


def _fifo(rel: str) -> Tamper:
    def tamper(stage: Path) -> None:
        target = stage / rel
        if os.path.lexists(target):
            target.unlink()
        os.mkfifo(target)

    return tamper


def _link(rel: str) -> Tamper:
    def tamper(stage: Path) -> None:
        (stage / rel).symlink_to("SKILL.md")

    return tamper


def _refusal(stage: Path) -> InstallError:
    with pytest.raises(InstallError) as caught:
        verify_stage_layout(stage)
    return caught.value


def _reason_and_path(error: InstallError) -> tuple[str, str, object]:
    return (error.code, str(error.details["reason"]), error.details["path"])


# --- characterisation: green on main, must stay green ---------------------------------------


def test_walk_a_good_stage_is_accepted(tmp_path: Path) -> None:
    verify_stage_layout(_stage(tmp_path, {"a/x.txt": "x\n", "b/c/y.txt": "y\n"}))


@pytest.mark.parametrize(
    ("case", "tamper", "reason", "rel"),
    [
        ("file-0600", _chmod("sub/data.txt", 0o600), BAD_MODE, "sub/data.txt"),
        ("link", _link("sub/link"), NOT_PLAIN, "sub/link"),
        ("fifo", _fifo("sub/pipe"), NOT_PLAIN, "sub/pipe"),
        ("folder-0700", _chmod("sub", 0o700), BAD_MODE, "sub"),
    ],
)
def test_walk_keeps_the_old_reason_path_and_mode_text(
    case: str, tamper: Tamper, reason: str, rel: str, tmp_path: Path
) -> None:
    dest = _stage(tmp_path, {"sub/data.txt": "x\n"})
    tamper(dest)
    try:
        error = _refusal(dest)
        assert _reason_and_path(error) == ("E_SKILL_INVALID", reason, rel), case
        assert error.details["mode"] == oct(os.lstat(dest / rel).st_mode)
    finally:
        (dest / "sub").chmod(0o755)


def test_walk_the_first_refusal_is_in_the_last_sorted_folder(tmp_path: Path) -> None:
    """Folders are descended in REVERSE sorted order: b is met before a."""
    dest = _stage(tmp_path, {"a/x.txt": "x\n", "b/y.txt": "y\n"})
    _chmod("a/x.txt", 0o600)(dest)
    _fifo("b/y.txt")(dest)
    assert _reason_and_path(_refusal(dest)) == ("E_SKILL_INVALID", NOT_PLAIN, "b/y.txt")


def test_walk_a_folder_is_fully_checked_before_a_subfolder_is_entered(tmp_path: Path) -> None:
    dest = _stage(tmp_path, {"m.txt": "m\n", "z/inner.txt": "i\n"})
    _chmod("m.txt", 0o600)(dest)
    _fifo("z/inner.txt")(dest)
    assert _reason_and_path(_refusal(dest)) == ("E_SKILL_INVALID", BAD_MODE, "m.txt")


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        (_chmod("m.txt", 0o600), _fifo("n.txt"), ("E_SKILL_INVALID", BAD_MODE, "m.txt")),
        (_fifo("m.txt"), _chmod("n.txt", 0o600), ("E_SKILL_INVALID", NOT_PLAIN, "m.txt")),
    ],
    ids=["bad-mode-before-fifo", "fifo-before-bad-mode"],
)
def test_walk_the_entries_of_one_folder_are_checked_in_sorted_order(
    first: Tamper, second: Tamper, expected: tuple[str, str, str], tmp_path: Path
) -> None:
    dest = _stage(tmp_path, {"m.txt": "m\n", "n.txt": "n\n"})
    first(dest)
    second(dest)
    assert _reason_and_path(_refusal(dest)) == expected


# --- the walk is on descriptors ---------------------------------------------------------------


@dataclass
class Audit:
    """What the audited `os` saw while one `verify_stage_layout` call ran."""

    before_open: OpenHook | None = None
    scandir_fault: tuple[int, OSError] | None = None
    opens: list[tuple[object, int | None]] = field(default_factory=list)
    stats: list[tuple[object, int | None]] = field(default_factory=list)
    opened_fds: list[int] = field(default_factory=list)
    closed_fds: list[int] = field(default_factory=list)
    scandirs: int = 0
    open_now: int = 0
    peak: int = 0


def _install(patch: pytest.MonkeyPatch, audit: Audit) -> None:
    real_open, real_close, real_stat = os.open, os.close, os.stat
    real_scandir = os.scandir

    def audited_open(
        path: str | os.PathLike[str], flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        if audit.before_open is not None:
            audit.before_open(path, dir_fd)
        audit.opens.append((path, dir_fd))
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        audit.opened_fds.append(fd)
        audit.open_now += 1
        audit.peak = max(audit.peak, audit.open_now)
        return fd

    def audited_close(fd: int) -> None:
        audit.closed_fds.append(fd)
        audit.open_now -= 1
        real_close(fd)

    def audited_stat(
        path: int | str | os.PathLike[str],
        *,
        dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> os.stat_result:
        audit.stats.append((path, dir_fd))
        return real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    def forbidden_lstat(path: str | os.PathLike[str], *, dir_fd: int | None = None) -> NoReturn:
        raise AssertionError("os.lstat was called with a path string")

    def audited_scandir(target: int | str | os.PathLike[str]) -> object:
        if not isinstance(target, int):
            raise AssertionError("os.scandir was called with a path string")
        audit.scandirs += 1
        fault = audit.scandir_fault
        if fault is not None and fault[0] == audit.scandirs:
            raise fault[1]
        return real_scandir(target)

    patch.setattr(os, "open", audited_open)
    patch.setattr(os, "close", audited_close)
    patch.setattr(os, "stat", audited_stat)
    patch.setattr(os, "lstat", forbidden_lstat)
    patch.setattr(os, "scandir", audited_scandir)


def _audited_verify(
    monkeypatch: pytest.MonkeyPatch, stage: Path, audit: Audit
) -> InstallError | None:
    with monkeypatch.context() as patch:
        _install(patch, audit)
        try:
            verify_stage_layout(stage)
        except InstallError as error:
            return error
    return None


def _assert_no_absolute_path(error: InstallError, tmp_path: Path) -> None:
    assert str(tmp_path) not in error.message
    assert str(tmp_path) not in repr(dict(error.details))


def test_walk_never_hands_a_path_string_to_scandir_lstat_or_a_child_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = _stage(tmp_path, {"a/x.txt": "x\n", "b/c/y.txt": "y\n"})
    audit = Audit()
    assert _audited_verify(monkeypatch, dest, audit) is None
    assert audit.scandirs == 4
    assert audit.stats, "the walk stats nothing relative to a descriptor"
    for path, dir_fd in audit.stats:
        assert isinstance(path, int) or isinstance(dir_fd, int), path
    root_opens = [path for path, dir_fd in audit.opens if dir_fd is None]
    assert len(root_opens) == 1
    assert audit.opens[0][1] is None
    for _, dir_fd in audit.opens[1:]:
        assert isinstance(dir_fd, int)


def test_walk_keeps_one_descriptor_per_depth_and_closes_every_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = _stage(tmp_path, {"a/b/c/f.txt": "x\n"})
    audit = Audit()
    assert _audited_verify(monkeypatch, dest, audit) is None
    assert len(audit.opened_fds) == 4
    assert audit.peak == 4
    assert Counter(audit.opened_fds) == Counter(audit.closed_fds)


def test_walk_closes_every_descriptor_also_after_a_refusal_deep_in_the_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = _stage(tmp_path, {"a/x.txt": "x\n", "b/c/y.txt": "y\n"})
    _fifo("b/c/y.txt")(dest)
    audit = Audit()
    error = _audited_verify(monkeypatch, dest, audit)
    assert error is not None
    assert _reason_and_path(error) == ("E_SKILL_INVALID", NOT_PLAIN, "b/c/y.txt")
    assert len(audit.opened_fds) == 3
    assert Counter(audit.opened_fds) == Counter(audit.closed_fds)


def test_walk_a_name_too_long_in_a_folder_is_a_typed_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = _stage(tmp_path, {"sub/data.txt": "x\n"})
    audit = Audit(scandir_fault=(2, OSError(errno.ENAMETOOLONG, "File name too long")))
    error = _audited_verify(monkeypatch, dest, audit)
    assert error is not None
    assert _reason_and_path(error) == ("E_SKILL_INVALID", NAME_TOO_LONG, "sub")
    _assert_no_absolute_path(error, tmp_path)
    assert Counter(audit.opened_fds) == Counter(audit.closed_fds)


def test_walk_any_other_os_error_of_the_listing_is_stage_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = _stage(tmp_path, {"sub/data.txt": "x\n"})
    audit = Audit(scandir_fault=(1, OSError(errno.EIO, "Input/output error")))
    error = _audited_verify(monkeypatch, dest, audit)
    assert error is not None
    assert _reason_and_path(error) == ("E_SKILL_INVALID", STAGE_UNREADABLE, "")
    _assert_no_absolute_path(error, tmp_path)


def test_walk_a_failing_child_open_is_stage_unreadable_and_closes_the_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = _stage(tmp_path, {"sub/data.txt": "x\n"})

    def fail_child(path: str | os.PathLike[str], dir_fd: int | None) -> None:
        if dir_fd is not None and path == "sub":
            raise OSError(errno.EIO, "Input/output error")

    audit = Audit(before_open=fail_child)
    error = _audited_verify(monkeypatch, dest, audit)
    assert error is not None
    assert _reason_and_path(error) == ("E_SKILL_INVALID", STAGE_UNREADABLE, "sub")
    _assert_no_absolute_path(error, tmp_path)
    assert Counter(audit.opened_fds) == Counter(audit.closed_fds)
    assert len(audit.opened_fds) == 1


def test_walk_a_stage_that_is_gone_is_stage_unreadable_not_a_bare_oserror(
    tmp_path: Path,
) -> None:
    error = _refusal(tmp_path / "nowhere")
    assert _reason_and_path(error) == ("E_SKILL_INVALID", STAGE_UNREADABLE, "")
    _assert_no_absolute_path(error, tmp_path)


def test_walk_a_folder_swapped_for_a_link_after_the_listing_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A link to a perfectly plain outside folder: only O_NOFOLLOW stops the walk entering it."""
    dest = _stage(tmp_path, {"sub/data.txt": "x\n"})
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o755)
    (outside / "f.txt").write_text("f\n")
    (outside / "f.txt").chmod(0o644)

    def swap(path: str | os.PathLike[str], dir_fd: int | None) -> None:
        if dir_fd is not None and path == "sub":
            (dest / "sub").rename(dest / "sub.moved")
            (dest / "sub").symlink_to(outside, target_is_directory=True)

    error = _audited_verify(monkeypatch, dest, Audit(before_open=swap))
    assert error is not None
    assert _reason_and_path(error) == ("E_SKILL_INVALID", NOT_PLAIN, "sub")
    _assert_no_absolute_path(error, tmp_path)


def test_walk_a_folder_swapped_for_another_folder_with_a_bad_mode_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = _stage(tmp_path, {"sub/data.txt": "x\n"})

    def swap(path: str | os.PathLike[str], dir_fd: int | None) -> None:
        if dir_fd is not None and path == "sub":
            (dest / "sub").rename(dest / "sub.moved")
            (dest / "sub").mkdir()
            (dest / "sub").chmod(0o700)

    error = _audited_verify(monkeypatch, dest, Audit(before_open=swap))
    assert error is not None
    assert _reason_and_path(error) == ("E_SKILL_INVALID", BAD_MODE, "sub")


def _nest(stage: Path, levels: int) -> str:
    path = stage
    parts: list[str] = []
    for _ in range(levels):
        path = path / "d"
        parts.append("d")
        path.mkdir()
        path.chmod(0o755)
    return "/".join(parts)


def test_walk_a_stage_nested_at_the_copy_limit_is_accepted(tmp_path: Path) -> None:
    dest = _stage(tmp_path)
    _nest(dest, MAX_FOLDER_DEPTH)
    verify_stage_layout(dest)


def test_walk_a_stage_nested_past_the_copy_limit_is_a_typed_refusal(tmp_path: Path) -> None:
    """One descriptor per level is held, so the walk allows the depth the copy allows."""
    dest = _stage(tmp_path)
    rel = _nest(dest, MAX_FOLDER_DEPTH + 1)
    error = _refusal(dest)
    assert (error.code, error.details["reason"]) == ("E_SKILL_TOO_LARGE", "too_deep")
    assert error.details["path"] == rel
    assert error.details["limit"] == MAX_FOLDER_DEPTH

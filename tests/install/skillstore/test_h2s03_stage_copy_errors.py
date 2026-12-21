"""R-10 part 2 (H2-S03): a failing write of the copy into a stage is a typed refusal.

`copy_skill` creates every folder and file of the stage relative to a directory descriptor. Until
now an `OSError` of one of those calls (a name too long for the filesystem, a full disk or an
exhausted quota, a second create of a name that a case or NFC folding destination already holds)
left `copy_skill` as a bare `OSError` and the CLI had no code for it. Every such error is now
`E_SKILL_INVALID` (exit 1, no new code) with a `reason` and the member's RELATIVE path:
ENAMETOOLONG is `name_too_long`; ENOSPC and EDQUOT are `no_space`; EEXIST is `name_collision`;
anything else is `stage_unwritable`. The refusal runs through the existing cleanup, so no stage
folder is left, and neither the message nor a detail holds the absolute stage path (the raised
`OSError` below carries it as its filename on purpose).

Two things must NOT change: `_changed_error` keeps its own reason (`changed_during_copy`), and an
error while READING the source is the existing `unreadable_member`, not a write refusal.
"""

import errno
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore import helpers
from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.skillstore import copy_skill

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

FILE_NAME: Final = "notes.md"
FILE_REL: Final = "docs/notes.md"
DIR_NAME: Final = "docs"
FILES: Final = {FILE_REL: "notes\n"}
SITE_TARGETS: Final = {
    "dir_mkdir": (DIR_NAME, DIR_NAME),
    "dir_open": (DIR_NAME, DIR_NAME),
    "file_open": (FILE_NAME, FILE_REL),
    "file_write": (FILE_NAME, FILE_REL),
    "file_fchmod": (FILE_NAME, FILE_REL),
}
REASONS: Final = (
    (errno.ENAMETOOLONG, "name_too_long"),
    (errno.ENOSPC, "no_space"),
    (errno.EDQUOT, "no_space"),
    (errno.EEXIST, "name_collision"),
    (errno.EIO, "stage_unwritable"),
    (errno.EACCES, "stage_unwritable"),
)


@dataclass
class Spy:
    """What the patched os calls do: fail one chosen call on one chosen member, count the rest."""

    site: str
    member: str
    error: Callable[[], OSError] | None = None
    alias: str | None = None
    fail_on_write: int = 1
    dir_made: bool = False
    writes: int = 0
    reads: int = 0
    dest_files: set[int] = field(default_factory=set)
    source_files: set[int] = field(default_factory=set)

    def fail(self) -> OSError:
        if self.error is None:
            raise AssertionError(f"the site {self.site} has no fault to raise")
        return self.error()


def _os_error(code: int, tmp_path: Path) -> Callable[[], OSError]:
    """An OSError that names the ABSOLUTE stage path as its filename, as a real one does."""
    filename = str(tmp_path / "stage" / "out" / FILE_REL)
    return lambda: OSError(code, os.strerror(code), filename)


def _install(patch: pytest.MonkeyPatch, spy: Spy) -> None:
    real_open, real_mkdir = os.open, os.mkdir
    real_write, real_fchmod, real_read = os.write, os.fchmod, os.read

    def spy_open(
        path: str | os.PathLike[str], flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        name = os.fspath(path)
        aimed = dir_fd is not None and name == spy.member
        creates = bool(flags & os.O_CREAT)
        if aimed and creates:
            if spy.site == "file_open":
                raise spy.fail()
            if spy.alias is not None:
                name = spy.alias
        if aimed and spy.site == "dir_open" and spy.dir_made and flags & os.O_DIRECTORY:
            raise spy.fail()
        fd = real_open(name, flags, mode, dir_fd=dir_fd)
        if aimed and creates:
            spy.dest_files.add(fd)
        elif aimed and not flags & os.O_DIRECTORY:
            spy.source_files.add(fd)
        return fd

    def spy_mkdir(
        path: str | os.PathLike[str], mode: int = 0o777, *, dir_fd: int | None = None
    ) -> None:
        aimed = dir_fd is not None and os.fspath(path) == spy.member
        if aimed and spy.site == "dir_mkdir":
            raise spy.fail()
        real_mkdir(path, mode, dir_fd=dir_fd)
        if aimed:
            spy.dir_made = True

    def spy_write(fd: int, data: bytes | memoryview) -> int:
        if fd not in spy.dest_files or spy.site != "file_write":
            return real_write(fd, data)
        spy.writes += 1
        if spy.writes >= spy.fail_on_write:
            raise spy.fail()
        return real_write(fd, bytes(data)[: max(1, len(data) // 2)])

    def spy_fchmod(fd: int, mode: int) -> None:
        if fd in spy.dest_files and spy.site == "file_fchmod":
            raise spy.fail()
        real_fchmod(fd, mode)

    def spy_read(fd: int, length: int) -> bytes:
        if fd not in spy.source_files:
            return real_read(fd, length)
        spy.reads += 1
        if spy.site == "source_read":
            raise spy.fail()
        chunk = real_read(fd, length)
        return chunk + b"x" if spy.site == "extra_byte" and spy.reads == 1 else chunk

    patch.setattr(os, "open", spy_open)
    patch.setattr(os, "mkdir", spy_mkdir)
    patch.setattr(os, "write", spy_write)
    patch.setattr(os, "fchmod", spy_fchmod)
    patch.setattr(os, "read", spy_read)


def _copy_failing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, spy: Spy, files: dict[str, str]
) -> tuple[InstallError, Path]:
    src = helpers.build_good(tmp_path / "work", "copyerr", files)
    parent = helpers.stage_parent(tmp_path)
    with monkeypatch.context() as patch:
        _install(patch, spy)
        with pytest.raises(InstallError) as caught:
            copy_skill(src, parent / "out")
    return caught.value, parent


def _assert_nothing_leaks(error: InstallError, tmp_path: Path, parent: Path) -> None:
    shown = [str(error), error.message, *(repr(value) for value in error.details.values())]
    for root in {str(tmp_path), str(tmp_path.resolve())}:
        assert all(root not in text for text in shown)
    assert list(parent.iterdir()) == []


@pytest.mark.parametrize(("code", "reason"), REASONS)
@pytest.mark.parametrize("site", sorted(SITE_TARGETS))
def test_copy_an_os_error_is_a_typed_refusal_with_the_relative_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, site: str, code: int, reason: str
) -> None:
    member, rel = SITE_TARGETS[site]
    spy = Spy(site, member, _os_error(code, tmp_path))
    error, parent = _copy_failing(tmp_path, monkeypatch, spy, FILES)
    assert (error.code, error.exit_code) == ("E_SKILL_INVALID", 1)
    assert (error.details["reason"], error.details["path"]) == (reason, rel)
    _assert_nothing_leaks(error, tmp_path, parent)


@pytest.mark.parametrize("site", ["dir_mkdir", "file_open"])
def test_copy_a_file_exists_error_without_an_errno_is_a_name_collision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, site: str
) -> None:
    member, rel = SITE_TARGETS[site]
    spy = Spy(site, member, lambda: FileExistsError("already there"))
    error, parent = _copy_failing(tmp_path, monkeypatch, spy, FILES)
    assert (error.code, error.details["reason"], error.details["path"]) == (
        "E_SKILL_INVALID",
        "name_collision",
        rel,
    )
    _assert_nothing_leaks(error, tmp_path, parent)


def test_copy_a_second_create_that_a_folding_destination_already_holds_is_a_name_collision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A case or NFC folding destination (README.md then readme.md) cannot be built on every test
    # filesystem, so the second create is routed to the name the first create made: the kernel
    # itself then raises EEXIST for it, exactly as the folding destination would.
    files = {"README.md": "first\n", "zz-readme.md": "second\n"}
    spy = Spy("alias", "zz-readme.md", alias="README.md")
    error, parent = _copy_failing(tmp_path, monkeypatch, spy, files)
    assert (error.code, error.details["reason"], error.details["path"]) == (
        "E_SKILL_INVALID",
        "name_collision",
        "zz-readme.md",
    )
    _assert_nothing_leaks(error, tmp_path, parent)


def test_copy_enospc_on_the_second_write_is_no_space_and_leaves_no_partial_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = Spy("file_write", FILE_NAME, _os_error(errno.ENOSPC, tmp_path), fail_on_write=2)
    error, parent = _copy_failing(tmp_path, monkeypatch, spy, {FILE_REL: "x" * 65536})
    assert spy.writes == 2  # the first write really was a partial one
    assert (error.details["reason"], error.details["path"]) == ("no_space", FILE_REL)
    _assert_nothing_leaks(error, tmp_path, parent)


def test_copy_a_changed_source_keeps_its_own_reason_and_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = Spy("extra_byte", FILE_NAME)
    error, parent = _copy_failing(tmp_path, monkeypatch, spy, FILES)
    assert (error.code, error.details["reason"]) == ("E_SKILL_INVALID", "changed_during_copy")
    assert error.details["paths"] == [FILE_REL]
    assert list(parent.iterdir()) == []


def test_copy_an_error_while_reading_the_source_is_unreadable_member_not_a_write_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = Spy("source_read", FILE_NAME, _os_error(errno.EIO, tmp_path))
    error, parent = _copy_failing(tmp_path, monkeypatch, spy, FILES)
    assert (error.code, error.details["reason"]) == ("E_SKILL_INVALID", "unreadable_member")
    assert error.details["paths"] == [FILE_REL]
    _assert_nothing_leaks(error, tmp_path, parent)

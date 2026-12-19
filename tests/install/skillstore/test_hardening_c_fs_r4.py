"""R-4: a folder that only the owner's private group may write is trusted; a shared group is not.

Debian, Ubuntu and Fedora give every user a private group (gid == uid) and use umask 002, so the
folders that `git clone` and `mkdir` make are 0775 and the jail refused every project-scope
install. A folder is now accepted when it is group-writable and its group is the caller's private
group: `st_gid == os.getegid() == euid`. World-writable stays refused, so does a group-writable
folder of any other group (on macOS the primary group is the shared `staff`, gid 20, uid 501), and
a sticky folder stays the one exception to both rules. The tests report the group of one folder
and the caller's group with a patched `os.fstat` and `os.getegid`, so they run on any host.
"""

import os
import stat
from pathlib import Path

import pytest

from tests.install.skillstore.write_helpers import CANONICAL, make_scope, new_jail
from tests.install.support import fixtures
from yakiire.install.errors import InstallError

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

OWNER = os.geteuid()
STRANGER = OWNER + 1
WHERE = ["scope_root", "intermediate"]

ACCEPTED = [
    pytest.param(0o770, OWNER, OWNER, id="0770-private-group"),
    pytest.param(0o775, OWNER, OWNER, id="0775-private-group"),
    pytest.param(0o2775, OWNER, OWNER, id="2775-setgid-private-group"),
    pytest.param(0o720, OWNER, OWNER, id="0720-group-write-bit-only"),
    pytest.param(0o1777, STRANGER, OWNER, id="1777-sticky"),
    pytest.param(0o1775, STRANGER, OWNER, id="1775-sticky-other-group"),
    pytest.param(0o1770, STRANGER, STRANGER, id="1770-sticky-shared-group"),
]
REFUSED = [
    pytest.param(0o775, STRANGER, OWNER, id="0775-another-group"),
    pytest.param(0o770, STRANGER, OWNER, id="0770-another-group"),
    pytest.param(0o2775, STRANGER, OWNER, id="2775-another-group"),
    pytest.param(0o775, OWNER, STRANGER, id="0775-private-group-but-caller-in-another"),
    pytest.param(0o775, STRANGER, STRANGER, id="0775-shared-primary-group-like-macos-staff"),
    pytest.param(0o777, OWNER, OWNER, id="0777-world-writable-private-group"),
    pytest.param(0o777, STRANGER, OWNER, id="0777-world-writable-another-group"),
    pytest.param(0o757, OWNER, OWNER, id="0757-world-writable-without-group-bit"),
    pytest.param(0o702, OWNER, OWNER, id="0702-only-the-world-bit"),
]


def report_group(monkeypatch: pytest.MonkeyPatch, folder: Path, *, group: int, egid: int) -> None:
    """`os.fstat` of `folder` says it belongs to `group`; the caller's effective group is `egid`."""
    target = os.stat(folder)
    key = (target.st_dev, target.st_ino)
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if (info.st_dev, info.st_ino) != key:
            return info
        return with_owner_and_group(info, owner=info.st_uid, group=group)

    monkeypatch.setattr(os, "fstat", fstat)
    monkeypatch.setattr(os, "getegid", lambda: egid)


def with_owner_and_group(info: os.stat_result, *, owner: int, group: int) -> os.stat_result:
    """The same stat result, as if the file belonged to `owner` and `group`."""
    return os.stat_result(
        (
            info.st_mode,
            info.st_ino,
            info.st_dev,
            info.st_nlink,
            owner,
            group,
            info.st_size,
            int(info.st_atime),
            int(info.st_mtime),
            int(info.st_ctime),
        )
    )


def report_every_folder_as(
    monkeypatch: pytest.MonkeyPatch, *, owner: int, group: int, egid: int, process_euid: int
) -> None:
    """Every folder belongs to `owner` and `group`; the process itself runs as `process_euid`."""
    real_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        info = real_fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            return info
        return with_owner_and_group(info, owner=owner, group=group)

    monkeypatch.setattr(os, "fstat", fstat)
    monkeypatch.setattr(os, "getegid", lambda: egid)
    monkeypatch.setattr(os, "geteuid", lambda: process_euid)


def folder_with_mode(tmp_path: Path, where: str, mode: int) -> tuple[Path, Path]:
    """A scope root and the folder under test (the root or `.agents`) with that exact mode."""
    scope = make_scope(tmp_path)
    (scope / ".agents").mkdir()
    (scope / ".agents").chmod(0o755)
    target = scope if where == "scope_root" else scope / ".agents"
    target.chmod(mode)
    return scope, target


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize(("mode", "group", "egid"), ACCEPTED)
def test_a_group_writable_folder_of_the_callers_private_group_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, mode: int, group: int, egid: int
) -> None:
    scope, target = folder_with_mode(tmp_path, where, mode)
    report_group(monkeypatch, target, group=group, egid=egid)
    new_jail(scope).mkdirs(CANONICAL)
    assert (scope / ".agents" / "skills").is_dir()


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize(("mode", "group", "egid"), REFUSED)
def test_every_other_group_or_world_writable_folder_is_still_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, mode: int, group: int, egid: int
) -> None:
    scope, target = folder_with_mode(tmp_path, where, mode)
    report_group(monkeypatch, target, group=group, egid=egid)
    with pytest.raises(InstallError) as info:
        new_jail(scope).mkdirs(CANONICAL)
    assert info.value.code == "E_PATH_ESCAPE"
    assert info.value.details.get("reason") == "writable_by_others"
    assert not (scope / ".agents" / "skills").exists()
    assert not (scope / ".yakiire").exists()


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("mode", [0o700, 0o755])
@pytest.mark.parametrize("group", [OWNER, STRANGER])
def test_an_owner_only_or_read_only_for_others_folder_is_accepted_whatever_its_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, mode: int, group: int
) -> None:
    scope, target = folder_with_mode(tmp_path, where, mode)
    report_group(monkeypatch, target, group=group, egid=OWNER)
    new_jail(scope).mkdirs(CANONICAL)
    assert (scope / ".agents" / "skills").is_dir()


@pytest.mark.parametrize("where", WHERE)
def test_a_private_group_never_stands_in_for_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    scope, target = folder_with_mode(tmp_path, where, 0o775)
    report_group(monkeypatch, target, group=STRANGER, egid=STRANGER)
    with pytest.raises(InstallError) as info:
        new_jail(scope, euid=STRANGER).mkdirs(CANONICAL)
    assert info.value.code == "E_PATH_ESCAPE"
    assert info.value.details.get("reason") == "not_owned"
    assert not (scope / ".agents" / "skills").exists()


JAIL_USER = OWNER + 100
PROCESS_USER = OWNER + 200


@pytest.mark.parametrize("where", WHERE)
def test_the_private_group_is_matched_against_the_jails_user_not_the_process_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """The jail knows its user (`euid=`): a process that runs as someone else changes nothing."""
    scope, _ = folder_with_mode(tmp_path, where, 0o775)
    with monkeypatch.context() as patch:
        report_every_folder_as(
            patch, owner=JAIL_USER, group=JAIL_USER, egid=JAIL_USER, process_euid=PROCESS_USER
        )
        new_jail(scope, euid=JAIL_USER).mkdirs(CANONICAL)
    assert (scope / ".agents" / "skills").is_dir()


@pytest.mark.parametrize("where", WHERE)
def test_the_process_users_private_group_is_not_the_jails_private_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    scope, _ = folder_with_mode(tmp_path, where, 0o775)
    with monkeypatch.context() as patch:
        report_every_folder_as(
            patch, owner=JAIL_USER, group=PROCESS_USER, egid=PROCESS_USER, process_euid=PROCESS_USER
        )
        with pytest.raises(InstallError) as info:
            new_jail(scope, euid=JAIL_USER).mkdirs(CANONICAL)
    assert info.value.code == "E_PATH_ESCAPE"
    assert info.value.details.get("reason") == "writable_by_others"
    assert not (scope / ".agents" / "skills").exists()


def report_owner_of(monkeypatch: pytest.MonkeyPatch, folder: Path, *, owner: int) -> None:
    """On top of whatever `os.fstat` already reports, `folder` alone belongs to `owner`."""
    target = os.stat(folder)
    key = (target.st_dev, target.st_ino)
    current_fstat = os.fstat

    def fstat(fd: int) -> os.stat_result:
        info = current_fstat(fd)
        if (info.st_dev, info.st_ino) != key:
            return info
        return with_owner_and_group(info, owner=owner, group=info.st_gid)

    monkeypatch.setattr(os, "fstat", fstat)


@pytest.mark.parametrize("where", WHERE)
def test_a_private_group_does_not_stand_in_for_ownership_of_the_folder_under_test(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """Every folder is the jail user's own, with the jail user's private group, except the one
    under test: it is someone else's, 0775, in the jail user's private group. Only that folder may
    be refused, and the refusal must name it, so a mutant that lets the group replace ownership
    cannot hide behind a refusal that comes from another folder.
    """
    scope, target = folder_with_mode(tmp_path, where, 0o775)
    with monkeypatch.context() as patch:
        report_every_folder_as(
            patch, owner=STRANGER, group=STRANGER, egid=STRANGER, process_euid=OWNER
        )
        report_owner_of(patch, target, owner=OWNER)
        with pytest.raises(InstallError) as info:
            new_jail(scope, euid=STRANGER).mkdirs(CANONICAL)
    assert info.value.code == "E_PATH_ESCAPE"
    assert info.value.details.get("reason") == "not_owned"
    assert info.value.details.get("path") == (str(scope) if where == "scope_root" else ".agents")
    assert not (scope / ".agents" / "skills").exists()


@pytest.mark.parametrize("where", WHERE)
def test_a_private_group_does_not_stand_in_for_ownership_when_every_folder_is_foreign(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """Every folder belongs to someone else (0775 where it matters) but to the jail user's own
    private group: the first folder the jail meets, the scope root, is the one it refuses.
    """
    scope, _ = folder_with_mode(tmp_path, where, 0o775)
    with monkeypatch.context() as patch:
        report_every_folder_as(
            patch, owner=OWNER, group=STRANGER, egid=STRANGER, process_euid=OWNER
        )
        with pytest.raises(InstallError) as info:
            new_jail(scope, euid=STRANGER).mkdirs(CANONICAL)
    assert info.value.code == "E_PATH_ESCAPE"
    assert info.value.details.get("reason") == "not_owned"
    assert info.value.details.get("path") == str(scope)
    assert not (scope / ".agents" / "skills").exists()

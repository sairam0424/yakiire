"""R-3 hardening of the swap (lane b-swap): the roll-back, the grace of the `.old` folder, the
sweep that keeps going, and the name that is checked again before it is joined to a path.

Each test builds a real scope in a temp folder and drives `install_staged` / `sweep_leftovers`
through the same phases hook the swap tests use. A `Crash` stands for a process that dies (a
BaseException that is neither an interrupt nor an exit); `KeyboardInterrupt` and `SystemExit` are
the ones a live process can still answer, so the swap must put the old folder back for them.
"""

import dataclasses
import errno
import os
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.install.skillstore.write_helpers import (
    CANONICAL,
    content_map,
    make_scope,
    new_jail,
    staged,
    tmp_entries,
)
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from yakiire.core.ids import new_ulid
from yakiire.install.errors import InstallError
from yakiire.install.fsjail import FsJail
from yakiire.install.skillstore.stage import StagedSkill
from yakiire.install.skillstore.swap import (
    drift_state,
    install_staged,
    remove_skill_dir,
    sweep_leftovers,
)

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ONE_HOUR = 3600.0
GRACE_MARGIN_S = 120.0
SECOND_VERSION = {"notes.md": "second version\n"}
STAGE_AREA = ".yakiire/tmp"
ContentMap = dict[str, tuple[int, bytes | None]]


class Crash(BaseException):
    """Stands for a process that dies between the two replaces (not an Exception)."""


@dataclasses.dataclass(frozen=True)
class Scenario:
    """A scope with `slugify` installed once and a second version staged, ready to replace it."""

    scope: Path
    jail: FsJail
    first: StagedSkill
    second: StagedSkill
    before: ContentMap

    def replace(self, on_phase: Callable[[str], None] | None = None) -> None:
        install_staged(
            self.jail,
            self.second,
            skills_root=CANONICAL,
            recorded_sha256=self.first.installed_sha256,
            on_phase=on_phase,
        )

    def kept_copies(self) -> list[str]:
        return [name for name in tmp_entries(self.scope) if name.endswith(".old")]


def installed_dir(scope: Path, name: str = "slugify") -> Path:
    return scope / ".agents" / "skills" / name


def replace_scenario(
    tmp_path: Path, write_audit: WriteAudit, *, installed_age_s: float = 0.0
) -> Scenario:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = staged(jail, tmp_path / "w1")
    install_staged(jail, first, skills_root=CANONICAL)
    aged = time.time() - installed_age_s
    os.utime(installed_dir(scope), (aged, aged))
    second = staged(jail, tmp_path / "w2", files=SECOND_VERSION)
    return Scenario(scope, jail, first, second, content_map(installed_dir(scope)))


def raising_at(at: str, error: BaseException) -> Callable[[str], None]:
    def on_phase(phase: str) -> None:
        if phase == at:
            raise error

    return on_phase


def fail_replaces(monkeypatch: pytest.MonkeyPatch, failing: frozenset[int]) -> list[int]:
    """Wrap os.replace: record each call and raise EIO on the calls numbered in `failing`."""
    real = os.replace
    calls: list[int] = []

    def wrapper(
        src: str, dst: str, *, src_dir_fd: int | None = None, dst_dir_fd: int | None = None
    ) -> None:
        calls.append(len(calls) + 1)
        if len(calls) in failing:
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        real(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "replace", wrapper)
    return calls


# --- (a) the retired folder keeps the one-hour grace whatever its own age ------------------


def test_the_old_folder_of_a_crashed_swap_gets_the_grace_whatever_its_own_age(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    """R-3a: a rename keeps the mtime, so the `.old` copy of a skill installed days ago looked
    days old to the sweep and went at the very next run, grace or not."""
    sc = replace_scenario(tmp_path, write_audit, installed_age_s=3 * ONE_HOUR)
    with pytest.raises(Crash):
        sc.replace(raising_at("dest-moved", Crash()))
    left = tmp_entries(sc.scope)
    assert len(left) == 2 and len(sc.kept_copies()) == 1
    assert sweep_leftovers(sc.jail, now=time.time()) == ()
    assert sweep_leftovers(sc.jail, now=time.time() + ONE_HOUR - GRACE_MARGIN_S) == ()
    assert tmp_entries(sc.scope) == left
    assert sweep_leftovers(sc.jail, now=time.time() + 2 * ONE_HOUR) == tuple(sorted(left))
    assert tmp_entries(sc.scope) == []


# --- (b) an interrupt between the replaces rolls back ----------------------------------------


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit], ids=["keyboard", "exit"])
@pytest.mark.parametrize("phase", ["checked", "dest-moved"])
def test_an_interrupt_during_an_update_puts_the_old_folder_back_and_drops_the_stage(
    tmp_path: Path, write_audit: WriteAudit, interrupt: type[BaseException], phase: str
) -> None:
    sc = replace_scenario(tmp_path, write_audit)
    with pytest.raises(interrupt):
        sc.replace(raising_at(phase, interrupt()))
    assert content_map(installed_dir(sc.scope)) == sc.before
    assert tmp_entries(sc.scope) == []


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt, SystemExit], ids=["keyboard", "exit"])
def test_an_interrupt_during_a_first_install_leaves_no_folder_and_no_stage(
    tmp_path: Path, write_audit: WriteAudit, interrupt: type[BaseException]
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    skill = staged(jail, tmp_path / "w1")
    with pytest.raises(interrupt):
        install_staged(
            jail, skill, skills_root=CANONICAL, on_phase=raising_at("dest-moved", interrupt())
        )
    assert not installed_dir(scope).exists()
    assert tmp_entries(scope) == []


# --- (c) a roll-back that fails keeps the old copy and says where ------------------------------


def test_a_failed_roll_back_names_the_kept_copy_and_the_copy_outlives_the_sweep_age(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    sc = replace_scenario(tmp_path, write_audit, installed_age_s=3 * ONE_HOUR)
    calls = fail_replaces(monkeypatch, frozenset({2, 3}))
    with pytest.raises(InstallError) as info:
        sc.replace()
    assert calls == [1, 2, 3]
    (kept_name,) = sc.kept_copies()
    kept = f"{STAGE_AREA}/{kept_name}"
    assert kept in str(info.value)
    assert info.value.details["reason"] == "revert_failed"
    assert info.value.details["previous_copy"] == kept
    assert info.value.details["previous_copy_path"] == str(
        sc.scope / ".yakiire" / "tmp" / kept_name
    )
    assert content_map(sc.scope / ".yakiire" / "tmp" / kept_name) == sc.before
    assert tmp_entries(sc.scope) == [kept_name]
    assert not installed_dir(sc.scope).exists()
    assert sweep_leftovers(sc.jail, now=time.time()) == ()
    assert sweep_leftovers(sc.jail, now=time.time() + ONE_HOUR - GRACE_MARGIN_S) == ()
    assert tmp_entries(sc.scope) == [kept_name]


def test_an_interrupt_whose_roll_back_fails_still_propagates_and_says_where_the_copy_is(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    sc = replace_scenario(tmp_path, write_audit, installed_age_s=3 * ONE_HOUR)
    fail_replaces(monkeypatch, frozenset({2}))
    with pytest.raises(KeyboardInterrupt) as info:
        sc.replace(raising_at("dest-moved", KeyboardInterrupt()))
    (kept_name,) = sc.kept_copies()
    assert tmp_entries(sc.scope) == [kept_name]
    assert content_map(sc.scope / ".yakiire" / "tmp" / kept_name) == sc.before
    notes = getattr(info.value, "__notes__", [])
    assert any(f"{STAGE_AREA}/{kept_name}" in note for note in notes)


# --- (d) the sweep handles every entry ---------------------------------------------------------


def _age_all(area: Path, names: tuple[str, ...]) -> None:
    aged = time.time() - 2 * ONE_HOUR
    for name in names:
        os.utime(area / name, (aged, aged))


@pytest.mark.skipif(os.geteuid() == 0, reason="root deletes a folder it cannot write to")
def test_one_leftover_that_cannot_be_deleted_does_not_block_the_newer_ones(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    """R-3d: ULID order is oldest first, so the first stuck entry used to stop the whole sweep."""
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    jail.mkdirs(STAGE_AREA)
    area = scope / ".yakiire" / "tmp"
    stuck, newer_old, newer_stage = new_ulid(), new_ulid() + ".old", new_ulid()
    names = (stuck, newer_old, newer_stage)
    for name in names:
        (area / name).mkdir()
        (area / name / "file").write_text("x")
    _age_all(area, names)
    (area / stuck).chmod(0o555)
    try:
        with pytest.raises(InstallError) as info:
            sweep_leftovers(jail, now=time.time())
        assert tmp_entries(scope) == [stuck]
        assert info.value.code == "E_PATH_ESCAPE"
        assert info.value.details["removed"] == sorted((newer_old, newer_stage))
        failed = info.value.details["failed"]
        assert isinstance(failed, dict) and list(failed) == [stuck]
        assert stuck in str(info.value)
    finally:
        (area / stuck).chmod(0o755)
    assert sweep_leftovers(jail, now=time.time()) == (stuck,)
    assert tmp_entries(scope) == []


def test_a_leftover_that_vanishes_during_the_sweep_is_skipped_not_fatal(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    jail.mkdirs(STAGE_AREA)
    area = scope / ".yakiire" / "tmp"
    real_one = new_ulid()
    (area / real_one).mkdir()
    _age_all(area, (real_one,))
    ghost = new_ulid()
    real_listdir = os.listdir

    def listing(path: int) -> list[str]:
        return [*real_listdir(path), ghost]

    monkeypatch.setattr(os, "listdir", listing)
    assert sweep_leftovers(jail, now=time.time()) == (real_one,)
    # Path.iterdir() calls os.listdir on Python 3.12 (os.scandir on 3.13): put the real one back
    # before the folder is listed, or the helper lists the injected name too.
    monkeypatch.undo()
    assert tmp_entries(scope) == []


# --- (e) the name is checked again before it is joined to a path --------------------------------


@pytest.mark.parametrize(
    "bad",
    ["a/b", "a/../b", "..", ".", "", "A", "-x", "x-", "x--y", " x", "x\n", "a\\b", "é", "a" * 65],
    ids=repr,
)
def test_a_staged_name_that_is_not_one_plain_name_is_refused_and_nothing_is_written(
    tmp_path: Path, write_audit: WriteAudit, bad: str
) -> None:
    """R-3e: the jail refuses only empty, `.` and `..` segments, so `a/b` went through and
    was placed inside the folder of another skill."""
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    other = installed_dir(scope, "a")
    other.mkdir(parents=True)
    (other / "SKILL.md").write_text("another skill\n")
    skill = dataclasses.replace(staged(jail, tmp_path / "w1"), name=bad)
    before = content_map(scope / ".agents")
    with pytest.raises(InstallError) as info:
        install_staged(jail, skill, skills_root=CANONICAL)
    assert info.value.code == "E_SKILL_INVALID"
    assert info.value.details["reason"] == "bad_name"
    assert content_map(scope / ".agents") == before
    assert tmp_entries(scope) == []


# --- (b2) the roll-back looks at the folders, not at a flag -------------------------------------


def interrupt_after_replace(
    monkeypatch: pytest.MonkeyPatch, number: int, error: BaseException
) -> None:
    """Wrap os.replace so that call `number` completes and then raises `error`: a signal that
    lands in the instant after a rename returned, before the next line of the swap runs."""
    real = os.replace
    calls: list[int] = []

    def wrapper(
        src: str, dst: str, *, src_dir_fd: int | None = None, dst_dir_fd: int | None = None
    ) -> None:
        calls.append(len(calls) + 1)
        real(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        if len(calls) == number:
            raise error

    monkeypatch.setattr(os, "replace", wrapper)


def test_an_interrupt_right_after_the_first_rename_still_puts_the_old_folder_back(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The old copy was moved but the line that notes it had not run yet: the destination is
    empty and the old copy is parked, and that is what decides, not a flag."""
    sc = replace_scenario(tmp_path, write_audit, installed_age_s=3 * ONE_HOUR)
    interrupt_after_replace(monkeypatch, 1, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        sc.replace()
    assert content_map(installed_dir(sc.scope)) == sc.before
    assert tmp_entries(sc.scope) == []


def test_an_interrupt_right_after_the_second_rename_keeps_the_new_skill_and_never_says_copy_back(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The new skill is already in place: the old copy must not be moved over it, and the
    interrupt must not carry a note that tells the user to copy the old skill back."""
    sc = replace_scenario(tmp_path, write_audit, installed_age_s=3 * ONE_HOUR)
    interrupt_after_replace(monkeypatch, 2, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt) as info:
        sc.replace()
    assert (installed_dir(sc.scope) / "notes.md").read_text() == SECOND_VERSION["notes.md"]
    assert getattr(info.value, "__notes__", []) == []
    assert tmp_entries(sc.scope) == sc.kept_copies()
    assert len(sc.kept_copies()) == 1


def test_an_interrupt_still_rolls_back_when_the_folders_cannot_be_looked_at(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When a look at the destination or at the old copy fails, the answer is to try the
    put-back, which refuses by itself when the destination is taken."""
    sc = replace_scenario(tmp_path, write_audit, installed_age_s=3 * ONE_HOUR)
    real_stat = os.stat
    armed: list[bool] = []

    def stat(
        path: str, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        if armed and dir_fd is not None and (path == "slugify" or path.endswith(".old")):
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        return real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    def on_phase(phase: str) -> None:
        if phase == "dest-moved":
            armed.append(True)
            raise KeyboardInterrupt

    monkeypatch.setattr(os, "stat", stat)
    with pytest.raises(KeyboardInterrupt):
        sc.replace(on_phase)
    assert armed == [True]
    assert content_map(installed_dir(sc.scope)) == sc.before
    assert tmp_entries(sc.scope) == []


# --- (a2) the stamp that gives the grace may fail ----------------------------------------------


@pytest.mark.parametrize(
    ("code", "reason"),
    [(errno.EPERM, "not_writable"), (errno.EIO, "write_failed")],
    ids=["not-the-owner", "io-error"],
)
def test_a_stamp_that_fails_is_a_typed_error_and_the_installed_skill_is_untouched(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch, code: int, reason: str
) -> None:
    """Setting explicit times needs the owner of the folder; a rename does not. A folder the
    user can rename but does not own must be refused with a typed error, not a bare OSError."""
    sc = replace_scenario(tmp_path, write_audit)
    real_utime = os.utime

    def utime(target: int | str, times: tuple[float, float] | None = None) -> None:
        if isinstance(target, int):
            raise OSError(code, os.strerror(code))
        real_utime(target, times)

    monkeypatch.setattr(os, "utime", utime)
    with pytest.raises(InstallError) as info:
        sc.replace()
    assert info.value.code == "E_PATH_ESCAPE"
    assert info.value.details["reason"] == reason
    assert info.value.details["path"] == f"{CANONICAL}/slugify"
    assert content_map(installed_dir(sc.scope)) == sc.before
    assert tmp_entries(sc.scope) == []


# --- (d2) an entry that cannot be read ------------------------------------------------------


def test_a_leftover_that_cannot_be_read_is_reported_and_the_others_are_still_removed(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    jail.mkdirs(STAGE_AREA)
    area = scope / ".yakiire" / "tmp"
    unreadable, other = new_ulid(), new_ulid() + ".old"
    for name in (unreadable, other):
        (area / name).mkdir()
    _age_all(area, (unreadable, other))
    real_stat = os.stat

    def stat(
        path: str, *, dir_fd: int | None = None, follow_symlinks: bool = True
    ) -> os.stat_result:
        if dir_fd is not None and path == unreadable:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return real_stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(os, "stat", stat)
    with pytest.raises(InstallError) as info:
        sweep_leftovers(jail, now=time.time())
    assert info.value.details["reason"] == "sweep_incomplete"
    assert info.value.details["removed"] == [other]
    failed = info.value.details["failed"]
    assert isinstance(failed, dict) and list(failed) == [unreadable]
    assert f"{STAGE_AREA}/{unreadable}" in failed[unreadable]
    assert unreadable in str(info.value)
    assert tmp_entries(scope) == [unreadable]


# --- (e2) the name is checked where the store reads and deletes, not only where it installs ------

NOT_ONE_PLAIN_NAME = ["a/b", "a/../b", "..", ".", "", "A", "x\n", "a" * 65]


def scope_with_a_nested_folder(tmp_path: Path, write_audit: WriteAudit) -> tuple[Path, FsJail]:
    """A scope where `skills/a/b` is a real folder inside the folder of another skill `a`."""
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    nested = installed_dir(scope, "a") / "b"
    nested.mkdir(parents=True)
    (nested / "SKILL.md").write_text("nested\n")
    return scope, jail


@pytest.mark.parametrize("bad", NOT_ONE_PLAIN_NAME, ids=repr)
def test_drift_state_refuses_a_name_that_is_not_one_plain_name(
    tmp_path: Path, write_audit: WriteAudit, bad: str
) -> None:
    _, jail = scope_with_a_nested_folder(tmp_path, write_audit)
    with pytest.raises(InstallError) as info:
        drift_state(jail, skills_root=CANONICAL, name=bad, recorded_sha256="0" * 64)
    assert info.value.code == "E_SKILL_INVALID"
    assert info.value.details["reason"] == "bad_name"


@pytest.mark.parametrize("bad", NOT_ONE_PLAIN_NAME, ids=repr)
def test_remove_skill_dir_refuses_a_name_that_is_not_one_plain_name_and_deletes_nothing(
    tmp_path: Path, write_audit: WriteAudit, bad: str
) -> None:
    """With a stored target equal to the path derived from the bad name, the poisoned-target
    check agrees with itself; only the name check stops `a/b` from deleting a folder inside
    another skill."""
    scope, jail = scope_with_a_nested_folder(tmp_path, write_audit)
    before = content_map(scope / ".agents")
    stored = scope / ".agents" / "skills" / bad
    with pytest.raises(InstallError) as info:
        remove_skill_dir(
            jail, skills_root=CANONICAL, name=bad, stored_target=stored, is_last_row=True
        )
    assert info.value.code == "E_SKILL_INVALID"
    assert info.value.details["reason"] == "bad_name"
    assert content_map(scope / ".agents") == before

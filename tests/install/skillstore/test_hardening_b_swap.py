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
from yakiire.install.skillstore.swap import install_staged, sweep_leftovers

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

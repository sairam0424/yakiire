"""The atomic swap of spec 5.5 step 4, the stage sweep and the delete of a shared folder.

Exactly three `os.replace` calls (installed folder to `.old`, stage to the folder, `.old` back on
failure) and never `os.rename`; the replaces run on the directory descriptors opened BEFORE the
`checked` phase, so a component swapped for a link afterwards cannot redirect them (LENS-2). The
sweep removes only real folders named like a ULID (optionally `.old`) older than an hour inside a
`.yakiire/tmp` that is itself a real folder (LENS-4). A delete re-derives its target from the
scope, never trusting the stored path (the destructive verbs the first review missed).
"""

import errno
import os
import time
from pathlib import Path

import pytest

from tests.install.skillstore.helpers import snapshot
from tests.install.skillstore.write_helpers import (
    CANONICAL,
    OTHER_ROOT,
    SKILLS_ROOTS,
    Recorder,
    content_map,
    count_replaces,
    make_scope,
    new_jail,
    staged,
    tmp_entries,
)
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from yakiire.core.ids import new_ulid
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.swap import (
    install_staged,
    prepare_stage_dir,
    remove_skill_dir,
    sweep_leftovers,
)

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SECOND_VERSION = {"notes.md": "second version\n"}
ONE_HOUR = 3600.0


class Crash(BaseException):
    """Stands for a process that dies between the two replaces (not an Exception)."""


def installed_dir(scope: Path, name: str = "slugify") -> Path:
    return scope / ".agents" / "skills" / name


def test_a_first_install_creates_the_folder_with_one_replace(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    skill = staged(jail, tmp_path / "w1")
    calls = count_replaces(monkeypatch)
    outcome = install_staged(jail, skill, skills_root=CANONICAL)
    assert (outcome.action, outcome.dry_run, outcome.old_left) == ("created", False, False)
    assert outcome.installed_sha256 == skill.installed_sha256
    assert len(calls) == 1
    assert (installed_dir(scope) / "SKILL.md").is_file()
    assert tmp_entries(scope) == []


def test_an_update_uses_two_replaces_and_leaves_no_old_folder(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = staged(jail, tmp_path / "w1")
    install_staged(jail, first, skills_root=CANONICAL)
    second = staged(jail, tmp_path / "w2", files=SECOND_VERSION)
    calls = count_replaces(monkeypatch)
    outcome = install_staged(
        jail, second, skills_root=CANONICAL, recorded_sha256=first.installed_sha256
    )
    assert outcome.action == "replaced"
    assert len(calls) == 2
    assert (installed_dir(scope) / "notes.md").read_text() == SECOND_VERSION["notes.md"]
    assert tmp_entries(scope) == []


def test_a_failure_of_the_second_replace_restores_the_old_folder_byte_for_byte(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = staged(jail, tmp_path / "w1")
    install_staged(jail, first, skills_root=CANONICAL)
    before = content_map(installed_dir(scope))
    second = staged(jail, tmp_path / "w2", files=SECOND_VERSION)
    calls = count_replaces(monkeypatch, fail_on=2)
    with pytest.raises(InstallError) as info:
        install_staged(jail, second, skills_root=CANONICAL, recorded_sha256=first.installed_sha256)
    assert info.value.details["reason"] == "write_failed"
    assert calls == [1, 2, 3]
    assert content_map(installed_dir(scope)) == before
    assert tmp_entries(scope) == []


def test_os_rename_is_never_called(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("os.rename must never be called")

    monkeypatch.setattr(os, "rename", forbidden)
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = staged(jail, tmp_path / "w1")
    install_staged(jail, first, skills_root=CANONICAL)
    second = staged(jail, tmp_path / "w2", files=SECOND_VERSION)
    install_staged(jail, second, skills_root=CANONICAL, recorded_sha256=first.installed_sha256)
    assert (installed_dir(scope) / "notes.md").is_file()


@pytest.mark.parametrize("fail_on", [1, 2])
def test_a_runtime_exdev_is_a_typed_cross_device_error_and_the_tree_is_intact(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch, fail_on: int
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = staged(jail, tmp_path / "w1")
    install_staged(jail, first, skills_root=CANONICAL)
    before = content_map(installed_dir(scope))
    second = staged(jail, tmp_path / "w2", files=SECOND_VERSION)
    count_replaces(monkeypatch, fail_on=fail_on, code=errno.EXDEV)
    with pytest.raises(InstallError) as info:
        install_staged(jail, second, skills_root=CANONICAL, recorded_sha256=first.installed_sha256)
    assert info.value.code == "E_CROSS_DEVICE"
    assert content_map(installed_dir(scope)) == before
    assert tmp_entries(scope) == []


def test_a_different_device_is_refused_before_any_replace(
    tmp_path: Path, write_audit: WriteAudit, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit, device_probe=lambda fd: fd)
    skill = staged(jail, tmp_path / "w1")
    calls = count_replaces(monkeypatch)
    with pytest.raises(InstallError) as info:
        install_staged(jail, skill, skills_root=CANONICAL)
    assert info.value.code == "E_CROSS_DEVICE"
    assert calls == []
    assert not installed_dir(scope).exists()
    assert tmp_entries(scope) == []


def test_the_phases_are_reported_and_the_stage_area_is_outside_every_skills_root(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = staged(jail, tmp_path / "w1")
    install_staged(jail, first, skills_root=CANONICAL)
    second = staged(jail, tmp_path / "w2", files=SECOND_VERSION)
    seen: list[str] = []

    def on_phase(phase: str) -> None:
        seen.append(phase)
        if phase == "dest-moved":
            assert not installed_dir(scope).exists()
            assert any(name.endswith(".old") for name in tmp_entries(scope))
            area = (scope / ".yakiire" / "tmp").resolve()
            assert not any(area.is_relative_to((scope / root).resolve()) for root in SKILLS_ROOTS)

    install_staged(
        jail,
        second,
        skills_root=CANONICAL,
        recorded_sha256=first.installed_sha256,
        on_phase=on_phase,
    )
    assert seen == ["checked", "dest-moved", "dest-replaced", "old-removed"]


def test_a_crash_between_the_replaces_leaves_leftovers_that_only_the_sweep_removes(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = staged(jail, tmp_path / "w1")
    install_staged(jail, first, skills_root=CANONICAL)
    second = staged(jail, tmp_path / "w2", files=SECOND_VERSION)

    def crash(phase: str) -> None:
        if phase == "dest-moved":
            raise Crash

    with pytest.raises(Crash):
        install_staged(
            jail,
            second,
            skills_root=CANONICAL,
            recorded_sha256=first.installed_sha256,
            on_phase=crash,
        )
    left = tmp_entries(scope)
    assert len(left) == 2 and any(name.endswith(".old") for name in left)
    assert not installed_dir(scope).exists()
    assert sweep_leftovers(jail, now=time.time()) == ()
    assert tmp_entries(scope) == left
    assert sweep_leftovers(jail, now=time.time() + 2 * ONE_HOUR) == tuple(sorted(left))
    assert tmp_entries(scope) == []


def test_the_sweep_removes_only_old_ulid_named_real_folders(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    jail.mkdirs(".yakiire/tmp")
    area = scope / ".yakiire" / "tmp"
    old_stage, old_old, young = new_ulid(), new_ulid() + ".old", new_ulid()
    for name in (old_stage, old_old, "precious", young):
        (area / name).mkdir()
    (area / "precious" / "file").write_text("keep")
    file_like_stage, link_like_stage = new_ulid(), new_ulid()
    (area / file_like_stage).write_text("a file named like a stage")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("keep")
    os.symlink(outside, area / link_like_stage)
    aged = time.time() - 2 * ONE_HOUR
    for entry in area.iterdir():
        if entry.name != young:
            os.utime(entry, (aged, aged), follow_symlinks=False)
    removed = sweep_leftovers(jail, now=time.time())
    assert removed == tuple(sorted((old_stage, old_old)))
    assert tmp_entries(scope) == sorted(("precious", young, file_like_stage, link_like_stage))
    assert (area / "precious" / "file").read_text() == "keep"
    assert (outside / "keep").read_text() == "keep"


@pytest.mark.parametrize("shape", ["tmp_link", "yakiire_link"])
def test_a_tracked_link_to_the_parent_makes_the_run_refuse_and_delete_nothing(
    tmp_path: Path, write_audit: WriteAudit, shape: str
) -> None:
    scope = make_scope(tmp_path)
    if shape == "tmp_link":
        (scope / ".yakiire").mkdir()
        os.symlink("..", scope / ".yakiire" / "tmp")
    else:
        os.symlink(".", scope / ".yakiire")
    for name in ("src", ".git"):
        (scope / name).mkdir()
        (scope / name / "file").write_text("precious")
    aged = time.time() - 2 * ONE_HOUR
    for name in ("src", ".git"):
        os.utime(scope / name, (aged, aged))
    before = snapshot(scope)
    jail = new_jail(scope, write_audit)
    for action in (
        lambda: sweep_leftovers(jail, now=time.time() + 2 * ONE_HOUR),
        lambda: prepare_stage_dir(jail, new_ulid()),
    ):
        with pytest.raises(InstallError) as info:
            action()
        assert info.value.code == "E_PATH_ESCAPE"
    assert snapshot(scope) == before


def test_a_component_swapped_for_a_link_after_the_check_cannot_redirect_the_replaces(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    skill = staged(jail, tmp_path / "w1")
    outside = tmp_path / "outside"
    (outside / "skills" / "slugify").mkdir(parents=True)
    (outside / "skills" / "slugify" / "SKILL.md").write_text("OUTSIDE\n")
    before = content_map(outside)

    def swap_component(phase: str) -> None:
        if phase == "checked":
            os.rename(scope / ".agents", scope / "moved")
            os.symlink(outside, scope / ".agents")

    install_staged(jail, skill, skills_root=CANONICAL, on_phase=swap_component)
    assert content_map(outside) == before
    assert (scope / "moved" / "skills" / "slugify" / "SKILL.md").is_file()


def test_a_dry_run_on_read_only_roots_succeeds_and_writes_nothing(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    other = make_scope(tmp_path, "other")
    skill = staged(new_jail(other, write_audit), tmp_path / "w1")
    scope = make_scope(tmp_path)
    for rel in (".agents/skills", ".claude/skills"):
        (scope / rel).mkdir(parents=True)
    locked = [scope / ".agents" / "skills", scope / ".agents", scope / ".claude" / "skills"]
    locked += [scope / ".claude", scope]
    for path in locked:
        path.chmod(0o555)
    sink = Recorder()
    try:
        before = snapshot(scope)
        outcome = install_staged(new_jail(scope, sink), skill, skills_root=CANONICAL, dry_run=True)
        assert (outcome.action, outcome.dry_run) == ("created", True)
        assert snapshot(scope) == before
        assert not (scope / ".yakiire").exists()
        assert sink.writes == []
    finally:
        for path in locked:
            path.chmod(0o755)


def test_a_real_run_on_a_read_only_parent_fails_typed_and_the_other_root_continues(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    skills = scope / ".agents" / "skills"
    skills.mkdir(parents=True)
    skills.chmod(0o555)
    try:
        skill = staged(jail, tmp_path / "w1")
        with pytest.raises(InstallError) as info:
            install_staged(jail, skill, skills_root=CANONICAL)
        assert info.value.code == "E_PATH_ESCAPE"
        assert ".agents/skills" in str(info.value)
        assert tmp_entries(scope) == []
        again = staged(jail, tmp_path / "w2")
        assert install_staged(jail, again, skills_root=OTHER_ROOT).action == "created"
    finally:
        skills.chmod(0o755)


def test_a_poisoned_stored_target_refuses_and_deletes_nothing(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    install_staged(jail, staged(jail, tmp_path / "w1"), skills_root=CANONICAL)
    (scope / ".git").mkdir()
    (scope / ".git" / "HEAD").write_text("ref")
    before = snapshot(scope)
    for stored in (scope / ".git", installed_dir(scope, "other"), tmp_path / "elsewhere"):
        with pytest.raises(InstallError) as info:
            remove_skill_dir(
                jail,
                skills_root=CANONICAL,
                name="slugify",
                stored_target=stored,
                is_last_row=True,
            )
        assert info.value.code == "E_PATH_ESCAPE"
    assert snapshot(scope) == before


def test_the_shared_folder_is_deleted_only_with_the_last_row(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    install_staged(jail, staged(jail, tmp_path / "w1"), skills_root=CANONICAL)
    target = installed_dir(scope)
    inode = target.stat().st_ino

    def remove(last: bool) -> str:
        return remove_skill_dir(
            jail, skills_root=CANONICAL, name="slugify", stored_target=target, is_last_row=last
        )

    assert remove(False) == "kept"
    assert target.stat().st_ino == inode
    assert remove(True) == "removed"
    assert not target.exists()
    assert remove(True) == "absent"


def test_a_stage_id_that_is_not_a_ulid_is_refused_and_nothing_is_created(tmp_path: Path) -> None:
    """R06: without the check an empty id returns the stage area itself and any other name makes
    a stage folder the sweep (which fullmatches a ULID) can never see."""
    scope = make_scope(tmp_path)
    sink = Recorder()
    jail = new_jail(scope, sink)
    ulid = new_ulid()
    for bad in ("", "x", "a/b", "../x", f"a/{ulid}", f"{ulid}.old", ulid.lower(), ulid[:-1]):
        with pytest.raises(InstallError) as info:
            prepare_stage_dir(jail, bad)
        assert info.value.code == "E_PATH_ESCAPE"
        assert info.value.details.get("reason") == "bad_stage_id"
    assert not (scope / ".yakiire").exists()
    assert sink.writes == []
    assert prepare_stage_dir(jail, ulid) == scope / ".yakiire" / "tmp" / ulid


@pytest.mark.parametrize("max_age_s", [None, 100.0], ids=["one_hour_default", "given_limit"])
def test_the_sweep_keeps_an_entry_of_exactly_the_limit_and_removes_one_a_second_older(
    tmp_path: Path, write_audit: WriteAudit, max_age_s: float | None
) -> None:
    """M35: `>` to `>=` would sweep the entry of exactly one hour; a changed MAX_LEFTOVER_AGE_S
    (or a limit that is ignored) moves the line between kept and swept."""
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    jail.mkdirs(".yakiire/tmp")
    area = scope / ".yakiire" / "tmp"
    limit = ONE_HOUR if max_age_s is None else max_age_s
    now = float(int(time.time()))
    below, at_limit, above = new_ulid(), new_ulid() + ".old", new_ulid()
    for name, age in ((below, limit - 1), (at_limit, limit), (above, limit + 1)):
        (area / name).mkdir()
        os.utime(area / name, (now - age, now - age))
    removed = (
        sweep_leftovers(jail, now=now)
        if max_age_s is None
        else sweep_leftovers(jail, now=now, max_age_s=max_age_s)
    )
    assert removed == (above,)
    assert tmp_entries(scope) == sorted((below, at_limit))

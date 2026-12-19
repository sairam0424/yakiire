"""FsJail: every write, mkdir, link, replace and delete stays on the allow-listed directories.

The jail walks the scope root on directory file descriptors with O_NOFOLLOW, accepts a write only
when the PARENT directory equals one of the allow-listed ones (equality, not prefix), follows a
symlink only at a skills root and only when it points at another skills root of the same scope,
and reports each attempted write to the injected sink. Review lenses LENS-2, LENS-3, LENS-4 and
the missed destructive verbs are pinned here.
"""

import os
import stat
from pathlib import Path

import pytest

from tests.install.skillstore.helpers import snapshot
from tests.install.skillstore.write_helpers import (
    CANONICAL,
    LINK_ROOT,
    Recorder,
    make_scope,
    new_jail,
)
from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.fsjail import FsJail

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def escape_of(info: pytest.ExceptionInfo[InstallError]) -> str:
    assert info.value.code == "E_PATH_ESCAPE"
    return str(info.value.details.get("reason"))


def test_mkdirs_reports_every_created_directory_to_the_audit_sink(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    sink = Recorder()
    new_jail(scope, sink).mkdirs(".yakiire/tmp/stage")
    assert [path.relative_to(scope).as_posix() for path in sink.writes] == [
        ".yakiire",
        ".yakiire/tmp",
        ".yakiire/tmp/stage",
    ]
    assert stat.S_IMODE((scope / ".yakiire" / "tmp").stat().st_mode) == 0o700


def test_every_verb_reports_its_attempted_write(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    sink = Recorder()
    jail = new_jail(scope, sink)
    jail.mkdirs(".yakiire/tmp/a")
    sink.writes.clear()
    jail.write_file(".yakiire/tmp/a/f", b"x")
    jail.symlink(".yakiire/tmp/a/l", "f")
    jail.chmod(".yakiire/tmp/a/f", 0o600)
    jail.utime(".yakiire/tmp/a/f", (1, 1))
    jail.replace(".yakiire/tmp/a/f", ".yakiire/tmp/a/g")
    jail.unlink(".yakiire/tmp/a/l")
    jail.rmtree(".yakiire/tmp/a")
    seen = [path.relative_to(scope).as_posix() for path in sink.writes]
    assert seen == [
        ".yakiire/tmp/a/f",
        ".yakiire/tmp/a/l",
        ".yakiire/tmp/a/f",
        ".yakiire/tmp/a/f",
        ".yakiire/tmp/a/g",
        ".yakiire/tmp/a/l",
        ".yakiire/tmp/a",
    ]


@pytest.mark.parametrize("rel", ["../escape", "a/../../b", "/etc/passwd", "", ".", "a//b\0c"])
def test_a_path_that_climbs_or_is_absolute_is_refused(tmp_path: Path, rel: str) -> None:
    jail = new_jail(make_scope(tmp_path))
    with pytest.raises(InstallError) as info:
        jail.write_file(rel, b"x")
    assert escape_of(info) == "bad_path"


@pytest.mark.parametrize(
    "rel", ["notes.txt", ".git/config", "src/main.py", ".agents/other", ".agents/skills/a/b"]
)
def test_a_write_outside_the_allowed_directories_is_refused_by_equality(
    tmp_path: Path, rel: str
) -> None:
    scope = make_scope(tmp_path)
    (scope / ".git").mkdir()
    (scope / ".agents" / "skills" / "a").mkdir(parents=True)
    before = snapshot(scope)
    with pytest.raises(InstallError) as info:
        new_jail(scope).write_file(rel, b"x")
    assert escape_of(info) == "not_allowed_dir"
    assert snapshot(scope) == before


def test_a_final_component_symlink_is_refused_for_a_write(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(".yakiire/tmp/x")
    victim = tmp_path / "victim"
    os.symlink(victim, scope / ".yakiire" / "tmp" / "x" / "file")
    with pytest.raises(InstallError) as info:
        jail.write_file(".yakiire/tmp/x/file", b"x")
    assert escape_of(info) == "final_symlink"
    assert not victim.exists()


@pytest.mark.parametrize("shape", ["tmp_link", "yakiire_link"])
def test_an_intermediate_symlink_is_refused_and_nothing_is_written(
    tmp_path: Path, shape: str
) -> None:
    scope = make_scope(tmp_path)
    if shape == "tmp_link":
        (scope / ".yakiire").mkdir(mode=0o700)
        os.symlink("..", scope / ".yakiire" / "tmp")
    else:
        os.symlink(tmp_path, scope / ".yakiire")
    before = snapshot(tmp_path)
    sink = Recorder()
    with pytest.raises(InstallError) as info:
        new_jail(scope, sink).mkdirs(".yakiire/tmp/stage")
    assert escape_of(info) == "symlink"
    assert snapshot(tmp_path) == before
    assert sink.writes == []


def test_a_skills_root_link_to_the_canonical_root_is_followed(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    (scope / ".agents" / "skills").mkdir(parents=True)
    (scope / ".claude").mkdir()
    os.symlink("../.agents/skills", scope / ".claude" / "skills")
    jail = new_jail(scope)
    assert jail.root_alias(LINK_ROOT) == CANONICAL
    jail.write_file(f"{LINK_ROOT}/note", b"hello")
    assert (scope / ".agents" / "skills" / "note").read_bytes() == b"hello"


def test_a_skills_root_link_leaving_the_scope_is_refused_naming_the_link(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    outside = tmp_path / "home" / ".agents" / "skills"
    outside.mkdir(parents=True)
    (scope / ".agents").mkdir()
    os.symlink(outside, scope / ".agents" / "skills")
    with pytest.raises(InstallError) as info:
        new_jail(scope).write_file(f"{CANONICAL}/note", b"x")
    assert escape_of(info) == "skills_root_link"
    assert CANONICAL in str(info.value)
    assert list(outside.iterdir()) == []


def test_a_file_where_a_directory_is_expected_is_a_typed_error(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    (scope / ".agents").write_text("not a directory")
    with pytest.raises(InstallError) as info:
        new_jail(scope).mkdirs(CANONICAL)
    assert escape_of(info) in {"not_a_directory", "symlink"}
    assert (scope / ".agents").read_text() == "not a directory"


def test_a_scope_root_writable_by_others_is_refused_but_a_sticky_one_is_not(
    tmp_path: Path,
) -> None:
    scope = make_scope(tmp_path)
    scope.chmod(0o777)
    with pytest.raises(InstallError) as info:
        new_jail(scope).mkdirs(".yakiire/tmp")
    assert escape_of(info) == "writable_by_others"
    assert not (scope / ".yakiire").exists()
    scope.chmod(0o1777)
    new_jail(scope).mkdirs(".yakiire/tmp")
    assert (scope / ".yakiire" / "tmp").is_dir()


def test_a_directory_not_owned_by_the_effective_user_is_refused(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    with pytest.raises(InstallError) as info:
        new_jail(scope, euid=os.geteuid() + 1).mkdirs(".yakiire/tmp")
    assert escape_of(info) == "not_owned"
    assert not (scope / ".yakiire").exists()


def test_rmtree_never_follows_a_link(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(".yakiire/tmp/victim")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("keep")
    os.symlink(outside, scope / ".yakiire" / "tmp" / "victim" / "link")
    jail.rmtree(".yakiire/tmp/victim")
    assert not (scope / ".yakiire" / "tmp" / "victim").exists()
    assert (outside / "keep").read_text() == "keep"


@pytest.mark.parametrize("verb", ["unlink", "rmtree", "chmod", "utime"])
def test_the_destructive_verbs_are_confined_to_the_allowed_directories(
    tmp_path: Path, verb: str
) -> None:
    scope = make_scope(tmp_path)
    (scope / ".git").mkdir()
    (scope / ".git" / "HEAD").write_text("ref")
    before = snapshot(scope)
    jail = new_jail(scope)
    calls = {
        "unlink": lambda: jail.unlink(".git/HEAD"),
        "rmtree": lambda: jail.rmtree(".git"),
        "chmod": lambda: jail.chmod(".git/HEAD", 0o777),
        "utime": lambda: jail.utime(".git/HEAD", (1, 1)),
    }
    with pytest.raises(InstallError) as info:
        calls[verb]()
    assert escape_of(info) in {"not_allowed_dir", "bad_path"}
    assert snapshot(scope) == before


def test_existing_parent_modes_are_never_changed(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    (scope / ".agents").mkdir(mode=0o711)
    (scope / ".agents").chmod(0o711)
    (scope / ".yakiire").mkdir()
    (scope / ".yakiire").chmod(0o755)
    new_jail(scope).mkdirs(".yakiire/tmp/x")
    new_jail(scope).mkdirs(CANONICAL)
    assert stat.S_IMODE((scope / ".agents").stat().st_mode) == 0o711
    assert stat.S_IMODE((scope / ".yakiire").stat().st_mode) == 0o755
    assert stat.S_IMODE(scope.stat().st_mode) == 0o755


def test_the_device_probe_is_injected(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    jail = FsJail(scope, (CANONICAL,), device_probe=lambda fd: 4242)
    with jail.directory("", create=False) as fd:
        assert jail.device_of(fd) == 4242
    default = FsJail(scope, (CANONICAL,))
    with default.directory("", create=False) as fd:
        assert default.device_of(fd) == scope.stat().st_dev


def test_a_missing_parent_gives_none_and_creates_nothing(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    before = snapshot(scope)
    jail = new_jail(scope)
    assert jail.lstat(f"{CANONICAL}/slugify") is None
    assert not jail.exists(".yakiire/tmp")
    assert snapshot(scope) == before

"""FsJail trust checks the first review left unpinned (fix round of installer step 7).

Group-writable folders, the allow-list of `mkdirs`, equality below `.yakiire`, a write onto a
planted entry, a cycle or chain of skills-root links, a NUL byte in a path, the delete of a file or
link and `chmod`/`utime` on a FIFO. Each test is built so that the mutant named in its docstring
(a one-token change of `fsjail.py`) turns it red.
"""

import os
import stat
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.install.skillstore.helpers import snapshot
from tests.install.skillstore.write_helpers import (
    CANONICAL,
    LINK_ROOT,
    OTHER_ROOT,
    Recorder,
    deadline,
    make_scope,
    new_jail,
)
from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.swap import remove_skill_dir

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

TMP_X = ".yakiire/tmp/x"


def reason_of(info: pytest.ExceptionInfo[InstallError]) -> str:
    assert info.value.code == "E_PATH_ESCAPE"
    return str(info.value.details.get("reason"))


def make_folders(scope: Path, rel: str, mode: int = 0o700) -> Path:
    """Create every folder of `rel` below `scope` with an exact mode (the umask is ignored)."""
    path = scope
    for part in rel.split("/"):
        path = path / part
        if not path.exists():
            path.mkdir()
            path.chmod(mode)
    return path


@pytest.mark.parametrize("where", ["scope_root", "intermediate"])
@pytest.mark.parametrize("mode", [0o770, 0o775, 0o2775, 0o777])
def test_a_folder_writable_by_its_group_or_by_others_is_refused(
    tmp_path: Path, where: str, mode: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M14: a mask of 0o002 would accept a folder that only the group may write."""
    # A user-private group (gid equal to uid, Debian, Ubuntu, Fedora) may write its own folders
    # (R-4); the folder's group is made foreign here so this refusal holds on every host.
    monkeypatch.setattr(os, "getegid", lambda: os.geteuid() + 1)
    scope = make_scope(tmp_path)
    make_folders(scope, ".agents", 0o755)
    (scope if where == "scope_root" else scope / ".agents").chmod(mode)
    with pytest.raises(InstallError) as info:
        new_jail(scope).mkdirs(CANONICAL)
    assert reason_of(info) == "writable_by_others"
    assert not (scope / ".agents" / "skills").exists()
    assert not (scope / ".yakiire").exists()


@pytest.mark.parametrize("where", ["scope_root", "intermediate"])
@pytest.mark.parametrize("mode", [0o1770, 0o1775, 0o1777])
def test_a_sticky_folder_is_the_one_exception_to_the_group_and_others_rule(
    tmp_path: Path, where: str, mode: int
) -> None:
    scope = make_scope(tmp_path)
    make_folders(scope, ".agents", 0o755)
    (scope if where == "scope_root" else scope / ".agents").chmod(mode)
    new_jail(scope).mkdirs(CANONICAL)
    assert (scope / ".agents" / "skills").is_dir()


@pytest.mark.parametrize("verb", ["mkdirs", "directory"])
@pytest.mark.parametrize(
    ("rel", "reason"),
    [
        ("src/x", "not_allowed_dir"),
        (".git/x", "not_allowed_dir"),
        (".yakiire/other", "not_allowed_dir"),
        (".agents/x", "not_allowed_dir"),
        (".claude/x", "not_allowed_dir"),
        (".other/x", "not_allowed_dir"),
        ("..", "bad_path"),
        ("src/../x", "bad_path"),
    ],
)
def test_the_folder_creating_verbs_only_create_allow_listed_folders(
    tmp_path: Path, verb: str, rel: str, reason: str
) -> None:
    """M27: with the allow-list check of `_create_child` gone `mkdirs('src/x')` creates it."""
    scope = make_scope(tmp_path)
    for folder in ("src", ".git", ".yakiire", ".agents", ".claude", ".other"):
        make_folders(scope, folder, 0o700 if folder == ".yakiire" else 0o755)
    before = snapshot(scope)
    sink = Recorder()
    jail = new_jail(scope, sink)
    with pytest.raises(InstallError) as info:
        if verb == "mkdirs":
            jail.mkdirs(rel)
        else:
            with jail.directory(rel, create=True):
                pass
    assert reason_of(info) == reason
    assert snapshot(scope) == before
    assert sink.writes == []


@pytest.mark.parametrize(
    "rel",
    [".yakiire/other/f", ".yakiire/tmpx/f", ".yakiire/t/f", ".yakiire/other/deeper/f"],
)
def test_a_write_below_another_folder_of_yakiire_is_refused_by_equality(
    tmp_path: Path, rel: str
) -> None:
    """M12: comparing only the first component would accept any folder below `.yakiire`."""
    scope = make_scope(tmp_path)
    make_folders(scope, rel.rsplit("/", 1)[0])
    before = snapshot(scope)
    with pytest.raises(InstallError) as info:
        new_jail(scope).write_file(rel, b"x")
    assert reason_of(info) == "not_allowed_dir"
    assert snapshot(scope) == before


@pytest.mark.parametrize("kind", ["regular_file", "hardlink_to_an_outside_file"])
def test_write_file_onto_an_existing_entry_is_refused_and_the_inode_is_untouched(
    tmp_path: Path, kind: str
) -> None:
    """M16: without O_EXCL the open succeeds, writes into the old inode and chmods it."""
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(TMP_X)
    entry = scope / ".yakiire" / "tmp" / "x" / "entry"
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside")
    outside.chmod(0o600)
    if kind == "regular_file":
        entry.write_bytes(b"old")
        entry.chmod(0o600)
    else:
        os.link(outside, entry)
    with pytest.raises(FileExistsError):
        jail.write_file(f"{TMP_X}/entry", b"EVIL-CONTENT", 0o755)
    assert stat.S_IMODE(os.stat(entry).st_mode) == 0o600
    assert entry.read_bytes() == (b"old" if kind == "regular_file" else b"outside")
    assert outside.read_bytes() == b"outside"
    assert stat.S_IMODE(outside.stat().st_mode) == 0o600


def link_scope(scope: Path, links: dict[str, str]) -> None:
    for rel, target in links.items():
        parent = make_folders(scope, rel.rsplit("/", 1)[0], 0o755)
        os.symlink(target, parent / rel.rsplit("/", 1)[1])


@pytest.mark.parametrize(
    "shape",
    ["cycle", "chain"],
)
def test_a_followed_skills_link_is_never_followed_a_second_time(tmp_path: Path, shape: str) -> None:
    """M19: following the second link recurses forever on a cycle and writes through a chain."""
    scope = make_scope(tmp_path)
    if shape == "cycle":
        link_scope(scope, {LINK_ROOT: "../.agents/skills", CANONICAL: "../.claude/skills"})
    else:
        link_scope(scope, {LINK_ROOT: "../.agents/skills", CANONICAL: "../.other/skills"})
        make_folders(scope, OTHER_ROOT, 0o755)
    with pytest.raises(InstallError) as info:
        new_jail(scope).write_file(f"{LINK_ROOT}/note", b"x")
    assert reason_of(info) == "symlink"
    assert not (scope / ".other" / "skills" / "note").exists()


@pytest.mark.parametrize("rel", ["a\0b", "\0", ".yakiire/tmp/x\0", ".yakiire/tmp/\0/f"])
@pytest.mark.parametrize("verb", ["write_file", "mkdirs", "lstat", "unlink"])
def test_a_nul_byte_in_a_path_is_a_typed_bad_path_for_every_verb(
    tmp_path: Path, rel: str, verb: str
) -> None:
    """M29: a bare NUL reached os.open and raised an untyped ValueError."""
    jail = new_jail(make_scope(tmp_path))
    calls: dict[str, Callable[[], object]] = {
        "write_file": lambda: jail.write_file(rel, b"x"),
        "mkdirs": lambda: jail.mkdirs(rel),
        "lstat": lambda: jail.lstat(rel),
        "unlink": lambda: jail.unlink(rel),
    }
    with pytest.raises(InstallError) as info:
        calls[verb]()
    assert reason_of(info) == "bad_path"


@pytest.mark.parametrize("shape", ["file", "link_to_folder", "link_to_file", "dangling_link"])
def test_rmtree_of_a_file_or_a_link_removes_only_that_entry(tmp_path: Path, shape: str) -> None:
    """M20: treating every target as a folder makes the delete of a file or link an error."""
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(TMP_X)
    entry = scope / ".yakiire" / "tmp" / "x" / "entry"
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("keep")
    if shape == "file":
        entry.write_text("plain")
    elif shape == "link_to_folder":
        os.symlink(outside, entry)
    elif shape == "link_to_file":
        os.symlink(outside / "keep", entry)
    else:
        os.symlink(tmp_path / "missing", entry)
    jail.rmtree(f"{TMP_X}/entry")
    assert not os.path.lexists(entry)
    assert (outside / "keep").read_text() == "keep"


@pytest.mark.parametrize("shape", ["link", "file"])
def test_remove_skill_dir_on_a_link_or_a_file_removes_only_that_entry(
    tmp_path: Path, shape: str
) -> None:
    scope = make_scope(tmp_path)
    make_folders(scope, CANONICAL, 0o755)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("keep")
    entry = scope / ".agents" / "skills" / "slugify"
    if shape == "link":
        os.symlink(outside, entry)
    else:
        entry.write_text("plain")
    jail = new_jail(scope)
    outcome = remove_skill_dir(
        jail,
        skills_root=CANONICAL,
        name="slugify",
        stored_target=jail.path(f"{CANONICAL}/slugify"),
        is_last_row=True,
    )
    assert outcome == "removed"
    assert not os.path.lexists(entry)
    assert (outside / "keep").read_text() == "keep"


@pytest.mark.parametrize("verb", ["chmod", "utime"])
def test_chmod_and_utime_of_a_fifo_are_refused_without_blocking(tmp_path: Path, verb: str) -> None:
    """R01: opening the leaf without O_NONBLOCK blocks forever on a FIFO."""
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(TMP_X)
    fifo = scope / ".yakiire" / "tmp" / "x" / "fifo"
    os.mkfifo(fifo, 0o600)
    before = os.lstat(fifo)
    with deadline(10), pytest.raises(InstallError) as info:
        if verb == "chmod":
            jail.chmod(f"{TMP_X}/fifo", 0o644)
        else:
            jail.utime(f"{TMP_X}/fifo", (1, 1))
    assert reason_of(info) == "not_regular_file"
    after = os.lstat(fifo)
    assert stat.S_ISFIFO(after.st_mode) and after.st_mode == before.st_mode
    assert after.st_mtime_ns == before.st_mtime_ns


def test_chmod_and_utime_still_work_on_a_plain_file_and_on_a_folder(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope)
    jail.mkdirs(TMP_X)
    jail.write_file(f"{TMP_X}/f", b"x")
    jail.chmod(f"{TMP_X}/f", 0o600)
    jail.utime(f"{TMP_X}/f", (5, 5))
    jail.chmod(TMP_X, 0o750)
    jail.utime(TMP_X, (7, 7))
    assert stat.S_IMODE((scope / ".yakiire" / "tmp" / "x" / "f").stat().st_mode) == 0o600
    assert (scope / ".yakiire" / "tmp" / "x" / "f").stat().st_mtime == 5
    assert stat.S_IMODE((scope / ".yakiire" / "tmp" / "x").stat().st_mode) == 0o750
    assert (scope / ".yakiire" / "tmp" / "x").stat().st_mtime == 7

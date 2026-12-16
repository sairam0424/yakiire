"""The write boundary as a whole: a full install run only writes under the temp tree, the jail
allow-list is exact, the stores never call a mutating `os` function themselves, and the install
lock serialises two descriptions of one file (and, in the slow test, two processes)."""

import ast
import os
import signal
import stat
import subprocess
import sys
import textwrap
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

import yakiire.install as install_package
from tests.install.skillstore.write_helpers import (
    CANONICAL,
    LINK_ROOT,
    make_scope,
    new_jail,
    staged,
)
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from yakiire.install.errors import InstallError
from yakiire.install.roots import scope_key
from yakiire.install.skillstore.exclude_block import write_exclude_block
from yakiire.install.skillstore.links import ensure_link
from yakiire.install.skillstore.locks import acquire_lock, try_lock
from yakiire.install.skillstore.swap import install_staged, sweep_leftovers

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

STORE = Path(install_package.__file__).parent
BANNED_ANYWHERE = {"rename", "renames", "move", "link", "hardlink_to", "copytree"}
MUTATORS = {"replace", "unlink", "rmdir", "mkdir", "makedirs", "symlink", "chmod", "rmtree"}
NO_DIRECT_WRITES = ("skillstore/swap.py", "skillstore/links.py", "skillstore/locks.py")
STORE_FILES = ("fsjail.py", "skillstore/exclude_block.py", *NO_DIRECT_WRITES)


@contextmanager
def deadline(seconds: int) -> Iterator[None]:
    def fire(signum: int, frame: object) -> None:
        raise TimeoutError("the lock open hung")

    previous = signal.signal(signal.SIGALRM, fire)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def calls_of(path: str) -> list[tuple[str, str]]:
    """(owner, attribute) of every `owner.attribute(...)` call in a store module."""
    tree = ast.parse((STORE / path).read_text())
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            owner = node.func.value
            found.append((owner.id if isinstance(owner, ast.Name) else "?", node.func.attr))
    return found


def test_a_full_install_run_only_writes_under_the_temp_tree(
    tmp_path: Path, write_audit: WriteAudit, world: TempWorld
) -> None:
    start = len(write_audit.writes())
    scope = make_scope(tmp_path)
    git = ["git", "-C", str(scope), "init", "-q"]
    subprocess.run(git, check=True, capture_output=True)  # noqa: S603
    jail = new_jail(scope, write_audit)
    lock = try_lock(jail)
    assert lock is not None
    skill = staged(jail, tmp_path / "w1")
    install_staged(jail, skill, skills_root=CANONICAL)
    ensure_link(jail, link_root=LINK_ROOT, canonical_root=CANONICAL, name="slugify")
    write_exclude_block(scope, ("slugify",), home=world.home, audit=write_audit)
    sweep_leftovers(jail, now=0.0)
    lock.release()
    recorded = write_audit.writes()[start:]
    assert len(recorded) >= 8
    assert all(path.is_relative_to(tmp_path.resolve()) for path in recorded)
    assert write_audit.outside() == ()


def test_a_project_skills_root_linked_to_the_user_skills_is_refused_naming_the_link(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path, "project")
    user_skills = tmp_path / "home" / ".agents" / "skills"
    user_skills.mkdir(parents=True)
    (scope / ".agents").mkdir()
    os.symlink(user_skills, scope / ".agents" / "skills")
    jail = new_jail(scope, write_audit)
    with pytest.raises(InstallError) as info:
        install_staged(jail, staged(jail, tmp_path / "w1"), skills_root=CANONICAL)
    assert info.value.code == "E_PATH_ESCAPE" and CANONICAL in str(info.value)
    assert list(user_skills.iterdir()) == []


def test_a_user_scope_skills_root_linked_into_the_home_is_refused(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    home = make_scope(tmp_path, "home")
    (home / ".ssh").mkdir()
    (home / ".claude").mkdir()
    os.symlink("../.ssh", home / ".claude" / "skills")
    with pytest.raises(InstallError) as info:
        new_jail(home, write_audit).write_file(f"{LINK_ROOT}/key", b"x")
    assert info.value.code == "E_PATH_ESCAPE" and LINK_ROOT in str(info.value)
    assert list((home / ".ssh").iterdir()) == []


def test_a_project_root_reached_through_a_symlinked_parent_gives_the_same_jail_and_key(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    real = tmp_path.resolve() / "real"
    (real / "repo").mkdir(parents=True)
    (real / "repo").chmod(0o755)
    os.symlink(real, tmp_path / "alias")
    via_link = new_jail(tmp_path / "alias" / "repo", write_audit)
    assert via_link.scope_root == real / "repo"
    assert scope_key(tmp_path / "alias" / "repo") == scope_key(real / "repo")
    via_link.mkdirs(".yakiire/tmp")
    assert (real / "repo" / ".yakiire" / "tmp").is_dir()


@pytest.mark.parametrize("path", STORE_FILES)
def test_the_store_modules_never_rename_move_link_or_copy_a_tree(path: str) -> None:
    assert not {attr for _, attr in calls_of(path)} & BANNED_ANYWHERE


@pytest.mark.parametrize("path", NO_DIRECT_WRITES)
def test_only_the_jail_and_the_exclude_writer_call_a_mutating_os_function(path: str) -> None:
    mutating = [(owner, attr) for owner, attr in calls_of(path) if attr in MUTATORS]
    assert [call for call in mutating if call[0] in {"os", "shutil"}] == []


def test_a_fifo_at_the_lock_path_is_a_typed_error_not_a_hang(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    jail.mkdirs(".yakiire")
    os.mkfifo(scope / ".yakiire" / "install.lock")
    with deadline(10), pytest.raises(InstallError) as info:
        try_lock(jail)
    assert info.value.code == "E_PATH_ESCAPE"


def test_a_symlink_at_the_lock_path_is_refused_and_its_target_untouched(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    jail.mkdirs(".yakiire")
    victim = tmp_path / "victim"
    victim.write_text("keep")
    os.symlink(victim, scope / ".yakiire" / "install.lock")
    with pytest.raises(InstallError) as info:
        try_lock(jail)
    assert info.value.code == "E_PATH_ESCAPE"
    assert victim.read_text() == "keep"


def test_two_descriptions_of_the_lock_file_contend_and_release_hands_it_over(
    tmp_path: Path, write_audit: WriteAudit
) -> None:
    scope = make_scope(tmp_path)
    jail = new_jail(scope, write_audit)
    first = try_lock(jail)
    assert first is not None
    info = os.stat(scope / ".yakiire" / "install.lock")
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
    assert try_lock(jail) is None
    with pytest.raises(InstallError) as busy:
        acquire_lock(jail, timeout_s=0.2, poll_s=0.01)
    assert busy.value.details["reason"] == "lock_busy"
    first.release()
    second = try_lock(jail)
    assert second is not None
    second.release()
    with acquire_lock(jail, timeout_s=1.0, poll_s=0.01):
        assert try_lock(jail) is None


CHILD = textwrap.dedent(
    """
    import sys
    from pathlib import Path
    from yakiire.install.fsjail import FsJail
    from yakiire.install.skillstore.locks import try_lock

    jail = FsJail(Path(sys.argv[1]), (".agents/skills", ".claude/skills"))
    lock = try_lock(jail)
    print("locked" if lock is not None else "busy", flush=True)
    sys.stdin.read()
    """
)


@pytest.mark.slow
def test_two_processes_serialise_on_the_install_lock(tmp_path: Path) -> None:
    scope = make_scope(tmp_path)
    command = [sys.executable, "-c", CHILD, str(scope)]
    child = subprocess.Popen(  # noqa: S603
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    )
    assert child.stdin is not None and child.stdout is not None
    try:
        assert child.stdout.readline().strip() == "locked"
        assert try_lock(new_jail(scope)) is None
    finally:
        child.stdin.close()
        child.wait(timeout=30)
        child.stdout.close()
    after = try_lock(new_jail(scope))
    assert after is not None
    after.release()

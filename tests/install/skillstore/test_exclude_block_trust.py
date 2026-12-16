"""Exclude block trust checks the first review left unpinned (fix round of installer step 7).

The link back of a linked worktree, the other secondary branches of the link-back check, the size
cap of the file, a foreign last line without a newline and the modes of the written file and of
a created `info` folder under every umask. Each test names the mutant it kills.
"""

import os
import shutil
import stat
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import pytest

from tests.install.skillstore.test_exclude_block import exclude_of, git, make_repo
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core import proc
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.exclude_block import BEGIN_MARKER, write_exclude_block

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = [
    pytest.mark.usefixtures("world", "write_audit"),
    pytest.mark.git,
    pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed"),
]

NAMES = ("slugify", "other")
TOP = ("rev-parse", "--show-toplevel")
COMMON = ("rev-parse", "--git-common-dir")
ONE_MIB = 1 << 20
LINE = b"foreign-pattern\n"


def lying(replies: Mapping[tuple[str, str], str]) -> Callable[..., proc.RunResult]:
    """Real git, except that the named sub-commands answer with the given text."""

    def run(
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout_s: float,
        max_output_bytes: int,
    ) -> proc.RunResult:
        key = (argv[1], argv[2]) if len(argv) > 2 else ("", "")
        if key in replies:
            return proc.RunResult(0, replies[key].encode(), b"")
        return proc.run(
            argv, cwd=cwd, env=env, timeout_s=timeout_s, max_output_bytes=max_output_bytes
        )

    return run


def reason_of(info: pytest.ExceptionInfo[InstallError]) -> str:
    assert info.value.code == "E_PATH_ESCAPE"
    return str(info.value.details.get("reason"))


def contents(*paths: Path) -> list[bytes | None]:
    return [path.read_bytes() if path.exists() else None for path in paths]


def separate_git_dir(base: Path) -> tuple[Path, Path]:
    """A work folder whose `.git` is a file pointing at a store folder (core.worktree set)."""
    work, store = base / "work", base / "store"
    work.mkdir()
    git(base, "init", "-q", f"--separate-git-dir={store}", str(work))
    git(base, "config", "--file", str(store / "config"), "core.worktree", str(work.resolve()))
    return work.resolve(), store.resolve()


@pytest.mark.parametrize(
    "how",
    [
        "gitdir_file_names_another_worktree",
        "commondir_names_another_repository",
        "git_reports_another_common_dir",
    ],
)
def test_a_linked_worktree_whose_link_back_does_not_verify_is_refused(
    tmp_path: Path, world: TempWorld, how: str
) -> None:
    """M48: with the link-back condition forced true the other repository's file is rewritten."""
    main = make_repo(tmp_path / "main")
    other = make_repo(tmp_path / "other")
    git(main, "worktree", "add", "-q", str(tmp_path / "wt"))
    worktree = (tmp_path / "wt").resolve()
    admin = main / ".git" / "worktrees" / "wt"
    run: Callable[..., proc.RunResult] = proc.run
    if how == "gitdir_file_names_another_worktree":
        (admin / "gitdir").write_text(f"{tmp_path / 'elsewhere' / '.git'}\n")
    elif how == "commondir_names_another_repository":
        (admin / "commondir").write_text(f"{other / '.git'}\n")
    else:
        run = lying({COMMON: str(other / ".git")})
    watched = (exclude_of(main / ".git"), exclude_of(other / ".git"))
    before = contents(*watched)
    with pytest.raises(InstallError) as info:
        write_exclude_block(worktree, NAMES, home=world.home, run=run)
    assert reason_of(info) == "foreign_git_dir"
    assert contents(*watched) == before


def test_a_git_folder_whose_common_dir_is_another_repository_is_refused(
    tmp_path: Path, world: TempWorld
) -> None:
    """M49: a `.git` folder is accepted only when it IS the common dir git reports."""
    repo = make_repo(tmp_path / "repo")
    other = make_repo(tmp_path / "other")
    watched = (exclude_of(repo / ".git"), exclude_of(other / ".git"))
    before = contents(*watched)
    with pytest.raises(InstallError) as info:
        write_exclude_block(repo, NAMES, home=world.home, run=lying({COMMON: str(other / ".git")}))
    assert reason_of(info) == "foreign_git_dir"
    assert contents(*watched) == before


def test_a_top_level_that_is_not_a_parent_of_the_scope_root_is_a_typed_refusal(
    tmp_path: Path, world: TempWorld
) -> None:
    """M55: without the containment check `relative_to` raises an untyped ValueError."""
    repo = make_repo(tmp_path / "repo")
    other = make_repo(tmp_path / "other")
    watched = (exclude_of(repo / ".git"), exclude_of(other / ".git"))
    before = contents(*watched)
    with pytest.raises(InstallError) as info:
        write_exclude_block(repo, NAMES, home=world.home, run=lying({TOP: str(other)}))
    assert reason_of(info) == "toplevel"
    assert contents(*watched) == before


def test_a_separate_git_dir_linked_back_by_core_worktree_gets_its_block(
    tmp_path: Path, world: TempWorld
) -> None:
    work, store = separate_git_dir(tmp_path)
    assert (work / ".git").is_file()
    result = write_exclude_block(work, NAMES, home=world.home)
    assert result.path == exclude_of(store)
    assert BEGIN_MARKER in exclude_of(store).read_text()


def test_a_git_file_target_that_is_not_the_common_dir_is_refused(
    tmp_path: Path, world: TempWorld
) -> None:
    """R12: the `core.worktree` branch is only for a gitfile target that IS the common dir."""
    work, store = separate_git_dir(tmp_path)
    other = make_repo(tmp_path / "other")
    watched = (exclude_of(store), exclude_of(other / ".git"))
    before = contents(*watched)
    with pytest.raises(InstallError) as info:
        write_exclude_block(work, NAMES, home=world.home, run=lying({COMMON: str(other / ".git")}))
    assert reason_of(info) == "foreign_git_dir"
    assert contents(*watched) == before


def test_a_core_worktree_that_points_elsewhere_is_refused(tmp_path: Path, world: TempWorld) -> None:
    work, store = separate_git_dir(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    git(tmp_path, "config", "--file", str(store / "config"), "core.worktree", str(elsewhere))
    before = contents(exclude_of(store))
    replies = {TOP: str(work), COMMON: str(store)}
    with pytest.raises(InstallError) as info:
        write_exclude_block(work, NAMES, home=world.home, run=lying(replies))
    assert reason_of(info) == "foreign_git_dir"
    assert contents(exclude_of(store)) == before


def test_an_exclude_file_over_the_cap_is_refused_and_left_byte_identical(
    tmp_path: Path, world: TempWorld
) -> None:
    """R09 and the truncation defect: a file over 1 MiB lost its tail lines when rewritten."""
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    data = (LINE * (ONE_MIB // len(LINE) + 1))[: ONE_MIB + 1]
    path.write_bytes(data)
    names_before = sorted(entry.name for entry in path.parent.iterdir())
    with pytest.raises(InstallError) as info:
        write_exclude_block(repo, NAMES, home=world.home)
    assert reason_of(info) == "exclude_too_large"
    assert path.read_bytes() == data
    assert sorted(entry.name for entry in path.parent.iterdir()) == names_before


def test_an_exclude_file_of_exactly_the_cap_is_read_whole_and_keeps_every_foreign_line(
    tmp_path: Path, world: TempWorld
) -> None:
    """R09 (cap 256 bytes), a cap compared with >= and a single short read all fail here."""
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    data = LINE * (ONE_MIB // len(LINE))
    assert len(data) == ONE_MIB
    path.write_bytes(data)
    result = write_exclude_block(repo, NAMES, home=world.home)
    written = path.read_bytes()
    assert result.action == "written"
    assert written.startswith(data) and written.count(LINE) == ONE_MIB // len(LINE)
    assert BEGIN_MARKER.encode() in written


@pytest.mark.parametrize("eol", ["\n", "\r\n"])
def test_a_foreign_last_line_without_a_newline_is_kept_whole_and_the_block_starts_on_a_new_line(
    tmp_path: Path, world: TempWorld, eol: str
) -> None:
    """R10: without the repair the user's last pattern is glued to the BEGIN marker."""
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    path.write_bytes(f"# mine{eol}build/".encode())
    first = write_exclude_block(repo, NAMES, home=world.home)
    written = path.read_bytes()
    assert first.action == "written"
    assert written.startswith(f"# mine{eol}build/{eol}{BEGIN_MARKER}{eol}".encode())
    assert write_exclude_block(repo, NAMES, home=world.home).action == "noop"
    assert path.read_bytes() == written
    assert write_exclude_block(repo, (), home=world.home).action == "removed"
    assert path.read_bytes() == f"# mine{eol}build/{eol}".encode()


def write_under_umask(mask: int, scope: Path, home: Path) -> Path:
    """Run the writer with the process umask set to `mask`; return the exclude file it wrote."""
    previous = os.umask(mask)
    try:
        result = write_exclude_block(scope, NAMES, home=home)
    finally:
        os.umask(previous)
    assert result.action == "written" and result.path is not None
    return result.path


def mode_of(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.mark.parametrize("had_file", [True, False], ids=["replaced", "created"])
@pytest.mark.parametrize("mask", [0o000, 0o002, 0o022, 0o077])
def test_the_exclude_file_is_never_wider_than_0644_whatever_the_umask(
    tmp_path: Path, world: TempWorld, mask: int, had_file: bool
) -> None:
    """R11: os.open masks the mode, so a widened FILE_MODE (0o666) shows only under a wide umask.

    The rewritten file replaces git's own, so a group- or world-writable result would let another
    local user hide untracked files from `git status`. The mode is 0o644 minus the umask bits.
    """
    repo = make_repo(tmp_path / "repo")
    exclude = exclude_of(repo / ".git")
    if not had_file:
        exclude.unlink()
    path = write_under_umask(mask, repo, world.home)
    assert path == exclude and BEGIN_MARKER in path.read_text()
    assert mode_of(path) == 0o644 & ~mask


@pytest.mark.parametrize("mask", [0o000, 0o002, 0o022, 0o077])
def test_a_missing_info_folder_is_created_no_wider_than_0755_whatever_the_umask(
    tmp_path: Path, world: TempWorld, mask: int
) -> None:
    """M60: `os.mkdir(info, 0o755)` is masked by the umask too; 0o777 shows only under umask 0."""
    repo = make_repo(tmp_path / "repo")
    info = repo / ".git" / "info"
    exclude_of(repo / ".git").unlink()
    info.rmdir()
    path = write_under_umask(mask, repo, world.home)
    assert path == info / "exclude" and BEGIN_MARKER in path.read_text()
    assert mode_of(info) == 0o755 & ~mask
    assert mode_of(path) == 0o644 & ~mask

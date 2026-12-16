"""The managed block of `.git/info/exclude` (spec 5.5 step 5) and where git says it lives.

The exclude file is `realpath(git rev-parse --git-common-dir)/info/exclude`, accepted only when
the repository really belongs to the scope root: a plain `.git` folder, or a worktree or submodule
whose link back to the scope root verifies (LENS-5). Git runs with an environment built from
scratch, so an exported GIT_DIR cannot redirect it. The block is idempotent, keeps foreign lines
and CRLF endings, and a tracked `.gitignore` is never touched.
"""

import os
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from tests.install.skillstore.write_helpers import Recorder
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core import proc
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.exclude_block import (
    BEGIN_MARKER,
    END_MARKER,
    block_entries,
    write_exclude_block,
)

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = [
    pytest.mark.usefixtures("world", "write_audit"),
    pytest.mark.git,
    pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed"),
]

NAMES = ("slugify", "other")


def git(cwd: Path, *args: str) -> None:
    command = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
    command += ["-c", "protocol.file.allow=always", *args]
    subprocess.run(command, cwd=cwd, check=True, capture_output=True, text=True)  # noqa: S603


def make_repo(path: Path) -> Path:
    path.mkdir(parents=True)
    git(path, "init", "-q")
    git(path, "commit", "-q", "--allow-empty", "-m", "init")
    return path.resolve()


def exclude_of(git_dir: Path) -> Path:
    return git_dir / "info" / "exclude"


def test_the_entries_list_the_folders_the_link_and_the_one_tmp_entry() -> None:
    assert block_entries(NAMES) == (
        "/.agents/skills/other/",
        "/.agents/skills/slugify/",
        "/.claude/skills/other",
        "/.claude/skills/slugify",
        "/.yakiire/tmp/",
    )
    assert block_entries(("x",), prefix="pkg/sub") == (
        "/pkg/sub/.agents/skills/x/",
        "/pkg/sub/.claude/skills/x",
        "/pkg/sub/.yakiire/tmp/",
    )


def test_a_normal_repository_gets_the_block_in_its_own_git_folder(
    tmp_path: Path, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    result = write_exclude_block(repo, NAMES, home=world.home)
    assert result.action == "written"
    assert result.path == exclude_of(repo / ".git")
    text = result.path.read_text()
    assert BEGIN_MARKER in text and END_MARKER in text
    assert all(entry in text.splitlines() for entry in block_entries(NAMES))


def test_a_linked_worktree_writes_to_the_main_repository_exclude_file(
    tmp_path: Path, world: TempWorld
) -> None:
    main = make_repo(tmp_path / "main")
    git(main, "worktree", "add", "-q", str(tmp_path / "wt"))
    worktree = (tmp_path / "wt").resolve()
    assert (worktree / ".git").is_file()
    result = write_exclude_block(worktree, NAMES, home=world.home)
    assert result.path == exclude_of(main / ".git")
    assert BEGIN_MARKER in result.path.read_text()


def test_a_submodule_writes_to_its_own_module_folder(tmp_path: Path, world: TempWorld) -> None:
    sub = make_repo(tmp_path / "sub")
    main = make_repo(tmp_path / "main")
    git(main, "submodule", "add", "-q", str(sub), "subm")
    result = write_exclude_block(main / "subm", NAMES, home=world.home)
    assert result.path == exclude_of(main / ".git" / "modules" / "subm")
    assert BEGIN_MARKER in result.path.read_text()


def test_a_directory_layer_prefixes_every_entry_with_its_repository_relative_root(
    tmp_path: Path, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    (repo / "pkg").mkdir()
    result = write_exclude_block(repo / "pkg", ("slugify",), home=world.home)
    assert result.entries == block_entries(("slugify",), prefix="pkg")
    assert result.path is not None
    assert "/pkg/.agents/skills/slugify/" in result.path.read_text().splitlines()


def test_the_block_is_idempotent_keeps_foreign_lines_and_crlf_and_can_be_removed(
    tmp_path: Path, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    path = exclude_of(repo / ".git")
    foreign = b"# mine\r\nbuild/\r\n"
    path.write_bytes(foreign)
    first = write_exclude_block(repo, NAMES, home=world.home)
    written = path.read_bytes()
    assert first.action == "written" and written.startswith(foreign)
    assert b"\n" not in written.replace(b"\r\n", b"")
    assert write_exclude_block(repo, NAMES, home=world.home).action == "noop"
    assert path.read_bytes() == written
    assert write_exclude_block(repo, (), home=world.home).action == "removed"
    assert path.read_bytes() == foreign


def test_a_tracked_gitignore_is_never_touched(tmp_path: Path, world: TempWorld) -> None:
    repo = make_repo(tmp_path / "repo")
    (repo / ".gitignore").write_text("node_modules/\n")
    git(repo, "add", ".gitignore")
    stat_before = os.stat(repo / ".gitignore")
    write_exclude_block(repo, NAMES, home=world.home)
    stat_after = os.stat(repo / ".gitignore")
    assert (stat_before.st_mtime_ns, stat_before.st_size) == (
        stat_after.st_mtime_ns,
        stat_after.st_size,
    )
    assert (repo / ".gitignore").read_text() == "node_modules/\n"


def test_a_gitfile_that_points_at_an_unrelated_repository_is_refused(
    tmp_path: Path, world: TempWorld
) -> None:
    victim = make_repo(tmp_path / "victim")
    evil = tmp_path / "evil"
    evil.mkdir()
    (evil / ".git").write_text(f"gitdir: {victim / '.git'}\n")
    before = exclude_of(victim / ".git").read_bytes()
    with pytest.raises(InstallError) as info:
        write_exclude_block(evil.resolve(), NAMES, home=world.home)
    assert info.value.code == "E_PATH_ESCAPE"
    assert exclude_of(victim / ".git").read_bytes() == before


def test_an_exported_git_dir_cannot_redirect_the_write_and_git_gets_a_clean_environment(
    tmp_path: Path, world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = make_repo(tmp_path / "repo")
    decoy = make_repo(tmp_path / "decoy")
    decoy_before = exclude_of(decoy / ".git").read_bytes()
    monkeypatch.setenv("GIT_DIR", str(decoy / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(decoy))
    seen: list[tuple[Mapping[str, str], float]] = []

    def run(
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout_s: float,
        max_output_bytes: int,
    ) -> proc.RunResult:
        seen.append((env, timeout_s))
        return proc.run(
            argv, cwd=cwd, env=env, timeout_s=timeout_s, max_output_bytes=max_output_bytes
        )

    result = write_exclude_block(repo, NAMES, home=world.home, run=run)
    assert result.path == exclude_of(repo / ".git")
    assert exclude_of(decoy / ".git").read_bytes() == decoy_before
    assert seen
    for env, timeout in seen:
        assert not [name for name in env if name.startswith("GIT_") and name not in PINNED]
        assert env["GIT_OPTIONAL_LOCKS"] == "0"
        assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_CONFIG_GLOBAL"] == os.devnull
        assert env["HOME"] == str(world.home)
        assert timeout == 120.0


PINNED = {"GIT_OPTIONAL_LOCKS", "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_TERMINAL_PROMPT"}


def test_an_exclude_file_that_is_a_link_is_refused_and_its_target_untouched(
    tmp_path: Path, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("not ours\n")
    path = exclude_of(repo / ".git")
    path.unlink()
    os.symlink(elsewhere, path)
    with pytest.raises(InstallError) as info:
        write_exclude_block(repo, NAMES, home=world.home)
    assert info.value.code == "E_PATH_ESCAPE"
    assert elsewhere.read_text() == "not ours\n"


def test_a_folder_outside_any_repository_is_skipped_and_the_write_is_reported(
    tmp_path: Path, world: TempWorld
) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    assert write_exclude_block(plain.resolve(), NAMES, home=world.home).action == "skipped"
    repo = make_repo(tmp_path / "repo")
    sink = Recorder()
    result = write_exclude_block(repo, NAMES, home=world.home, audit=sink)
    assert sink.writes == [result.path]

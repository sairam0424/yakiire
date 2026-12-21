"""W5-U1a: R-1 proved against the real `core.proc`.

R-1: the exclude block asks git three things (`rev-parse --show-toplevel`, `rev-parse --git-dir`
and `--git-dir=<d> rev-parse --show-toplevel`). Every other test of the block hands it a fake
runner, so a form outside `ARGUMENT_RULES` would pass there and end in `E_AGENT_CMD_FAILED` (a
`ProcRefused` wrapped by the block) in real use. These tests call the public entry with its
default runner, `proc.run`, on throwaway repositories created through `proc.run` as well.

The two slow ledger pins that this file first carried (D-9, R-8) moved to
`tests/supplychain/test_w5_ledger_scale_slow.py` and
`tests/supplychain/test_w5_ledger_verify_concurrent_slow.py` (unit W5-U1b).
"""

import inspect
import os
from pathlib import Path
from typing import Final

import pytest

from yakiire.core import proc
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.exclude_block import (
    BEGIN_MARKER,
    END_MARKER,
    ExcludeResult,
    block_entries,
    write_exclude_block,
)

NAMES: Final = ("slugify", "other")
GIT_TIMEOUT_S: Final = 60.0
GIT_MAX_OUTPUT: Final = 1 << 20
AGENT_CMD_FAILED: Final = "E_AGENT_CMD_FAILED"


# --- R-1: the block through the real proc.run -----------------------------------------------------


def git_env(home: Path) -> dict[str, str]:
    env = proc.pick_env(("PATH",))
    env.update(
        {
            "HOME": str(home),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


def run_git(cwd: Path, home: Path, *args: str) -> proc.RunResult:
    return proc.run(
        ["git", *args],
        cwd=cwd,
        env=git_env(home),
        timeout_s=GIT_TIMEOUT_S,
        max_output_bytes=GIT_MAX_OUTPUT,
    )


def init_repo(path: Path, home: Path) -> Path:
    result = run_git(path.parent, home, "init", "--quiet", "--", str(path))
    assert result.returncode == 0, result.stderr
    return path.resolve()


def new_home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    return home.resolve()


def assert_block(result: ExcludeResult, prefix: str) -> None:
    entries = block_entries(NAMES, prefix=prefix)
    assert result.action == "written"
    assert result.entries == entries
    assert result.path is not None
    lines = result.path.read_text().splitlines()
    assert lines[lines.index(BEGIN_MARKER) + 1 : lines.index(END_MARKER)] == list(entries)


def refusal_of(info: pytest.ExceptionInfo[InstallError]) -> tuple[str, object]:
    return info.value.code, info.value.details.get("reason")


def move_git_dir(repo: Path, target: Path) -> Path:
    """Turn `repo/.git` into a gitfile that points at `target`, the folder it was moved to."""
    os.rename(repo / ".git", target)
    (repo / ".git").write_text(f"gitdir: {target}\n")
    return target.resolve()


@pytest.mark.git
def test_the_default_runner_is_the_real_proc_run() -> None:
    assert inspect.signature(write_exclude_block).parameters["run"].default is proc.run


@pytest.mark.git
def test_the_block_is_written_for_a_repository_root_through_the_real_proc(
    tmp_path: Path,
) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    result = write_exclude_block(repo, NAMES, home=home)
    assert result.path == repo / ".git" / "info" / "exclude"
    assert_block(result, "")


@pytest.mark.git
def test_the_block_is_written_for_a_sub_folder_scope_root_through_the_real_proc(
    tmp_path: Path,
) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    scope = repo / "packages" / "app"
    scope.mkdir(parents=True)
    result = write_exclude_block(scope, NAMES, home=home)
    assert result.path == repo / ".git" / "info" / "exclude"
    assert_block(result, "packages/app")


@pytest.mark.git
def test_a_folder_outside_any_repository_is_skipped_through_the_real_proc(
    tmp_path: Path,
) -> None:
    home = new_home(tmp_path)
    plain = tmp_path / "plain"
    plain.mkdir()
    result = write_exclude_block(plain.resolve(), NAMES, home=home)
    assert (result.action, result.path, result.entries) == ("skipped", None, ())


@pytest.mark.git
def test_a_moved_git_dir_with_a_core_worktree_takes_the_git_dir_branch_without_a_proc_error(
    tmp_path: Path,
) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    moved = move_git_dir(repo, tmp_path / "moved-git-dir")
    with (moved / "config").open("a", encoding="utf-8") as config:
        config.write(f"[core]\n\tworktree = {repo}\n")
    result = write_exclude_block(repo, NAMES, home=home)
    assert result.path == moved / "info" / "exclude"
    assert_block(result, "")


@pytest.mark.git
def test_a_moved_git_dir_without_a_core_worktree_is_refused_as_foreign_never_as_a_failed_command(
    tmp_path: Path,
) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    moved = move_git_dir(repo, tmp_path / "moved-git-dir")
    with pytest.raises(InstallError) as info:
        write_exclude_block(repo, NAMES, home=home)
    assert info.value.code != AGENT_CMD_FAILED
    assert refusal_of(info) == ("E_PATH_ESCAPE", "foreign_git_dir")
    assert BEGIN_MARKER not in (moved / "info" / "exclude").read_text()


@pytest.mark.git
def test_the_three_forms_the_block_uses_are_accepted_by_the_real_proc(tmp_path: Path) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    toplevel = run_git(repo, home, "rev-parse", "--show-toplevel")
    git_dir = run_git(repo, home, "rev-parse", "--git-dir")
    git_dir_form = f"--git-dir={repo / '.git'}"
    from_git_dir = run_git(repo / ".git", home, git_dir_form, "rev-parse", "--show-toplevel")
    assert toplevel.returncode == 0
    assert os.path.realpath(toplevel.stdout.decode().strip()) == str(repo)
    assert (git_dir.returncode, git_dir.stdout.decode().strip()) == (0, ".git")
    assert isinstance(from_git_dir.returncode, int)


@pytest.mark.git
@pytest.mark.parametrize(
    "argv",
    [
        ["git", "rev-parse", "--git-common-dir"],
        ["git", "config", "--file", "x", "core.worktree"],
    ],
    ids=["git-common-dir", "config-file-core-worktree"],
)
def test_the_git_forms_the_old_code_used_stay_refused_by_the_real_proc(
    tmp_path: Path, argv: list[str]
) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    with pytest.raises(proc.ProcRefused):
        proc.run(
            argv,
            cwd=repo,
            env=git_env(home),
            timeout_s=GIT_TIMEOUT_S,
            max_output_bytes=GIT_MAX_OUTPUT,
        )

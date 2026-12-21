"""R-11 part 1: the exclude block reports the exit class of git and lstats the info folder.

Before this fix every non-zero git exit meant "not a repository": a repository git refuses for
dubious ownership, a missing git (127) and a usage error (129) all ended in a silent `skipped`,
and a symlinked `info/` folder was followed. Only the `--show-toplevel` call is classified now,
and only an exit of 128 with a known sentence is a skip. The fake runners here are the module's
own injected `Runner` seam: they answer in place of git, the code under test is real. Each test
names the mutant it kills.
"""

import os
import shutil
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

import pytest

from tests.install.skillstore.test_exclude_block import exclude_of, git, make_repo
from tests.install.skillstore.test_exclude_block_trust import separate_git_dir
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from yakiire.core import proc
from yakiire.install import exitmap
from yakiire.install.errors import InstallError
from yakiire.install.plan_model import PlanWarning
from yakiire.install.skillstore import exclude_block
from yakiire.install.skillstore.exclude_block import BEGIN_MARKER, write_exclude_block

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = [
    pytest.mark.usefixtures("world", "write_audit"),
    pytest.mark.git,
    pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed"),
]

NAMES = ("slugify", "other")
GIT_DIR_OPTION = "--git-dir="
DUBIOUS = (
    "fatal: detected dubious ownership in repository at '/work/repo'\n"
    "To add an exception for this directory, call:\n\n"
    "\tgit config --global --add safe.directory /work/repo\n"
)
NOT_A_REPO = "fatal: not a git repository (or any of the parent directories): .git\n"
DECOY_TEXT = b"decoy-pattern\n"
Run = Callable[..., proc.RunResult]


def answering(returncode: int, stderr: str, calls: list[tuple[str, ...]] | None = None) -> Run:
    """A runner that answers every git call with `returncode` and `stderr`, nothing on stdout."""

    def run(
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout_s: float,
        max_output_bytes: int,
    ) -> proc.RunResult:
        if calls is not None:
            calls.append(tuple(argv))
        return proc.RunResult(returncode, b"", stderr.encode())

    return run


def failing_when(matches: Callable[[Sequence[str]], bool], stderr: str) -> Run:
    """Real git, except that the calls `matches` selects exit 128 with `stderr`."""

    def run(
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout_s: float,
        max_output_bytes: int,
    ) -> proc.RunResult:
        if matches(argv):
            return proc.RunResult(128, b"", stderr.encode())
        return proc.run(
            argv, cwd=cwd, env=env, timeout_s=timeout_s, max_output_bytes=max_output_bytes
        )

    return run


def reason_of(info: pytest.ExceptionInfo[InstallError]) -> str:
    assert info.value.code == "E_PATH_ESCAPE"
    return str(info.value.details.get("reason"))


def snapshot(*folders: Path) -> list[tuple[str, bytes]]:
    """Every file under the folders with its bytes, in a stable order."""
    seen: list[tuple[str, bytes]] = []
    for folder in folders:
        for current, _, files in os.walk(folder):
            seen += [(str(Path(current, name)), Path(current, name).read_bytes()) for name in files]
    return sorted(seen)


@pytest.mark.parametrize(
    "message",
    [
        DUBIOUS,
        DUBIOUS.upper(),
        "fatal: detected Dubious Ownership in repository at '/work/repo'\n",
        "hint: git config --global --add Safe.Directory /work/repo\n",
    ],
    ids=["real_text", "upper_case", "mixed_case", "safe_directory_only"],
)
def test_a_repository_git_refuses_for_ownership_is_skipped_with_a_warning_and_nothing_is_written(
    tmp_path: Path, world: TempWorld, message: str
) -> None:
    """Kills: every non-zero exit is 'not a repo' (no warning); a case-sensitive match."""
    repo = make_repo(tmp_path / "repo")
    before = snapshot(repo / ".git")
    calls: list[tuple[str, ...]] = []
    result = write_exclude_block(repo, NAMES, home=world.home, run=answering(128, message, calls))
    assert (result.action, result.path, result.entries) == ("skipped_unsafe_repo", None, ())
    assert snapshot(repo / ".git") == before
    assert len(calls) == 1
    warning = exclude_block.exclude_warning(result)
    assert isinstance(warning, PlanWarning)
    assert (warning.code, warning.agent, warning.item) == (
        "W_GIT_UNSAFE_REPO",
        None,
        "exclude block",
    )
    assert warning.subject
    assert warning.code in exitmap.WARNING_CODES


def test_a_folder_that_is_not_a_repository_is_skipped_without_a_warning(
    tmp_path: Path, world: TempWorld
) -> None:
    """Kills: W_GIT_UNSAFE_REPO also for 'not a git repository'."""
    plain = tmp_path / "plain"
    plain.mkdir()
    calls: list[tuple[str, ...]] = []
    scripted = write_exclude_block(
        plain.resolve(), NAMES, home=world.home, run=answering(128, NOT_A_REPO, calls)
    )
    assert (scripted.action, scripted.path, scripted.entries) == ("skipped", None, ())
    assert len(calls) == 1
    assert exclude_block.exclude_warning(scripted) is None
    real_git = write_exclude_block(plain.resolve(), NAMES, home=world.home)
    assert real_git.action == "skipped"
    assert exclude_block.exclude_warning(real_git) is None


@pytest.mark.parametrize(
    ("returncode", "stderr"),
    [
        (127, "git: command not found\n"),
        (129, "usage: git rev-parse [<options>]\n"),
        (1, ""),
        (128, ""),
        (128, "fatal: unable to read config file '/work/.git/config'\n"),
        (1, NOT_A_REPO),
        (2, DUBIOUS),
    ],
    ids=["127", "129", "1_silent", "128_silent", "128_other_text", "1_not_a_repo", "2_dubious"],
)
def test_any_other_failure_of_git_raises_with_the_return_code(
    tmp_path: Path, world: TempWorld, returncode: int, stderr: str
) -> None:
    """Kills: every non-zero exit is 'not a repo' (the silent skip this fix removes)."""
    repo = make_repo(tmp_path / "repo")
    before = snapshot(repo / ".git")
    with pytest.raises(InstallError) as info:
        write_exclude_block(repo, NAMES, home=world.home, run=answering(returncode, stderr))
    assert info.value.code == "E_AGENT_CMD_FAILED"
    assert info.value.details.get("program") == "git"
    assert info.value.details.get("returncode") == returncode
    assert snapshot(repo / ".git") == before


def test_the_git_dir_call_keeps_its_no_common_dir_refusal(tmp_path: Path, world: TempWorld) -> None:
    """Only the show-toplevel call is classified: a failing git-dir call is still a refusal."""
    repo = make_repo(tmp_path / "repo")
    before = snapshot(repo / ".git")
    run = failing_when(lambda argv: "--git-dir" in argv, NOT_A_REPO)
    with pytest.raises(InstallError) as info:
        write_exclude_block(repo, NAMES, home=world.home, run=run)
    assert reason_of(info) == "no_common_dir"
    assert snapshot(repo / ".git") == before


def test_the_link_back_call_keeps_its_none_handling(tmp_path: Path, world: TempWorld) -> None:
    """A failing link-back question is still 'not linked back', never a skip or a command error."""
    work, store = separate_git_dir(tmp_path)
    before = snapshot(store)
    run = failing_when(lambda argv: argv[1].startswith(GIT_DIR_OPTION), DUBIOUS)
    with pytest.raises(InstallError) as info:
        write_exclude_block(work, NAMES, home=world.home, run=run)
    assert reason_of(info) == "foreign_git_dir"
    assert snapshot(store) == before


def decoy_folder(base: Path) -> Path:
    decoy = base / "decoy"
    decoy.mkdir()
    (decoy / "exclude").write_bytes(DECOY_TEXT)
    return decoy


def replace_info(repo: Path, how: str, base: Path) -> Path:
    """Swap `.git/info` for a link to a decoy folder, a dangling link or a plain file."""
    info = repo / ".git" / "info"
    shutil.rmtree(info)
    decoy = decoy_folder(base)
    if how == "link_to_folder":
        os.symlink(decoy, info)
    elif how == "dangling_link":
        os.symlink(base / "nowhere", info)
    else:
        info.write_bytes(b"not a folder\n")
    return decoy


@pytest.mark.parametrize("how", ["link_to_folder", "dangling_link", "plain_file"])
@pytest.mark.parametrize("names", [NAMES, ()], ids=["write", "remove"])
def test_an_info_folder_that_is_a_link_or_not_a_folder_is_refused_and_the_decoy_untouched(
    tmp_path: Path, world: TempWorld, how: str, names: tuple[str, ...]
) -> None:
    """Kills: skip the info-folder lstat (the link is followed and the decoy changes)."""
    repo = make_repo(tmp_path / "repo")
    decoy = replace_info(repo, how, tmp_path)
    before = snapshot(decoy)
    with pytest.raises(InstallError) as info:
        write_exclude_block(repo, names, home=world.home)
    assert reason_of(info) == "info_not_a_folder"
    assert snapshot(decoy) == before
    assert (decoy / "exclude").read_bytes() == DECOY_TEXT
    assert not [entry for entry in decoy.iterdir() if entry.name != "exclude"]


def test_a_missing_info_folder_is_still_created_and_gets_the_block(
    tmp_path: Path, world: TempWorld
) -> None:
    repo = make_repo(tmp_path / "repo")
    shutil.rmtree(repo / ".git" / "info")
    result = write_exclude_block(repo, NAMES, home=world.home)
    assert result.action == "written"
    assert result.path == exclude_of(repo / ".git")
    assert (repo / ".git" / "info").is_dir() and not (repo / ".git" / "info").is_symlink()
    assert BEGIN_MARKER in result.path.read_text()


def plain_repo(base: Path) -> tuple[Path, Path]:
    repo = make_repo(base / "repo")
    return repo, repo / ".git"


def linked_worktree(base: Path) -> tuple[Path, Path]:
    main = make_repo(base / "main")
    git(main, "worktree", "add", "-q", str(base / "wt"))
    return (base / "wt").resolve(), main / ".git"


def submodule(base: Path) -> tuple[Path, Path]:
    inner = make_repo(base / "sub")
    main = make_repo(base / "main")
    git(main, "submodule", "add", "-q", str(inner), "subm")
    return main / "subm", main / ".git" / "modules" / "subm"


@pytest.mark.parametrize(
    "build", [plain_repo, linked_worktree, submodule], ids=["plain", "linked_worktree", "submodule"]
)
def test_a_plain_repository_a_linked_worktree_and_a_submodule_still_get_their_block(
    tmp_path: Path, world: TempWorld, build: Callable[[Path], tuple[Path, Path]]
) -> None:
    """Kills: a classification that turns a healthy repository into a skip or an error."""
    scope, git_dir = build(tmp_path)
    result = write_exclude_block(scope, NAMES, home=world.home)
    assert result.action == "written"
    assert result.path == exclude_of(git_dir)
    assert BEGIN_MARKER in result.path.read_text()
    assert exclude_block.exclude_warning(result) is None

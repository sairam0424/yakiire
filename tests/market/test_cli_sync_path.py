"""`market sync --path` reads a repository it does not trust without running git inside it.

git runs the programs a repository's configuration names when, in a partial clone, it has to fetch
an object it does not have. So the command never runs git there: it reads the release ref as a file
and lets a bare repository of its own borrow the objects. Each test plants a marker program in the
configuration and checks that it never started.

Mutation check: run `git rev-parse` in the given folder again and the tests that lose an object
turn red. A repository that has all its objects fetches nothing, however it is read.
"""

import os
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner, Result

from tests.market.support import fixtures, gitrepo, m3world, prworld, releaserig
from yakiire.market.remote_port import RELEASE_REF
from yakiire.marketcli import cmd_store, ports
from yakiire.marketcli.app import market_app

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 23, 9, 0, 0, tzinfo=UTC)
CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setattr(ports, "_now", lambda: NOW)


def _checkout(tmp_path: Path) -> tuple[Path, str]:
    """A checkout whose release branch holds one release, and the id of the release commit."""
    rig = releaserig.make_rig(tmp_path / "rig", 1)
    plugin = m3world.make_plugin("data-analyst", version="1.0.0")
    index = m3world.make_index(plugins=[plugin], source_commit=rig.mains[0])
    release = rig.foreign_release(rig.mains[0], index, None)
    gitrepo.write_ref(rig.repo, RELEASE_REF, release)
    folder = tmp_path / "checkout"
    folder.mkdir()
    rig.repo.git_dir.rename(folder / ".git")
    return folder, release


def _sync(tmp_path: Path, folder: Path, *extra: str) -> Result:
    home = str(tmp_path / "state")
    return CliRunner().invoke(market_app, ["sync", "--path", str(folder), "--home", home, *extra])


def _poison(git_dir: Path, marker: Path) -> None:
    """Make `git_dir` a partial clone whose lazy fetch would run `touch marker`."""
    with open(git_dir / "config", "a", encoding="utf-8") as stream:
        stream.write(
            f"[core]\n\trepositoryformatversion = 1\n\tsshCommand = touch {marker} #\n"
            "[extensions]\n\tpartialClone = evil\n"
            '[remote "evil"]\n\turl = ssh://host.invalid/repo\n\tpromisor = true\n'
        )


def _lose_an_object(git_dir: Path, release: str) -> None:
    """Remove the release commit itself, so that reading it needs a fetch."""
    (git_dir / "objects" / release[:2] / release[2:]).unlink()


def test_a_full_partial_clone_is_synced_and_starts_nothing(tmp_path: Path) -> None:
    folder, _ = _checkout(tmp_path)
    marker = tmp_path / "marker"
    _poison(folder / ".git", marker)

    result = _sync(tmp_path, folder)

    assert result.exit_code == 0, result.output
    assert "synced release" in result.stdout
    assert not marker.exists()


def test_a_missing_object_is_refused_and_is_never_fetched(tmp_path: Path) -> None:
    folder, release = _checkout(tmp_path)
    marker = tmp_path / "marker"
    _poison(folder / ".git", marker)
    _lose_an_object(folder / ".git", release)

    result = _sync(tmp_path, folder)

    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")
    assert not marker.exists()


@pytest.mark.parametrize("ending", [" \n", "\t\n", " \r\n"], ids=["space", "tab", "space-crlf"])
def test_a_git_file_git_reads_differently_starts_nothing(tmp_path: Path, ending: str) -> None:
    """git keeps a trailing space of `gitdir:`; a reader that trims it looks somewhere else."""
    folder, release = _checkout(tmp_path)
    marker = tmp_path / "marker"
    clean = tmp_path / "other"
    shutil.copytree(folder / ".git", clean)
    hostile = tmp_path / f"other{ending[0]}"
    (folder / ".git").rename(hostile)
    _poison(hostile, marker)
    _lose_an_object(hostile, release)
    (folder / ".git").write_bytes(f"gitdir: {clean}{ending}".encode())

    _sync(tmp_path, folder)

    assert not marker.exists()


@pytest.mark.parametrize(
    "ref", [None, "refs/heads/release", "release", "heads/release", "oid"], ids=str
)
def test_the_release_is_found_however_the_ref_is_named(tmp_path: Path, ref: str | None) -> None:
    folder, release = _checkout(tmp_path)
    extra = () if ref is None else ("--ref", release if ref == "oid" else ref)

    result = _sync(tmp_path, folder, *extra)

    assert result.exit_code == 0, result.output
    assert "synced release" in result.stdout


def test_a_packed_ref_and_a_symbolic_head_are_read(tmp_path: Path) -> None:
    folder, release = _checkout(tmp_path)
    git_dir = folder / ".git"
    (git_dir / RELEASE_REF).unlink()
    (git_dir / "packed-refs").write_text(
        f"# pack-refs with: peeled fully-peeled sorted\n{release} {RELEASE_REF}\n", encoding="ascii"
    )
    (git_dir / "HEAD").write_text(f"ref: {RELEASE_REF}\n", encoding="ascii")

    result = _sync(tmp_path, folder, "--ref", "HEAD")

    assert result.exit_code == 0, result.output
    assert "synced release" in result.stdout


def test_a_linked_worktree_and_a_bare_repository_are_read(tmp_path: Path) -> None:
    folder, _ = _checkout(tmp_path)
    bare = tmp_path / "bare.git"
    (folder / ".git").rename(bare)
    worktree = bare / "worktrees" / "w"
    worktree.mkdir(parents=True)
    (worktree / "commondir").write_text("../..\n", encoding="utf-8")
    (worktree / "HEAD").write_text(f"ref: {RELEASE_REF}\n", encoding="ascii")
    (folder / ".git").write_text(f"gitdir: {worktree}\n", encoding="utf-8")

    linked = _sync(tmp_path, folder, "--ref", "HEAD")
    direct = _sync(tmp_path, bare)

    assert linked.exit_code == 0, linked.output
    assert direct.exit_code == 0, direct.output
    assert direct.stdout == "nothing to sync\n"


def test_a_ref_that_points_to_itself_is_refused(tmp_path: Path) -> None:
    folder, _ = _checkout(tmp_path)
    (folder / ".git" / RELEASE_REF).write_text(f"ref: {RELEASE_REF}\n", encoding="ascii")

    result = _sync(tmp_path, folder)

    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")
    assert not (tmp_path / "state").exists()


def test_a_fifo_in_place_of_a_ref_does_not_hang(tmp_path: Path) -> None:
    folder, _ = _checkout(tmp_path)
    (folder / ".git" / RELEASE_REF).unlink()
    os.mkfifo(folder / ".git" / RELEASE_REF)

    result = _sync(tmp_path, folder)

    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")


def test_a_folder_of_tags_named_like_the_branch_is_passed_over(tmp_path: Path) -> None:
    """A tag `release/v1` makes `refs/tags/release` a folder; git goes on to the branch."""
    folder, release = _checkout(tmp_path)
    tags = folder / ".git" / "refs" / "tags" / "release"
    tags.mkdir(parents=True)
    (tags / "v1").write_text(f"{release}\n", encoding="ascii")

    result = _sync(tmp_path, folder, "--ref", "release")

    assert result.exit_code == 0, result.output
    assert "synced release" in result.stdout


def test_a_nul_byte_in_a_folder_pointer_is_a_refusal(tmp_path: Path) -> None:
    folder, release = _checkout(tmp_path)
    (folder / ".git" / "commondir").write_bytes(b"x\0\n")

    result = _sync(tmp_path, folder, "--ref", release)

    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")


def test_a_folder_that_cannot_be_searched_is_a_refusal(tmp_path: Path) -> None:
    # longer than a file name may be: asking about it is an error for every user, root included
    result = _sync(tmp_path, tmp_path / ("n" * 300))

    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")


def _reftable_checkout(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """A checkout of the release branch that keeps its refs as a reftable, and its environment."""
    rig_folder, _ = _checkout(tmp_path)
    home = tmp_path / "git-home"
    home.mkdir()
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1"}
    folder = tmp_path / "reftable"
    made = subprocess.run(
        [
            "git",
            "clone",
            "-q",
            "--ref-format=reftable",
            "--branch",
            "release",
            str(rig_folder / ".git"),
            str(folder),
        ],
        env=env,
        capture_output=True,
        check=False,
    )
    assert made.returncode == 0, "the reftable tests need git 2.45 or newer"
    return folder, env


@pytest.mark.parametrize("ref", [None, "release", "HEAD"], ids=str)
def test_a_reftable_repository_is_synced_and_starts_nothing(
    tmp_path: Path, ref: str | None
) -> None:
    folder, _ = _reftable_checkout(tmp_path)
    marker = tmp_path / "marker"
    _poison(folder / ".git", marker)

    result = _sync(tmp_path, folder, *(() if ref is None else ("--ref", ref)))

    assert result.exit_code == 0, result.output
    assert "synced release" in result.stdout
    assert not marker.exists()


def test_a_linked_reftable_worktree_is_synced_by_branch_and_refused_by_head(
    tmp_path: Path,
) -> None:
    folder, env = _reftable_checkout(tmp_path)
    linked = tmp_path / "linked"
    subprocess.run(
        ["git", "-C", str(folder), "worktree", "add", "-q", "-b", "side", str(linked)],
        env=env,
        capture_output=True,
        check=True,
    )

    by_head = _sync(tmp_path, linked, "--ref", "HEAD")
    by_branch = _sync(tmp_path, linked)

    assert by_head.exit_code == 2, by_head.output
    assert "linked worktree" in by_head.stderr
    assert by_branch.exit_code == 0, by_branch.output
    assert "synced release" in by_branch.stdout


@pytest.mark.parametrize("default", ["defaultObjectFormat = sha256", "defaultRefFormat = reftable"])
def test_a_default_format_of_the_user_does_not_break_the_sync(tmp_path: Path, default: str) -> None:
    """The object format case needs our own configuration; the ref format one is a smoke test."""
    folder, _ = _checkout(tmp_path)
    (tmp_path / "user").mkdir(exist_ok=True)
    (tmp_path / "user" / ".gitconfig").write_text(f"[init]\n\t{default}\n", encoding="utf-8")

    result = _sync(tmp_path, folder)

    assert result.exit_code == 0, result.output


def test_the_head_of_a_remote_is_found_by_the_name_of_the_remote(tmp_path: Path) -> None:
    folder, release = _checkout(tmp_path)
    remote = folder / ".git" / "refs" / "remotes" / "origin"
    remote.mkdir(parents=True)
    (remote / "release").write_text(f"{release}\n", encoding="ascii")
    (remote / "HEAD").write_text("ref: refs/remotes/origin/release\n", encoding="ascii")

    result = _sync(tmp_path, folder, "--ref", "origin")

    assert result.exit_code == 0, result.output
    assert "synced release" in result.stdout


def test_a_ref_file_that_is_a_link_is_read(tmp_path: Path) -> None:
    folder, release = _checkout(tmp_path)
    git_dir = folder / ".git"
    (git_dir / RELEASE_REF).unlink()
    outside = tmp_path / "packed"
    outside.write_text(f"{release} {RELEASE_REF}\n", encoding="ascii")
    (git_dir / "packed-refs").symlink_to(outside)

    result = _sync(tmp_path, folder)

    assert result.exit_code == 0, result.output
    assert "synced release" in result.stdout


def test_the_alternates_line_holds_the_bytes_of_a_path_that_is_not_utf8(tmp_path: Path) -> None:
    (tmp_path / "objects" / "info").mkdir(parents=True)
    named = "/work/\udcff/objects"

    cmd_store._borrow_objects(tmp_path, named)

    written = (tmp_path / "objects" / "info" / "alternates").read_bytes()
    assert written == os.fsencode(named) + b"\n"


def test_a_number_the_database_cannot_hold_is_a_refusal(tmp_path: Path) -> None:
    rig = releaserig.make_rig(tmp_path / "rig", 1)
    plugin = m3world.make_plugin("data-analyst", version="1.0.0", listing_chars=2**63)
    index = m3world.make_index(plugins=[plugin], source_commit=rig.mains[0])
    gitrepo.write_ref(rig.repo, RELEASE_REF, rig.foreign_release(rig.mains[0], index, None))
    folder = tmp_path / "checkout"
    folder.mkdir()
    rig.repo.git_dir.rename(folder / ".git")

    result = _sync(tmp_path, folder)

    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")


def test_a_reftable_repository_with_a_lost_object_is_refused_and_never_fetched(
    tmp_path: Path,
) -> None:
    folder, _ = _reftable_checkout(tmp_path)
    release = (tmp_path / "checkout" / ".git" / RELEASE_REF).read_text(encoding="ascii").strip()
    marker = tmp_path / "marker"
    _poison(folder / ".git", marker)
    _lose_an_object(folder / ".git", release)

    result = _sync(tmp_path, folder)

    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")
    assert not marker.exists()


def _tables(folder: Path, names: list[str], content: bytes) -> None:
    """Make `folder` look like a reftable repository whose listed tables are links to one file."""
    (folder / ".git" / "HEAD").write_text("ref: refs/heads/.invalid\n", encoding="ascii")
    tables = folder / ".git" / "reftable"
    tables.mkdir()
    blob = folder / "blob"
    blob.write_bytes(content)
    for name in names:
        (tables / name).symlink_to(blob)
    (tables / "tables.list").write_text("".join(f"{name}\n" for name in names), encoding="ascii")


def test_more_tables_than_a_repository_holds_are_refused(tmp_path: Path) -> None:
    folder, _ = _checkout(tmp_path)
    _tables(folder, [f"t{number}.ref" for number in range(65)], b"x")

    result = _sync(tmp_path, folder)

    assert result.exit_code == 2, result.output
    assert "cannot be read" in result.stderr


def test_tables_larger_in_total_than_the_cap_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder, _ = _checkout(tmp_path)
    _tables(folder, ["a.ref", "b.ref"], b"12345678")
    monkeypatch.setattr(cmd_store, "_TABLES_MAX_BYTES", 10)

    result = _sync(tmp_path, folder)

    assert result.exit_code == 2, result.output
    assert "cannot be read" in result.stderr


@pytest.mark.parametrize("branch", ["fix/a+b", "user@x", "r\u00e9sum\u00e9"])
def test_a_symbolic_ref_to_a_branch_with_unusual_characters_is_followed(
    tmp_path: Path, branch: str
) -> None:
    folder, release = _checkout(tmp_path)
    git_dir = folder / ".git"
    (git_dir / "refs" / "heads" / branch).parent.mkdir(parents=True, exist_ok=True)
    (git_dir / "refs" / "heads" / branch).write_text(f"{release}\n", encoding="ascii")
    (git_dir / "HEAD").write_text(f"ref: refs/heads/{branch}\n", encoding="utf-8")

    result = _sync(tmp_path, folder, "--ref", "HEAD")

    assert result.exit_code == 0, result.output
    assert "synced release" in result.stdout


@pytest.mark.parametrize(
    "target", ["../../outside", "refs/../../../outside", "refs//heads/release", "/etc/hosts"]
)
def test_a_symbolic_ref_that_leaves_the_refs_is_refused(tmp_path: Path, target: str) -> None:
    folder, release = _checkout(tmp_path)
    (tmp_path / "outside").write_text(f"{release}\n", encoding="ascii")
    (folder / ".git" / "HEAD").write_text(f"ref: {target}\n", encoding="utf-8")

    result = _sync(tmp_path, folder, "--ref", "HEAD")

    assert result.exit_code == 2, result.output
    assert "cannot be read" in result.stderr


def _name_the_release(git_dir: Path, how: str, release: str) -> str:
    if how == "abbreviated":
        return release[:12]
    note = "\t\tbranch 'release' of example\n" if how == "FETCH_HEAD" else "\n"
    (git_dir / how).write_text(f"{release}{note}", encoding="ascii")
    return how


@pytest.mark.parametrize("how", ["abbreviated", "ORIG_HEAD", "FETCH_HEAD"])
def test_an_abbreviated_id_and_a_root_ref_name_the_release(tmp_path: Path, how: str) -> None:
    folder, release = _checkout(tmp_path)

    result = _sync(tmp_path, folder, "--ref", _name_the_release(folder / ".git", how, release))

    assert result.exit_code == 0, result.output
    assert "synced release" in result.stdout


def test_the_fetch_head_of_a_reftable_repository_is_read_from_its_file(tmp_path: Path) -> None:
    folder, _ = _reftable_checkout(tmp_path)
    release = (tmp_path / "checkout" / ".git" / RELEASE_REF).read_text(encoding="ascii").strip()

    result = _sync(
        tmp_path, folder, "--ref", _name_the_release(folder / ".git", "FETCH_HEAD", release)
    )

    assert result.exit_code == 0, result.output
    assert "synced release" in result.stdout


def test_the_fetch_head_of_another_worktree_is_not_taken(tmp_path: Path) -> None:
    folder, release = _checkout(tmp_path)
    bare = tmp_path / "bare.git"
    (folder / ".git").rename(bare)
    _name_the_release(bare, "FETCH_HEAD", release)
    worktree = bare / "worktrees" / "w"
    worktree.mkdir(parents=True)
    (worktree / "commondir").write_text("../..\n", encoding="utf-8")
    (worktree / "HEAD").write_text(f"ref: {RELEASE_REF}\n", encoding="ascii")
    (folder / ".git").write_text(f"gitdir: {worktree}\n", encoding="utf-8")

    result = _sync(tmp_path, folder, "--ref", "FETCH_HEAD")

    assert result.exit_code == 2, result.output
    assert "no release ref" in result.stderr


def test_a_ref_that_is_refused_starts_nothing_in_a_reftable_repository(tmp_path: Path) -> None:
    folder, _ = _reftable_checkout(tmp_path)

    result = _sync(tmp_path, folder, "--ref", "a b")

    assert result.exit_code == 2, result.output
    assert "ref refused" in result.stderr


def test_a_copy_of_the_tables_that_fails_is_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder, _ = _checkout(tmp_path)
    _tables(folder, ["a.ref"], b"x")
    real = Path.write_bytes

    def full(path: Path, data: bytes) -> int:
        if path.suffix == ".ref":
            raise OSError(28, "No space left on device")
        return real(path, data)

    monkeypatch.setattr(Path, "write_bytes", full)

    result = _sync(tmp_path, folder)

    assert result.exit_code == 2, result.output
    assert "No space left" in result.stderr


def _git(tmp_path: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    """git over a test repository: what the command has to agree with."""
    home = tmp_path / "git-home"
    home.mkdir(exist_ok=True)
    env = {"HOME": str(home), "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", *arguments], env=env, capture_output=True, text=True, check=False)


def _git_ok(tmp_path: Path, *arguments: str) -> str:
    done = _git(tmp_path, *arguments)
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def _two_releases(tmp_path: Path) -> tuple[Path, str, str]:
    """A checkout whose release branch holds two releases, and their ids, oldest first.

    A sync that reads the first stores one release, one that reads the second stores both.
    """
    rig = releaserig.make_rig(tmp_path / "rig", 2)
    first, second = rig.chain(2)
    gitrepo.write_ref(rig.repo, RELEASE_REF, second)
    folder = tmp_path / "checkout"
    folder.mkdir()
    rig.repo.git_dir.rename(folder / ".git")
    return folder, first, second


def _count(result: Result) -> int:
    assert result.exit_code == 0, result.output
    return result.stdout.count("synced release ")


def _worktree(tmp_path: Path, folder: Path, commit: str) -> Path:
    linked = tmp_path / "linked"
    _git_ok(
        tmp_path,
        f"--git-dir={folder / '.git'}",
        "worktree",
        "add",
        "-q",
        "--detach",
        str(linked),
        commit,
    )
    return linked


PER_WORKTREE: Final = ["refs/worktree/pick", "refs/bisect/bad", "refs/rewritten/x"]


@pytest.mark.parametrize("ref", PER_WORKTREE)
def test_a_ref_that_only_another_worktree_holds_is_not_taken(tmp_path: Path, ref: str) -> None:
    folder, _, second = _two_releases(tmp_path)
    linked = _worktree(tmp_path, folder, second)
    _git_ok(tmp_path, f"--git-dir={folder / '.git'}", "update-ref", ref, second)

    result = _sync(tmp_path, linked, "--ref", ref)

    assert _git(tmp_path, "-C", str(linked), "rev-parse", "--verify", ref).returncode != 0
    assert result.exit_code == 2, result.output
    assert "no release ref" in result.stderr


@pytest.mark.parametrize("ref", PER_WORKTREE)
def test_the_ref_of_this_worktree_is_the_one_taken(tmp_path: Path, ref: str) -> None:
    folder, first, second = _two_releases(tmp_path)
    linked = _worktree(tmp_path, folder, second)
    _git_ok(tmp_path, f"--git-dir={folder / '.git'}", "update-ref", ref, first)
    _git_ok(tmp_path, "-C", str(linked), "update-ref", ref, second)

    assert _count(_sync(tmp_path, linked, "--ref", ref)) == 2


def test_a_shared_ref_is_read_from_the_shared_folder_only(tmp_path: Path) -> None:
    folder, first, second = _two_releases(tmp_path)
    linked = _worktree(tmp_path, folder, second)
    (folder / ".git" / RELEASE_REF).write_text(f"{first}\n", encoding="ascii")
    stray = folder / ".git" / "worktrees" / "linked" / RELEASE_REF
    stray.parent.mkdir(parents=True)
    stray.write_text(f"{second}\n", encoding="ascii")

    assert _git_ok(tmp_path, "-C", str(linked), "rev-parse", "--verify", RELEASE_REF) == first
    assert _count(_sync(tmp_path, linked)) == 1


def test_a_root_ref_of_this_worktree_is_found(tmp_path: Path) -> None:
    folder, _, second = _two_releases(tmp_path)
    linked = _worktree(tmp_path, folder, second)
    (folder / ".git" / "worktrees" / "linked" / "ROOT_PICK").write_text(
        f"{second}\n", encoding="ascii"
    )

    assert _git_ok(tmp_path, "-C", str(linked), "rev-parse", "--verify", "ROOT_PICK") == second
    assert _count(_sync(tmp_path, linked, "--ref", "ROOT_PICK")) == 2


@pytest.mark.parametrize(
    "ref",
    ["HEAD", *PER_WORKTREE, "worktree/pick", "bisect/bad", "rewritten/x"],
)
def test_a_ref_of_one_linked_reftable_worktree_is_refused(tmp_path: Path, ref: str) -> None:
    folder, _ = _reftable_checkout(tmp_path)
    linked = tmp_path / "linked"
    _git_ok(tmp_path, "-C", str(folder), "worktree", "add", "-q", "-b", "side", str(linked))
    if ref != "HEAD":  # the main worktree has it too: it is what must not be taken
        full = ref if ref.startswith("refs/") else f"refs/{ref}"
        _git_ok(tmp_path, "-C", str(folder), "update-ref", full, "HEAD")

    result = _sync(tmp_path, linked, "--ref", ref)

    assert result.exit_code == 2, result.output
    assert "linked worktree" in result.stderr


def test_a_file_of_the_git_folder_with_that_name_is_not_passed_over(tmp_path: Path) -> None:
    """git reads `.git/release` before the branch, so the name alone is not guessed at."""
    folder, first, _ = _two_releases(tmp_path)
    (folder / ".git" / "release").write_text(f"{first}\n", encoding="ascii")

    short = _sync(tmp_path, folder, "--ref", "release")
    full = _sync(tmp_path, folder, "--ref", RELEASE_REF)

    assert short.exit_code == 2, short.output
    assert "full name" in short.stderr
    assert _count(full) == 2


@pytest.mark.parametrize("packed", [True, False], ids=["stale-packed-line", "no-packed-line"])
def test_a_link_that_names_a_ref_is_a_symbolic_ref(tmp_path: Path, packed: bool) -> None:
    folder, first, second = _two_releases(tmp_path)
    git_dir = folder / ".git"
    (git_dir / "refs" / "heads" / "real").write_text(f"{second}\n", encoding="ascii")
    (git_dir / RELEASE_REF).unlink()
    (git_dir / RELEASE_REF).symlink_to("refs/heads/real")
    if packed:
        (git_dir / "packed-refs").write_text(f"{first} {RELEASE_REF}\n", encoding="ascii")

    assert _git_ok(tmp_path, f"--git-dir={git_dir}", "rev-parse", "--verify", RELEASE_REF) == second
    assert _count(_sync(tmp_path, folder)) == 2


def test_a_reftable_folder_beside_the_head_of_a_files_repository_is_not_used(
    tmp_path: Path,
) -> None:
    folder, _, _ = _two_releases(tmp_path)
    _tables(folder, ["a.ref"], b"x")
    (folder / ".git" / "HEAD").write_text(f"ref: {RELEASE_REF}\n", encoding="ascii")

    assert _count(_sync(tmp_path, folder)) == 2


@pytest.mark.parametrize(("hops", "found"), [(4, True), (5, False)])
def test_a_chain_of_symbolic_refs_is_followed_as_far_as_git_follows_it(
    tmp_path: Path, hops: int, found: bool
) -> None:
    folder, _, _ = _two_releases(tmp_path)
    heads = folder / ".git" / "refs" / "heads"
    target = RELEASE_REF
    for number in range(hops):
        (heads / f"s{number}").write_text(f"ref: {target}\n", encoding="ascii")
        target = f"refs/heads/s{number}"

    git = _git(tmp_path, f"--git-dir={folder / '.git'}", "rev-parse", "--verify", target)
    result = _sync(tmp_path, folder, "--ref", target)

    assert (git.returncode == 0, result.exit_code == 0) == (found, found), result.output
    assert result.exit_code == (0 if found else 2)


def test_a_name_that_a_tag_and_a_branch_share_means_the_tag(tmp_path: Path) -> None:
    folder, first, _ = _two_releases(tmp_path)
    (folder / ".git" / "refs" / "tags").mkdir(exist_ok=True)
    (folder / ".git" / "refs" / "tags" / "release").write_text(f"{first}\n", encoding="ascii")

    git = _git_ok(tmp_path, f"--git-dir={folder / '.git'}", "rev-parse", "--verify", "release")

    assert git == first
    assert _count(_sync(tmp_path, folder, "--ref", "release")) == 1


def test_a_shallow_checkout_says_what_it_lacks(tmp_path: Path) -> None:
    folder, _, _ = _two_releases(tmp_path)
    shallow = tmp_path / "shallow"
    _git_ok(
        tmp_path,
        "clone",
        "-q",
        "--depth",
        "1",
        "--branch",
        "release",
        f"file://{folder / '.git'}",
        str(shallow),
    )

    result = _sync(tmp_path, shallow)

    assert result.exit_code == 2, result.output
    assert "shallow" in result.stderr


def test_a_newline_in_the_path_of_the_objects_is_named(tmp_path: Path) -> None:
    folder, _ = _checkout(tmp_path)
    renamed = tmp_path / "line\nbreak"
    folder.rename(renamed)

    result = _sync(tmp_path, renamed)

    assert result.exit_code == 2, result.output
    assert "newline" in result.stderr


@pytest.mark.parametrize("ref", PER_WORKTREE)
def test_a_packed_ref_of_one_worktree_is_found_before_a_tag_of_that_name(
    tmp_path: Path, ref: str
) -> None:
    """A mirror clone writes `refs/bisect/*` and the like into `packed-refs`."""
    folder, first, second = _two_releases(tmp_path)
    git_dir = folder / ".git"
    short = ref.removeprefix("refs/")
    (git_dir / "packed-refs").write_text(f"{first} {ref}\n", encoding="ascii")
    (git_dir / "refs" / "tags" / short).parent.mkdir(parents=True)
    (git_dir / "refs" / "tags" / short).write_text(f"{second}\n", encoding="ascii")

    assert _git_ok(tmp_path, f"--git-dir={git_dir}", "rev-parse", "--verify", short) == first
    assert _count(_sync(tmp_path, folder, "--ref", short)) == 1
    assert _count(_sync(tmp_path, folder, "--ref", ref)) == 0


@pytest.mark.parametrize("length", [40, 12], ids=["full", "abbreviated"])
def test_a_commit_id_in_capitals_is_a_commit_id(tmp_path: Path, length: int) -> None:
    folder, release = _checkout(tmp_path)

    result = _sync(tmp_path, folder, "--ref", release[:length].upper())

    assert _count(result) == 1


def test_a_capitals_tag_of_a_linked_reftable_worktree_is_named_in_full(tmp_path: Path) -> None:
    """A name in capitals could be a root ref of the worktree, so the full name is asked for."""
    folder, _ = _reftable_checkout(tmp_path)
    linked = tmp_path / "linked"
    _git_ok(tmp_path, "-C", str(folder), "worktree", "add", "-q", "-b", "side", str(linked))
    _git_ok(tmp_path, "-C", str(folder), "tag", "PROD", "release")

    short = _sync(tmp_path, linked, "--ref", "PROD")
    full = _sync(tmp_path, linked, "--ref", "refs/tags/PROD")

    assert short.exit_code == 2, short.output
    assert "refs/..." in short.stderr
    assert _count(full) == 1

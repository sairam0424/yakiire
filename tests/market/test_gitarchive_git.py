"""`archive_to` on real bare repositories: the market-min plugin folder through `git archive`.

What is pinned here:

- The `data-analyst` folder of the market-min fixture, committed with plumbing only, is extracted
  with `run.sh` at 0755 and every other file at 0644, the file set and bytes are exactly the
  fixture's, and the folder hashes to the spec golden (ee272673...) through the independent
  `adrhash`; the sub-folder `run-query` hashes to its own spec golden.
- The execute bit is what makes the golden: the same commit without it hashes to the spec's
  0644 value.
- An output over the cap of the `GitExec` is `GitError('git archive failed (exit -1)')` with the
  detail 'archive too large'; so is an archive longer than `archive_output_limit(caps)`; in both
  cases `dest` is not created.
- A tree at the member cap fits in the output limit of the formula and does not fit in the file
  bytes alone.
- A hostile ref or path is refused before any process starts; a missing ref or path is a git
  failure whose text does not hold it.

Repositories come from `tests/market/support/gitrepo.py`; git is started by `core.proc` alone.
"""

import re
import stat
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tests.market import oracles
from tests.market.support import adrhash, fixtures, gitrepo
from yakiire.market.errors import GitError
from yakiire.market.git_port import ArchiveCaps, ArchiveResult, GitRefusal
from yakiire.market.gitarchive import archive_git_exec, archive_output_limit, archive_to
from yakiire.market.gitexec import DEFAULT_MAX_OUTPUT_BYTES, GitExec, GitLimits

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

WHEN = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
PLUGIN = "plugins/domain/data/data-analyst"
SKILL = f"{PLUGIN}/skills/run-query"
RUN_SH = f"{SKILL}/scripts/run.sh"
EXEC_MODE = 0o755
PLAIN_MODE = 0o644
PERMISSION_MASK = 0o777
OBJECT_ID = re.compile(r"[0-9a-f]{40}")


def fixture_files() -> dict[str, bytes]:
    """Every file of the market-min fixture, keyed by its path relative to the fixture root."""
    root = oracles.FIXTURE_ROOT
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def commit_market(tmp_path: Path, *, executable: bool) -> tuple[gitrepo.Repo, str]:
    repo = gitrepo.make_repo(tmp_path)
    marked = (RUN_SH,) if executable else ()
    commit = gitrepo.commit_files(repo, fixture_files(), "market-min", WHEN, executable=marked)
    return repo, commit


def exec_for(repo: gitrepo.Repo, limits: GitLimits | None = None) -> GitExec:
    return GitExec(repo.git_dir, env=repo.env, limits=limits or GitLimits())


def files_below(folder: Path) -> dict[str, bytes]:
    return {
        path.relative_to(folder).as_posix(): path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode) & PERMISSION_MASK


def expected_below(prefix: str) -> dict[str, bytes]:
    return {
        rel.removeprefix(f"{prefix}/"): data
        for rel, data in fixture_files().items()
        if rel.startswith(f"{prefix}/")
    }


@pytest.mark.git
def test_the_data_analyst_folder_extracts_with_run_sh_0755_and_the_spec_golden(
    tmp_path: Path,
) -> None:
    repo, commit = commit_market(tmp_path, executable=True)
    expected = expected_below(PLUGIN)
    for ref in ("main", commit):
        dest = tmp_path / f"out-{ref[:6]}"
        result = archive_to(exec_for(repo), ref, PLUGIN, dest, ArchiveCaps())
        assert files_below(dest) == expected
        assert result.files == len(expected)
        assert result.bytes == sum(len(data) for data in expected.values())
        assert result.symlinks == ()
        assert mode_of(dest / "skills/run-query/scripts/run.sh") == EXEC_MODE
        others = [rel for rel in expected if rel != "skills/run-query/scripts/run.sh"]
        assert {mode_of(dest / rel) for rel in others} == {PLAIN_MODE}
        assert adrhash.folder_hash(dest) == oracles.PLUGIN_HASHES["data-analyst"]
    assert OBJECT_ID.fullmatch(commit)


@pytest.mark.git
def test_the_skill_folder_hashes_to_its_spec_golden(tmp_path: Path) -> None:
    repo, _commit = commit_market(tmp_path, executable=True)
    dest = tmp_path / "out"
    archive_to(exec_for(repo), "main", SKILL, dest, ArchiveCaps())
    assert adrhash.folder_hash(dest) == oracles.SKILL_HASHES["run-query"]


@pytest.mark.git
def test_without_the_execute_bit_the_folder_hashes_to_the_spec_0644_value(tmp_path: Path) -> None:
    repo, _commit = commit_market(tmp_path, executable=False)
    dest = tmp_path / "out"
    archive_to(exec_for(repo), "main", PLUGIN, dest, ArchiveCaps())
    assert mode_of(dest / "skills/run-query/scripts/run.sh") == PLAIN_MODE
    assert adrhash.folder_hash(dest) == oracles.DATA_ANALYST_RUN_SH_0644_HASH


# --- the output limits ------------------------------------------------------------------------


@pytest.mark.git
def test_an_output_over_the_cap_of_the_exec_is_archive_too_large(tmp_path: Path) -> None:
    repo, _commit = commit_market(tmp_path, executable=True)
    dest = tmp_path / "out"
    git = exec_for(repo, GitLimits(max_output_bytes=2048))
    with pytest.raises(GitError) as raised:
        archive_to(git, "main", PLUGIN, dest, ArchiveCaps())
    assert str(raised.value) == "git archive failed (exit -1)"
    assert raised.value.detail == "archive too large"
    assert not dest.exists()


@pytest.mark.git
def test_an_archive_longer_than_the_formula_is_archive_too_large(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    gitrepo.commit_files(repo, {"p/big.bin": b"x" * 40_000}, "big", WHEN)
    caps = ArchiveCaps(max_files=5, max_file_bytes=10, max_total_bytes=10)
    assert archive_output_limit(caps) < 40_000
    dest = tmp_path / "out"
    with pytest.raises(GitError) as raised:
        archive_to(exec_for(repo), "main", "p", dest, caps)
    assert str(raised.value) == "git archive failed (exit 0)"
    assert raised.value.detail == "archive too large"
    assert not dest.exists()


@pytest.mark.git
def test_a_tree_at_the_member_cap_fits_the_formula_and_not_the_file_bytes_alone(
    tmp_path: Path,
) -> None:
    count = 40
    repo = gitrepo.make_repo(tmp_path)
    files = {f"p/f{index:03d}.txt": b"x" for index in range(count)}
    gitrepo.commit_files(repo, files, "many", WHEN)
    caps = ArchiveCaps(max_files=count, max_file_bytes=1, max_total_bytes=count)
    fits = exec_for(repo, GitLimits(max_output_bytes=archive_output_limit(caps)))
    result = archive_to(fits, "main", "p", tmp_path / "ok", caps)
    assert (result.files, result.bytes) == (count, count)
    too_small = exec_for(repo, GitLimits(max_output_bytes=caps.max_total_bytes))
    dest = tmp_path / "small"
    with pytest.raises(GitError) as raised:
        archive_to(too_small, "main", "p", dest, caps)
    assert raised.value.detail == "archive too large"
    assert not dest.exists()


@pytest.mark.git
def test_the_caps_apply_to_a_real_archive(tmp_path: Path) -> None:
    repo, _commit = commit_market(tmp_path, executable=True)
    expected_count = len(expected_below(PLUGIN))
    exact = ArchiveCaps(max_files=64, max_file_bytes=1024, max_total_bytes=4096)
    assert (
        archive_to(exec_for(repo), "main", PLUGIN, tmp_path / "ok", exact).files == expected_count
    )
    few = ArchiveCaps(max_files=3)
    dest = tmp_path / "few"
    with pytest.raises(GitError) as raised:
        archive_to(exec_for(repo), "main", PLUGIN, dest, few)
    assert raised.value.detail == "member count over the cap"
    assert not dest.exists()


# --- refusals and failures --------------------------------------------------------------------


@pytest.mark.parametrize("ref", ["--upload-pack=x", "a..b", "", "a b", "-x", "main:other"])
def test_a_hostile_ref_is_refused_before_any_process(tmp_path: Path, ref: str) -> None:
    git = GitExec(tmp_path / "missing.git", env={})
    with pytest.raises(GitRefusal):
        archive_to(git, ref, PLUGIN, tmp_path / "out", ArchiveCaps())


@pytest.mark.parametrize("subpath", ["", "../x", "/abs", "-x", "a//b", "a/./b", "a\nb"])
def test_a_hostile_subpath_is_refused_before_any_process(tmp_path: Path, subpath: str) -> None:
    git = GitExec(tmp_path / "missing.git", env={})
    with pytest.raises(GitRefusal):
        archive_to(git, "main", subpath, tmp_path / "out", ArchiveCaps())


@pytest.mark.git
@pytest.mark.parametrize(
    ("ref", "subpath"),
    [("no-such-ref", PLUGIN), ("main", "plugins/no/such/folder"), ("main", "README.md")],
    ids=["missing-ref", "missing-folder", "not-a-folder"],
)
def test_a_missing_ref_or_folder_is_a_git_failure_that_does_not_name_it(
    tmp_path: Path, ref: str, subpath: str
) -> None:
    repo, _commit = commit_market(tmp_path, executable=True)
    gitrepo.commit_files(repo, {**fixture_files(), "README.md": b"top\n"}, "second", WHEN)
    dest = tmp_path / "out"
    with pytest.raises(GitError) as raised:
        archive_to(exec_for(repo), ref, subpath, dest, ArchiveCaps())
    assert re.fullmatch(r"git archive failed \(exit \d+\)", str(raised.value))
    assert ref not in str(raised.value) and subpath not in str(raised.value)
    assert not dest.exists()


# --- the archive must hold what the tree holds (export-ignore) ---------------------------------

SYMLINK_MODE = "120000"
GITLINK_MODE = "160000"
FILE_MODE = "100644"
FAKE_SUBMODULE_COMMIT = "1" * 40


def blob_id(repo: gitrepo.Repo, data: bytes) -> str:
    stored = gitrepo.git_ok(repo, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=data)
    return stored.decode("ascii").strip()


def commit_modes(repo: gitrepo.Repo, entries: Mapping[str, tuple[str, str]]) -> str:
    """Commit a tree of `path -> (mode, object id)`, so a link or a submodule entry can be made."""
    index = {"GIT_INDEX_FILE": str(Path(tempfile.mkdtemp(dir=repo.scratch)) / "index")}
    gitrepo.git_ok(repo, ["read-tree", "--empty"], env_extra=index)
    for path, (mode, oid) in sorted(entries.items()):
        cacheinfo = f"{mode},{oid},{path}"
        gitrepo.git_ok(repo, ["update-index", "--add", "--cacheinfo", cacheinfo], env_extra=index)
    tree = gitrepo.git_ok(repo, ["write-tree"], env_extra=index).decode("ascii").strip()
    stamp = gitrepo.timestamp_text(WHEN)
    identity = {
        "GIT_AUTHOR_NAME": gitrepo.AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_NAME": gitrepo.AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": stamp,
    }
    args = ["commit-tree", "-m", "modes", "--end-of-options", tree]
    commit = gitrepo.git_ok(repo, args, env_extra=identity).decode("ascii").strip()
    gitrepo.write_ref(repo, f"refs/heads/{gitrepo.BRANCH}", commit)
    return commit


@pytest.mark.git
@pytest.mark.parametrize(
    ("attributes", "hidden"),
    [("hidden.sh export-ignore\n", "hidden.sh"), ("skip export-ignore\n", "skip/inner.txt")],
    ids=["a-file", "a-folder"],
)
def test_a_path_that_export_ignore_would_drop_is_refused(
    tmp_path: Path, attributes: str, hidden: str
) -> None:
    repo = gitrepo.make_repo(tmp_path)
    files = {"p/.gitattributes": attributes.encode(), "p/ok.txt": b"ok\n", f"p/{hidden}": b"x\n"}
    gitrepo.commit_files(repo, files, "ignore", WHEN)
    dest = tmp_path / "out"
    with pytest.raises(GitError) as raised:
        archive_to(exec_for(repo), "main", "p", dest, ArchiveCaps())
    assert str(raised.value) == "git archive failed (exit 0)"
    assert raised.value.detail == "archive differs from tree"
    assert hidden not in str(raised.value)
    assert not dest.exists()


@pytest.mark.git
def test_a_gitattributes_file_that_drops_nothing_extracts_whole(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    files = {"p/.gitattributes": b"*.txt text\n", "p/ok.txt": b"ok\n", "p/sub/deep.txt": b"d\n"}
    gitrepo.commit_files(repo, files, "plain", WHEN)
    dest = tmp_path / "out"
    result = archive_to(exec_for(repo), "main", "p", dest, ArchiveCaps())
    assert result.files == len(files)
    assert files_below(dest) == {
        ".gitattributes": b"*.txt text\n",
        "ok.txt": b"ok\n",
        "sub/deep.txt": b"d\n",
    }


@pytest.mark.git
def test_a_link_counts_as_a_tree_path_and_a_submodule_entry_does_not(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    commit_modes(
        repo,
        {
            "p/ok.txt": (FILE_MODE, blob_id(repo, b"ok\n")),
            "p/link": (SYMLINK_MODE, blob_id(repo, b"ok.txt")),
            "p/vendor": (GITLINK_MODE, FAKE_SUBMODULE_COMMIT),
        },
    )
    dest = tmp_path / "out"
    result = archive_to(exec_for(repo), "main", "p", dest, ArchiveCaps())
    assert result == ArchiveResult(files=1, bytes=len(b"ok\n"), symlinks=("link",))
    assert files_below(dest) == {"ok.txt": b"ok\n"}
    assert not (dest / "link").is_symlink() and not (dest / "link").exists()


# --- an archive between the exec's default output limit and the total cap -----------------------


@pytest.mark.git
def test_a_plugin_over_the_default_output_limit_extracts_through_archive_git_exec(
    tmp_path: Path,
) -> None:
    count, size = 5, 14 * 1024 * 1024
    assert count * size > DEFAULT_MAX_OUTPUT_BYTES
    repo = gitrepo.make_repo(tmp_path)
    files = {f"p/blob{index}.bin": bytes([index + 1]) * size for index in range(count)}
    gitrepo.commit_files(repo, files, "big", WHEN)
    caps = ArchiveCaps()
    assert count * size <= caps.max_total_bytes
    git = archive_git_exec(repo.git_dir, caps, env=repo.env)
    dest = tmp_path / "out"
    result = archive_to(git, "main", "p", dest, caps)
    assert (result.files, result.bytes) == (count, count * size)
    assert (dest / "blob4.bin").stat().st_size == size

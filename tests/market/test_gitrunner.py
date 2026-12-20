"""SubprocessGit read operations on real bare repositories: rev_parse, show, ls_tree, diff.

What is pinned here:

- Each operation builds the argument list of contract C10 (`--verify`, `-z`, `-l`, `--no-renames`,
  `--end-of-options` before every ref and path); a spy on `proc.run` shows it as proc received it.
- `rev_parse` returns the 40-hex commit id of a branch, `HEAD`, a ref path and an id, and the id
  equals a second computation of the commit text (`gitrepo.oid_of`). An unknown ref and a blob id
  are a GitError.
- `show` returns the exact bytes of a file (binary, empty, odd names) and refuses a missing path, a
  folder, a submodule entry and a file over `max_bytes`; the limits of the whole call still apply.
- `ls_tree` lists every file below a tree or a sub-folder with mode, kind, id and size, keeps paths
  with a space, a quote, a dash or non-ASCII letters apart (NUL-separated records), and gives the
  size None to a submodule entry.
- `diff_name_status` reports A, D, M and T, sorts by path, finds no renames and skips files that
  did not change.
- A hostile ref or path is refused before any process starts (`proc.run` spied: never reached).
- No error text holds the ref, the path, the repository folder or the home folder.

The repositories are built by `tests/market/support/gitrepo.py` with plumbing only, under a private
HOME. Git is started by `core.proc` alone and the tests that use a repository carry the `git`
marker.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tests.market.support import fixtures, gitrepo
from yakiire.core import proc
from yakiire.market.errors import GitError
from yakiire.market.git_port import DiffEntry, GitRefusal, TreeEntry
from yakiire.market.gitexec import GitLimits
from yakiire.market.gitrunner import SubprocessGit, _diff_entries, _tree_entry

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

MARKER = "--end-of-options"
FIRST_WHEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
SECOND_WHEN = datetime(2026, 1, 2, 12, 0, tzinfo=UTC)
FILE_MODE = "100644"
EXECUTABLE_MODE = "100755"
LINK_MODE = "120000"
GITLINK_MODE = "160000"
GITLINK_ID = "ab" * 20
ERROR_TEXT = re.compile(r"git (rev-parse|show|ls-tree|diff) failed \(exit -?\d+\)")

FIRST_FILES = {
    "README.md": b"readme\n",
    "docs/guide.md": b"guide text\n",
    "docs/sub dir/with space.txt": b"spaced\n",
    'docs/quote"d.txt': b"quoted\n",
    "docs/\u00fcn\u00ef.txt": b"unicode\n",
    "docs/-dash.txt": b"dash\n",
    "empty.txt": b"",
    "data/blob.bin": bytes(range(256)) * 4,
    "skills/run/SKILL.md": b"---\nname: run\n---\n",
}
SECOND_FILES = {**FIRST_FILES, "README.md": b"readme, second\n"}

DIFF_BASE = {
    "del.txt": b"gone\n",
    "mod.txt": b"before\n",
    "same.txt": b"same\n",
    "swap": b"a file\n",
    "dir/inner.txt": b"inner\n",
    "run.sh": b"#!/bin/sh\n",
}
DIFF_HEAD = {
    "mod.txt": (FILE_MODE, b"after\n"),
    "same.txt": (FILE_MODE, b"same\n"),
    "swap": (LINK_MODE, b"same.txt"),
    "dir/inner.txt": (FILE_MODE, b"inner\n"),
    "dir/new.txt": (FILE_MODE, b"new\n"),
    "add.txt": (FILE_MODE, b"added\n"),
    "run.sh": (EXECUTABLE_MODE, b"#!/bin/sh\n"),
    "an odd name/\u00fcn\u00ef.txt": (FILE_MODE, b"odd\n"),
    "sp ace.txt": (FILE_MODE, b"space\n"),
}
EXPECTED_CHANGES = (
    ("A", "add.txt"),
    ("A", "an odd name/\u00fcn\u00ef.txt"),
    ("D", "del.txt"),
    ("A", "dir/new.txt"),
    ("M", "mod.txt"),
    ("M", "run.sh"),
    ("A", "sp ace.txt"),
    ("T", "swap"),
)

HOSTILE_REFS = [
    "--upload-pack=x",
    "-x",
    "-",
    "",
    " ",
    "main ",
    "a b",
    "a..b",
    "a//b",
    "/abs",
    "a/",
    ".dot",
    "a/.dot",
    "x.lock",
    "main^",
    "main~1",
    "@{u}",
    "main@{1}",
    "main:path",
    "a*",
    "a?",
    "a[b",
    "a\\b",
    "a\nb",
    "a\x00b",
    "$(id)",
    "a;b",
    "\u00e9",
]
HOSTILE_PATHS = ["../x", "/abs", "-x", "a//b", "a/./b", "a\nb", "a\x00b", ".", "", "a/", "x" * 4097]


@dataclass(frozen=True, slots=True)
class Tree:
    repo: gitrepo.Repo
    first: str
    second: str
    runner: SubprocessGit


@dataclass(frozen=True, slots=True)
class Changes:
    repo: gitrepo.Repo
    runner: SubprocessGit


def blob_id(repo: gitrepo.Repo, data: bytes) -> str:
    out = gitrepo.git_ok(repo, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=data)
    return out.decode("ascii").strip()


def commit_modes(
    repo: gitrepo.Repo,
    entries: Mapping[str, tuple[str, str]],
    message: str,
    when: datetime,
    parents: Sequence[str] = (),
    *,
    branch: str,
) -> str:
    """Commit a complete tree given as path -> (mode, object id): the modes `commit_files` cannot
    write (a link, a submodule entry). The branch file is set to the new commit."""
    index_env = {"GIT_INDEX_FILE": str(repo.scratch / f"{branch}.index")}
    gitrepo.git_ok(repo, ["read-tree", "--empty"], env_extra=index_env)
    for path in sorted(entries):
        mode, oid = entries[path]
        entry = f"{mode},{oid},{path}"
        gitrepo.git_ok(repo, ["update-index", "--add", "--cacheinfo", entry], env_extra=index_env)
    tree = gitrepo.git_ok(repo, ["write-tree"], env_extra=index_env).decode("ascii").strip()
    stamp = gitrepo.timestamp_text(when)
    identity = {
        "GIT_AUTHOR_NAME": gitrepo.AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_NAME": gitrepo.AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": stamp,
    }
    args = ["commit-tree"]
    for parent in parents:
        args += ["-p", parent]
    args += ["-m", message, "--end-of-options", tree]
    commit = gitrepo.git_ok(repo, args, env_extra=identity).decode("ascii").strip()
    gitrepo.write_ref(repo, f"refs/heads/{branch}", commit)
    return commit


def expected_entries(files: Mapping[str, bytes], prefix: str = "") -> list[TreeEntry]:
    """What `ls_tree` must return for a tree of plain files, in git order (byte order of paths)."""
    entries = [
        TreeEntry(FILE_MODE, "blob", gitrepo.oid_of("blob", data), len(data), path)
        for path, data in files.items()
        if path.startswith(prefix)
    ]
    shifted = [TreeEntry(e.mode, e.kind, e.oid, e.size, e.path[len(prefix) :]) for e in entries]
    return sorted(shifted, key=lambda entry: entry.path.encode())


@pytest.fixture(scope="module")
def tree(tmp_path_factory: pytest.TempPathFactory) -> Tree:
    repo = gitrepo.make_repo(tmp_path_factory.mktemp("tree"))
    first = gitrepo.commit_files(repo, FIRST_FILES, "first", FIRST_WHEN, branch=None)
    gitrepo.write_ref(repo, "refs/heads/first-branch", first)
    second = gitrepo.commit_files(repo, SECOND_FILES, "second", SECOND_WHEN, [first])
    return Tree(repo, first, second, SubprocessGit(repo.git_dir, env=repo.env))


@pytest.fixture(scope="module")
def odd(tmp_path_factory: pytest.TempPathFactory) -> Changes:
    """A tree with a regular file, a symbolic link and a submodule entry."""
    repo = gitrepo.make_repo(tmp_path_factory.mktemp("odd"))
    entries = {
        "plain.txt": (FILE_MODE, blob_id(repo, b"plain\n")),
        "link": (LINK_MODE, blob_id(repo, b"plain.txt")),
        "mod/sub": (GITLINK_MODE, GITLINK_ID),
        "docs/readme": (FILE_MODE, blob_id(repo, b"docs\n")),
    }
    commit_modes(repo, entries, "odd", FIRST_WHEN, branch="main")
    return Changes(repo, SubprocessGit(repo.git_dir, env=repo.env))


@pytest.fixture(scope="module")
def changes(tmp_path_factory: pytest.TempPathFactory) -> Changes:
    repo = gitrepo.make_repo(tmp_path_factory.mktemp("changes"))
    base = gitrepo.commit_files(repo, DIFF_BASE, "base", FIRST_WHEN, branch="base")
    head_entries = {path: (mode, blob_id(repo, data)) for path, (mode, data) in DIFF_HEAD.items()}
    commit_modes(repo, head_entries, "head", SECOND_WHEN, [base], branch="head")
    return Changes(repo, SubprocessGit(repo.git_dir, env=repo.env))


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Records the argument list of every `proc.run` call and then runs the real function."""
    real = proc.run
    calls: list[list[str]] = []

    def recording(argv: Sequence[str], **kwargs: Any) -> proc.RunResult:
        calls.append(list(argv))
        return real(argv, **kwargs)

    monkeypatch.setattr(proc, "run", recording)
    return calls


def pairs(entries: Sequence[DiffEntry]) -> list[tuple[str, str]]:
    return [(entry.status, entry.path) for entry in entries]


# --- the argument lists -----------------------------------------------------------------------


@pytest.mark.git
def test_each_operation_builds_the_argument_list_of_contract_c10(
    tree: Tree, spy: list[list[str]]
) -> None:
    git_dir = f"--git-dir={tree.repo.git_dir}"
    tree.runner.rev_parse("main")
    tree.runner.show("main", "README.md", max_bytes=100)
    tree.runner.ls_tree("main")
    tree.runner.ls_tree("main", subpath="docs")
    tree.runner.diff_name_status("first-branch", "main")
    assert spy == [
        ["git", git_dir, "rev-parse", "--verify", MARKER, "main^{commit}"],
        ["git", git_dir, "cat-file", "-t", MARKER, "main:README.md"],
        ["git", git_dir, "show", MARKER, "main:README.md"],
        ["git", git_dir, "ls-tree", "-r", "-z", "-l", MARKER, "main"],
        ["git", git_dir, "ls-tree", "-r", "-z", "-l", MARKER, "main:docs"],
        [
            "git",
            git_dir,
            "diff",
            "--name-status",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            MARKER,
            "first-branch",
            "main",
        ],
    ]


# --- rev_parse --------------------------------------------------------------------------------


@pytest.mark.git
def test_rev_parse_resolves_a_branch_head_a_ref_path_and_an_id(tree: Tree) -> None:
    runner = tree.runner
    assert runner.rev_parse("main") == tree.second
    assert runner.rev_parse("HEAD") == tree.second
    assert runner.rev_parse("refs/heads/main") == tree.second
    assert runner.rev_parse("first-branch") == tree.first
    assert runner.rev_parse(tree.first) == tree.first
    assert runner.rev_parse(tree.second) == tree.second


@pytest.mark.git
def test_rev_parse_id_equals_an_independent_hash_of_the_commit_text(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    files = {"a.txt": b"one\n", "b.txt": b"two\n"}
    commit = gitrepo.commit_files(repo, files, "only", FIRST_WHEN)
    entries = {name: (FILE_MODE, gitrepo.oid_of("blob", data)) for name, data in files.items()}
    tree_id = gitrepo.oid_of("tree", gitrepo.tree_body(entries))
    expected = gitrepo.oid_of("commit", gitrepo.commit_body(tree_id, [], "only", FIRST_WHEN))
    assert commit == expected
    assert SubprocessGit(repo.git_dir, env=repo.env).rev_parse("main") == expected


@pytest.mark.git
@pytest.mark.parametrize("ref", ["no-such-branch-9d41", "refs/heads/nope-77ab", "c" * 40])
def test_rev_parse_of_an_unknown_ref_is_a_quiet_git_error(tree: Tree, ref: str) -> None:
    with pytest.raises(GitError) as caught:
        tree.runner.rev_parse(ref)
    assert not isinstance(caught.value, GitRefusal)
    assert caught.value.verb == "rev-parse"
    assert caught.value.returncode != 0
    assert ERROR_TEXT.fullmatch(str(caught.value))
    assert ref not in str(caught.value)


@pytest.mark.git
def test_rev_parse_of_a_blob_id_is_not_a_commit(tree: Tree) -> None:
    blob = gitrepo.oid_of("blob", FIRST_FILES["docs/guide.md"])
    with pytest.raises(GitError):
        tree.runner.rev_parse(blob)


@pytest.mark.git
def test_an_empty_repository_has_no_head(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    runner = SubprocessGit(repo.git_dir, env=repo.env)
    with pytest.raises(GitError):
        runner.rev_parse("HEAD")
    with pytest.raises(GitError):
        runner.ls_tree("HEAD")


@pytest.mark.git
def test_a_working_folder_other_than_the_repository_is_accepted(tree: Tree) -> None:
    runner = SubprocessGit(tree.repo.git_dir, env=tree.repo.env, cwd=tree.repo.scratch)
    assert runner.rev_parse("main") == tree.second


# --- show -------------------------------------------------------------------------------------


@pytest.mark.git
@pytest.mark.parametrize("path", sorted(FIRST_FILES))
def test_show_returns_the_exact_bytes_of_a_file_at_a_branch_and_at_an_id(
    tree: Tree, path: str
) -> None:
    assert tree.runner.show(tree.first, path, max_bytes=10_000) == FIRST_FILES[path]
    assert tree.runner.show("main", path, max_bytes=10_000) == SECOND_FILES[path]
    assert tree.runner.show(tree.second, path, max_bytes=10_000) == SECOND_FILES[path]


@pytest.mark.git
def test_show_reads_a_file_at_the_ref_it_was_asked_for(tree: Tree) -> None:
    assert tree.runner.show("first-branch", "README.md", max_bytes=100) == b"readme\n"
    assert tree.runner.show("main", "README.md", max_bytes=100) == b"readme, second\n"


@pytest.mark.git
def test_show_accepts_a_length_equal_to_max_bytes_and_refuses_one_byte_more(tree: Tree) -> None:
    size = len(SECOND_FILES["README.md"])
    assert tree.runner.show("main", "README.md", max_bytes=size) == SECOND_FILES["README.md"]
    with pytest.raises(GitError) as caught:
        tree.runner.show("main", "README.md", max_bytes=size - 1)
    assert ERROR_TEXT.fullmatch(str(caught.value))
    assert caught.value.verb == "show"
    assert tree.runner.show("main", "empty.txt", max_bytes=0) == b""


@pytest.mark.git
def test_show_of_a_large_file_over_max_bytes_is_a_git_error(tree: Tree) -> None:
    with pytest.raises(GitError):
        tree.runner.show("main", "data/blob.bin", max_bytes=10)


@pytest.mark.git
def test_show_keeps_the_output_cap_of_the_whole_call(tree: Tree) -> None:
    capped = SubprocessGit(
        tree.repo.git_dir, env=tree.repo.env, limits=GitLimits(max_output_bytes=100)
    )
    assert capped.show("main", "README.md", max_bytes=100) == SECOND_FILES["README.md"]
    with pytest.raises(GitError) as caught:
        capped.show("main", "data/blob.bin", max_bytes=10_000)
    assert caught.value.returncode == -1


@pytest.mark.git
@pytest.mark.parametrize("path", ["missing.txt", "docs/missing.txt", "docs/guide.md/below"])
def test_show_of_a_missing_path_is_a_quiet_git_error(tree: Tree, path: str) -> None:
    with pytest.raises(GitError) as caught:
        tree.runner.show("main", path, max_bytes=100)
    assert caught.value.verb == "show"
    assert ERROR_TEXT.fullmatch(str(caught.value))
    assert path not in str(caught.value)


@pytest.mark.git
@pytest.mark.parametrize("path", ["docs", "docs/sub dir", "skills"])
def test_show_of_a_folder_is_a_git_error_not_a_listing(tree: Tree, path: str) -> None:
    with pytest.raises(GitError) as caught:
        tree.runner.show("main", path, max_bytes=10_000)
    assert caught.value.verb == "show"


@pytest.mark.git
def test_show_of_a_submodule_entry_is_a_git_error(odd: Changes) -> None:
    with pytest.raises(GitError):
        odd.runner.show("main", "mod/sub", max_bytes=10_000)


@pytest.mark.git
def test_show_of_a_symbolic_link_returns_the_target_text(odd: Changes) -> None:
    assert odd.runner.show("main", "link", max_bytes=100) == b"plain.txt"


@pytest.mark.git
def test_show_refuses_a_negative_limit_and_an_unknown_ref(tree: Tree) -> None:
    with pytest.raises(ValueError, match="max_bytes"):
        tree.runner.show("main", "README.md", max_bytes=-1)
    with pytest.raises(GitError):
        tree.runner.show("no-such-branch-9d41", "README.md", max_bytes=100)


# --- ls_tree ----------------------------------------------------------------------------------


@pytest.mark.git
def test_ls_tree_lists_every_file_with_mode_kind_id_and_size_in_git_order(tree: Tree) -> None:
    assert list(tree.runner.ls_tree(tree.first)) == expected_entries(FIRST_FILES)
    assert list(tree.runner.ls_tree("main")) == expected_entries(SECOND_FILES)
    assert list(tree.runner.ls_tree("HEAD")) == expected_entries(SECOND_FILES)


@pytest.mark.git
def test_ls_tree_keeps_paths_with_a_space_a_quote_a_dash_and_non_ascii_letters(
    tree: Tree,
) -> None:
    paths = {entry.path for entry in tree.runner.ls_tree("main")}
    assert {
        "docs/sub dir/with space.txt",
        'docs/quote"d.txt',
        "docs/\u00fcn\u00ef.txt",
        "docs/-dash.txt",
    } <= paths
    assert len(paths) == len(SECOND_FILES)


@pytest.mark.git
@pytest.mark.parametrize("subpath", ["docs", "docs/sub dir", "skills/run"])
def test_ls_tree_of_a_subpath_gives_paths_relative_to_it(tree: Tree, subpath: str) -> None:
    got = list(tree.runner.ls_tree("main", subpath=subpath))
    assert got == expected_entries(SECOND_FILES, f"{subpath}/")
    assert got != []


@pytest.mark.git
@pytest.mark.parametrize("subpath", ["missing", "docs/missing", "README.md"])
def test_ls_tree_of_a_missing_or_file_subpath_is_a_git_error(tree: Tree, subpath: str) -> None:
    with pytest.raises(GitError) as caught:
        tree.runner.ls_tree("main", subpath=subpath)
    assert caught.value.verb == "ls-tree"
    assert subpath not in str(caught.value)


@pytest.mark.git
def test_ls_tree_of_an_unknown_ref_is_a_git_error(tree: Tree) -> None:
    with pytest.raises(GitError):
        tree.runner.ls_tree("no-such-branch-9d41")


@pytest.mark.git
def test_ls_tree_of_an_empty_tree_is_an_empty_tuple(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    gitrepo.commit_files(repo, {}, "empty", FIRST_WHEN)
    assert SubprocessGit(repo.git_dir, env=repo.env).ls_tree("main") == ()


@pytest.mark.git
def test_ls_tree_gives_a_link_its_mode_and_a_submodule_entry_no_size(odd: Changes) -> None:
    assert odd.runner.ls_tree("main") == (
        TreeEntry(FILE_MODE, "blob", gitrepo.oid_of("blob", b"docs\n"), 5, "docs/readme"),
        TreeEntry(LINK_MODE, "blob", gitrepo.oid_of("blob", b"plain.txt"), 9, "link"),
        TreeEntry(GITLINK_MODE, "commit", GITLINK_ID, None, "mod/sub"),
        TreeEntry(FILE_MODE, "blob", gitrepo.oid_of("blob", b"plain\n"), 6, "plain.txt"),
    )


# --- diff_name_status -------------------------------------------------------------------------


@pytest.mark.git
def test_diff_reports_added_deleted_modified_and_type_changed_files_sorted_by_path(
    changes: Changes,
) -> None:
    got = changes.runner.diff_name_status("base", "head")
    assert pairs(got) == list(EXPECTED_CHANGES)
    assert [entry.path for entry in got] == sorted(entry.path for entry in got)
    assert {entry.status for entry in got} == {"A", "D", "M", "T"}


@pytest.mark.git
def test_diff_never_lists_an_unchanged_file(changes: Changes) -> None:
    paths = {entry.path for entry in changes.runner.diff_name_status("base", "head")}
    assert {"same.txt", "dir/inner.txt"}.isdisjoint(paths)
    assert changes.runner.diff_name_status("head", "head") == ()


@pytest.mark.git
def test_diff_in_the_other_direction_swaps_added_and_deleted(changes: Changes) -> None:
    swapped = {"A": "D", "D": "A", "M": "M", "T": "T"}
    backward = changes.runner.diff_name_status("head", "base")
    assert pairs(backward) == [(swapped[status], path) for status, path in EXPECTED_CHANGES]


@pytest.mark.git
def test_diff_finds_no_rename(tmp_path: Path) -> None:
    repo = gitrepo.make_repo(tmp_path)
    content = b"the same text on both sides of a move\n" * 20
    keep = {"keep.txt": b"keep\n"}
    base = gitrepo.commit_files(
        repo, {"old.txt": content, **keep}, "base", FIRST_WHEN, branch="base"
    )
    gitrepo.commit_files(
        repo, {"new.txt": content, **keep}, "head", SECOND_WHEN, [base], branch="head"
    )
    runner = SubprocessGit(repo.git_dir, env=repo.env)
    assert pairs(runner.diff_name_status("base", "head")) == [("A", "new.txt"), ("D", "old.txt")]


@pytest.mark.git
def test_diff_with_an_unknown_ref_is_a_git_error_in_either_position(changes: Changes) -> None:
    for base, head in (("base", "no-such-branch-9d41"), ("no-such-branch-9d41", "head")):
        with pytest.raises(GitError) as caught:
            changes.runner.diff_name_status(base, head)
        assert caught.value.verb == "diff"
        assert "no-such-branch" not in str(caught.value)


# --- refusals before any process --------------------------------------------------------------


@pytest.mark.git
@pytest.mark.parametrize("ref", HOSTILE_REFS, ids=repr)
def test_a_hostile_ref_is_refused_before_any_process(
    tree: Tree, spy: list[list[str]], ref: str
) -> None:
    runner = tree.runner
    calls = (
        lambda: runner.rev_parse(ref),
        lambda: runner.show(ref, "README.md", max_bytes=100),
        lambda: runner.ls_tree(ref),
        lambda: runner.diff_name_status(ref, "main"),
        lambda: runner.diff_name_status("main", ref),
    )
    for call in calls:
        with pytest.raises(GitRefusal) as caught:
            call()
        assert str(caught.value) == "ref refused"
    assert spy == []


@pytest.mark.git
@pytest.mark.parametrize("path", HOSTILE_PATHS, ids=lambda path: repr(path)[:30])
def test_a_hostile_path_is_refused_before_any_process(
    tree: Tree, spy: list[list[str]], path: str
) -> None:
    with pytest.raises(GitRefusal) as shown:
        tree.runner.show("main", path, max_bytes=100)
    with pytest.raises(GitRefusal) as listed:
        tree.runner.ls_tree("main", subpath=path)
    assert str(shown.value) == str(listed.value) == "path refused"
    assert spy == []


@pytest.mark.git
def test_no_error_text_holds_the_ref_the_path_or_the_folders(tree: Tree) -> None:
    ref = "secret-ref-3f9a1c"
    path = "secret/path-77e1.txt"
    runner = tree.runner
    cases = (
        lambda: runner.rev_parse(ref),
        lambda: runner.show("main", path, max_bytes=100),
        lambda: runner.show("main", "docs", max_bytes=100),
        lambda: runner.show("main", "README.md", max_bytes=1),
        lambda: runner.ls_tree(ref),
        lambda: runner.ls_tree("main", subpath=path),
        lambda: runner.diff_name_status(ref, "main"),
    )
    forbidden = (
        "secret",
        str(tree.repo.home),
        tree.repo.home.name,
        str(tree.repo.git_dir),
        str(tree.repo.scratch),
    )
    for call in cases:
        with pytest.raises(GitError) as caught:
            call()
        text = str(caught.value)
        assert ERROR_TEXT.fullmatch(text)
        assert text.isprintable()
        assert all(item not in text for item in forbidden)
        assert caught.value.args == (text,)
        assert len(caught.value.detail) <= 200


# --- answers git would never give: the two parsers, fed bytes directly -------------------------

OBJECT_ID = "a" * 40


def tree_record(
    *, mode: bytes = b"100644", kind: bytes = b"blob", oid: bytes = b"a" * 40, size: bytes = b"4"
) -> bytes:
    return mode + b" " + kind + b" " + oid + b" " + size.rjust(8) + b"\t"


def test_the_tree_parser_reads_a_record_with_its_padded_size_and_an_odd_path() -> None:
    plain = _tree_entry(tree_record() + b"docs/a b.txt")
    assert plain == TreeEntry(FILE_MODE, "blob", OBJECT_ID, 4, "docs/a b.txt")
    assert _tree_entry(tree_record() + b"dir/a\tb").path == "dir/a\tb"
    gitlink = _tree_entry(tree_record(mode=b"160000", kind=b"commit", size=b"-") + b"mod")
    assert gitlink == TreeEntry(GITLINK_MODE, "commit", OBJECT_ID, None, "mod")
    raw = _tree_entry(tree_record() + b"\xff.txt").path
    assert raw.encode("utf-8", "surrogateescape") == b"\xff.txt"


@pytest.mark.parametrize(
    "record",
    [
        tree_record().rstrip(b"\t") + b" no tab",
        tree_record(size=b"4 5") + b"p",
        tree_record(kind=b"tag") + b"p",
        tree_record(mode=b"10064") + b"p",
        tree_record(oid=b"g" * 40) + b"p",
        tree_record(size=b"x") + b"p",
        tree_record(size=b"-4") + b"p",
        tree_record(),
        tree_record(kind=b"bl\xffb") + b"p",
    ],
    ids=repr,
)
def test_the_tree_parser_refuses_a_record_it_cannot_read(record: bytes) -> None:
    with pytest.raises(GitError) as caught:
        _tree_entry(record)
    assert str(caught.value) == "git ls-tree failed (exit 0)"


def test_the_diff_parser_sorts_by_path_whatever_order_it_is_given() -> None:
    got = _diff_entries(b"M\0b.txt\0A\0a.txt\0D\0a/b.txt\0")
    assert pairs(got) == [("A", "a.txt"), ("D", "a/b.txt"), ("M", "b.txt")]
    assert _diff_entries(b"") == ()


@pytest.mark.parametrize(
    "output",
    [b"M\0a.txt", b"M\0a.txt\0A\0", b"R\0a.txt\0", b"M\0\0", b"\xff\0a.txt\0"],
    ids=repr,
)
def test_the_diff_parser_refuses_output_it_cannot_read(output: bytes) -> None:
    with pytest.raises(GitError) as caught:
        _diff_entries(output)
    assert str(caught.value) == "git diff failed (exit 0)"

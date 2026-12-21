"""One contract, two runners: `SubprocessGit` on a real bare repository and the in-memory `FakeGit`.

Every test takes the module-scoped `runner` fixture, which is built twice from the same data (three
root commits: `base`, `head`, and `clash` with two names that one case-insensitive filesystem would
merge) and states what git does. The real runner is the spec: the expectations are literals, or
come from the object text alone (`gitrepo.oid_of`, an own tree encoder with git's folder order, a
commit text), so both runners must agree with them and therefore with each other. Covered, for
every `GitRunner` operation of milestone M1: `rev_parse`, `show`, `ls_tree` (git order, sizes,
modes, a link), `diff_name_status` (A, D, M and T, sorted, both ways), `archive_to` (files, modes,
links, caps, a clash), `hash_object`, `write_tree` and `commit_tree` (the same tree and commit ids
for the same inputs, with and without a base tree, git's own tidying of an identity), `tag_commit`
and `create_tag` (the absent name is None, a tag is never overwritten), and the failure types: an
unknown ref is a `GitError` with the verb of the call, a hostile value a `GitRefusal` with the
same text.

Known divergence, pinned by `test_git_port.py` and so not changed here: when the real runner
refuses an answer that git gave (`show` of a folder or over `max_bytes`) the exit status in its
text is 0, the fake keeps 128 and 1. These tests compare the type and the verb there.

Mutation check: an unsorted `FakeGit.ls_tree`, a `diff_name_status` that reports A as M, a
`create_tag` that overwrites, a `write_tree` that hashes in insertion order and a `tag_commit` that
raises for an absent name each turn a test named after them red.
"""

import inspect
import stat
import tempfile
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, gitrepo
from tests.market.support.fakegit import FakeGit, FileSpec, Symlink
from yakiire.market.errors import GitError
from yakiire.market.git_port import (
    ArchiveCaps,
    ArchiveResult,
    DiffEntry,
    GitRefusal,
    GitRunner,
    Identity,
    TreeEntry,
    TreeFile,
)
from yakiire.market.gitrunner import SubprocessGit

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

FILE_MODE: Final = "100644"
EXECUTABLE_MODE: Final = "100755"
LINK_MODE: Final = "120000"
FOLDER_MODE: Final = "40000"
EMPTY_TREE: Final = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
IDENTITY: Final = Identity(gitrepo.AUTHOR_NAME, gitrepo.AUTHOR_EMAIL)
WHEN: Final = datetime(2001, 9, 9, 1, 46, 40, tzinfo=UTC)
SCRIPT: Final = b"#!/bin/sh\necho run\n"
PORT_OPERATIONS: Final = (
    "rev_parse",
    "show",
    "ls_tree",
    "diff_name_status",
    "archive_to",
    "tag_commit",
    "create_tag",
    "hash_object",
    "write_tree",
    "commit_tree",
)
HOSTILE_REFS: Final = ("-x", "a b", "a..b", "x:y", "@{-1}", "x^", "a\nb", "")
HOSTILE_PATHS: Final = ("", "/abs", "a//b", "../x", "a/./b", "-x", "a\nb")
HOSTILE_TAGS: Final = ("plugin", "Plug--v1.0.0", "plug--v01.0.0", "-plug--v1.0.0", "plug--v1.0")

BASE_FILES: Final[Mapping[str, FileSpec]] = {
    "README.md": b"readme\n",
    "a.txt": b"a\n",
    "a-b.txt": b"a-b\n",
    "a/b.txt": b"a/b\n",
    "bin/run.sh": TreeFile(SCRIPT, executable=True),
    "docs/guide.md": b"guide\n",
    "docs/deep/note.txt": b"note\n",
    "empty": b"",
}
HEAD_FILES: Final[Mapping[str, FileSpec]] = {
    "README.md": b"readme v2\n",
    "a-b.txt": b"a-b\n",
    "a/b.txt": b"a/b\n",
    "bin/run.sh": TreeFile(SCRIPT),
    "docs/guide.md": Symlink("../README.md"),
    "docs/deep/note.txt": b"note\n",
    "docs/link": Symlink("guide.md"),
    "docs/new.md": b"new\n",
    "empty": b"",
}
CLASH_FILES: Final[Mapping[str, FileSpec]] = {"x/A.md": b"upper\n", "x/a.md": b"lower\n"}
COMMITS: Final[Mapping[str, Mapping[str, FileSpec]]] = {
    "base": BASE_FILES,
    "head": HEAD_FILES,
    "clash": CLASH_FILES,
}

BASE_PATHS: Final = (
    "README.md",
    "a-b.txt",
    "a.txt",
    "a/b.txt",
    "bin/run.sh",
    "docs/deep/note.txt",
    "docs/guide.md",
    "empty",
)
BASE_TO_HEAD: Final = (
    DiffEntry("M", "README.md"),
    DiffEntry("D", "a.txt"),
    DiffEntry("M", "bin/run.sh"),
    DiffEntry("T", "docs/guide.md"),
    DiffEntry("A", "docs/link"),
    DiffEntry("A", "docs/new.md"),
)
HEAD_TO_BASE: Final = (
    DiffEntry("M", "README.md"),
    DiffEntry("A", "a.txt"),
    DiffEntry("M", "bin/run.sh"),
    DiffEntry("T", "docs/guide.md"),
    DiffEntry("D", "docs/link"),
    DiffEntry("D", "docs/new.md"),
)
DOCS_MEMBERS: Final = 5  # deep/, deep/note.txt, guide.md, link, new.md in the tree of `head`
DOCS_FILE_BYTES: Final = len(b"note\n") + len(b"new\n")


# ---- the oracle: ids from the object text alone ----


def flat_of(files: Mapping[str, FileSpec]) -> dict[str, tuple[str, bytes]]:
    """`path -> (mode, content)`; a link is its target."""
    flat: dict[str, tuple[str, bytes]] = {}
    for path, value in files.items():
        if isinstance(value, Symlink):
            flat[path] = (LINK_MODE, value.target.encode())
        elif isinstance(value, TreeFile):
            flat[path] = (EXECUTABLE_MODE if value.executable else FILE_MODE, value.data)
        else:
            flat[path] = (FILE_MODE, value)
    return flat


def oracle_tree(flat: Mapping[str, tuple[str, bytes]]) -> str:
    """The id of the tree of a flat mapping, with git's order (a folder sorts as name + `/`)."""
    entries: dict[str, tuple[str, str]] = {}
    folders: dict[str, dict[str, tuple[str, bytes]]] = {}
    for path, (mode, data) in flat.items():
        head, separator, rest = path.partition("/")
        if separator:
            folders.setdefault(head, {})[rest] = (mode, data)
        else:
            entries[head] = (mode, gitrepo.oid_of("blob", data))
    for name, inner in folders.items():
        entries[name] = (FOLDER_MODE, oracle_tree(inner))

    def order(name: str) -> bytes:
        return name.encode() + (b"/" if entries[name][0] == FOLDER_MODE else b"")

    body = b"".join(
        f"{entries[name][0]} {name}".encode() + b"\0" + bytes.fromhex(entries[name][1])
        for name in sorted(entries, key=order)
    )
    return gitrepo.oid_of("tree", body)


def oracle_commit(tree: str, parents: tuple[str, ...], message: str) -> str:
    return gitrepo.oid_of("commit", gitrepo.commit_body(tree, list(parents), message, WHEN))


BASE_TREE: Final = oracle_tree(flat_of(BASE_FILES))
HEAD_TREE: Final = oracle_tree(flat_of(HEAD_FILES))
BASE_COMMIT: Final = oracle_commit(BASE_TREE, (), "base")
HEAD_COMMIT: Final = oracle_commit(HEAD_TREE, (), "head")
CLASH_COMMIT: Final = oracle_commit(oracle_tree(flat_of(CLASH_FILES)), (), "clash")


def expected_entries(files: Mapping[str, FileSpec]) -> list[TreeEntry]:
    return [
        TreeEntry(mode, "blob", gitrepo.oid_of("blob", data), len(data), path)
        for path, (mode, data) in sorted(flat_of(files).items())
    ]


# ---- the two runners, built from the same data ----


def real_commit(repo: gitrepo.Repo, files: Mapping[str, FileSpec], ref: str) -> str:
    """A root commit of exactly `files` (links too), message `ref`, on `refs/heads/<ref>`."""
    index_folder = Path(tempfile.mkdtemp(dir=repo.scratch))
    index = {"GIT_INDEX_FILE": str(index_folder / "index")}
    gitrepo.git_ok(repo, ["read-tree", "--empty"], env_extra=index)
    for path, (mode, data) in sorted(flat_of(files).items()):
        blob = gitrepo.git_ok(repo, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=data)
        entry = f"{mode},{blob.decode('ascii').strip()},{path}"
        gitrepo.git_ok(repo, ["update-index", "--add", "--cacheinfo", entry], env_extra=index)
    tree = gitrepo.git_ok(repo, ["write-tree"], env_extra=index).decode("ascii").strip()
    stamp = gitrepo.timestamp_text(WHEN)
    person = {
        "GIT_AUTHOR_NAME": IDENTITY.name,
        "GIT_AUTHOR_EMAIL": IDENTITY.email,
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_NAME": IDENTITY.name,
        "GIT_COMMITTER_EMAIL": IDENTITY.email,
        "GIT_COMMITTER_DATE": stamp,
    }
    args = ["commit-tree", "-m", ref, "--end-of-options", tree]
    commit = gitrepo.git_ok(repo, args, env_extra=person).decode("ascii").strip()
    gitrepo.write_ref(repo, f"refs/heads/{ref}", commit)
    return commit


def build_real(root: Path) -> SubprocessGit:
    repo = gitrepo.make_repo(root)
    commits = {ref: real_commit(repo, files, ref) for ref, files in COMMITS.items()}
    gitrepo.write_ref(repo, "refs/heads/main", commits["head"])
    return SubprocessGit(repo.git_dir, env=repo.env)


@pytest.fixture(
    scope="module",
    params=[pytest.param("real", marks=pytest.mark.git), "fake"],
)
def runner(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> GitRunner:
    if request.param == "real":
        return build_real(tmp_path_factory.mktemp("contract"))
    return FakeGit.with_commits(COMMITS, head="head", identity=IDENTITY, when=WHEN)


def failure(call: Callable[[], object]) -> GitError:
    with pytest.raises(GitError) as caught:
        call()
    return caught.value


def failed_git_call(call: Callable[[], object], verb: str, returncode: int | None = None) -> None:
    """A failed git call: a `GitError`, not a refusal, with the verb (and the exit status)."""
    error = failure(call)
    assert not isinstance(error, GitRefusal)
    assert error.verb == verb
    if returncode is not None:
        assert str(error) == f"git {verb} failed (exit {returncode})"


def refusal(call: Callable[[], object], text: str) -> None:
    error = failure(call)
    assert isinstance(error, GitRefusal)
    assert str(error) == text


# ---- the shape of the port ----


@pytest.mark.parametrize("name", PORT_OPERATIONS)
def test_each_runner_has_the_signature_of_the_port_for_every_operation(
    runner: GitRunner, name: str
) -> None:
    def shape(function: Callable[..., object]) -> list[tuple[str, object, object]]:
        parameters = inspect.signature(function).parameters.values()
        return [(p.name, p.kind, p.default) for p in parameters]

    assert shape(getattr(type(runner), name)) == shape(getattr(GitRunner, name))


# ---- rev_parse ----


def test_rev_parse_gives_the_commit_ids_the_object_text_defines(runner: GitRunner) -> None:
    assert runner.rev_parse("base") == BASE_COMMIT
    assert runner.rev_parse("head") == HEAD_COMMIT
    assert runner.rev_parse("clash") == CLASH_COMMIT
    assert runner.rev_parse("HEAD") == HEAD_COMMIT
    assert runner.rev_parse(BASE_COMMIT) == BASE_COMMIT


@pytest.mark.parametrize("revision", ["nope", "f" * 40, BASE_TREE])
def test_rev_parse_of_an_unknown_revision_or_a_tree_is_a_failed_git_call(
    runner: GitRunner, revision: str
) -> None:
    failed_git_call(lambda: runner.rev_parse(revision), "rev-parse", 128)


@pytest.mark.parametrize("value", HOSTILE_REFS)
def test_every_operation_refuses_a_hostile_ref_with_the_same_text(
    runner: GitRunner, value: str
) -> None:
    calls = (
        lambda: runner.rev_parse(value),
        lambda: runner.show(value, "README.md", max_bytes=10),
        lambda: runner.ls_tree(value),
        lambda: runner.diff_name_status(value, "head"),
        lambda: runner.diff_name_status("base", value),
        lambda: runner.archive_to(value, "docs", Path("unused"), ArchiveCaps()),
        lambda: runner.write_tree({}, base_tree=value),
        lambda: runner.commit_tree(value, [], "m", identity=IDENTITY, when=WHEN),
        lambda: runner.commit_tree(BASE_TREE, [value], "m", identity=IDENTITY, when=WHEN),
        lambda: runner.create_tag("plug--v9.9.9", value),
    )
    for call in calls:
        refusal(call, "ref refused")


# ---- show ----


def test_show_gives_the_content_at_each_ref_and_a_link_is_its_target(runner: GitRunner) -> None:
    assert runner.show("base", "README.md", max_bytes=100) == b"readme\n"
    assert runner.show("head", "README.md", max_bytes=100) == b"readme v2\n"
    assert runner.show("base", "docs/deep/note.txt", max_bytes=100) == b"note\n"
    assert runner.show("head", "docs/link", max_bytes=100) == b"guide.md"
    assert runner.show("HEAD", "docs/new.md", max_bytes=4) == b"new\n"
    assert runner.show("base", "empty", max_bytes=0) == b""
    assert runner.show(BASE_TREE, "a.txt", max_bytes=100) == b"a\n"


@pytest.mark.parametrize("path", ["missing.txt", "README.md/inner", "docs/new.md"])
def test_show_of_a_missing_path_or_one_of_the_other_ref_exits_128(
    runner: GitRunner, path: str
) -> None:
    failed_git_call(lambda: runner.show("base", path, max_bytes=100), "show", 128)


@pytest.mark.parametrize("path", ["docs", "docs/deep"])
def test_show_of_a_folder_is_a_failed_call_of_the_same_type(runner: GitRunner, path: str) -> None:
    failed_git_call(lambda: runner.show("base", path, max_bytes=100), "show")


def test_show_refuses_a_file_one_byte_over_max_bytes_and_accepts_it_at_max_bytes(
    runner: GitRunner,
) -> None:
    assert runner.show("base", "README.md", max_bytes=7) == b"readme\n"
    failed_git_call(lambda: runner.show("base", "README.md", max_bytes=6), "show")


def test_show_of_an_unknown_ref_exits_128_and_a_negative_limit_is_a_value_error(
    runner: GitRunner,
) -> None:
    failed_git_call(lambda: runner.show("nope", "README.md", max_bytes=10), "show", 128)
    with pytest.raises(ValueError, match="max_bytes"):
        runner.show("base", "README.md", max_bytes=-1)


@pytest.mark.parametrize("value", HOSTILE_PATHS)
def test_every_path_operation_refuses_a_hostile_path_with_the_same_text(
    runner: GitRunner, value: str
) -> None:
    calls = (
        lambda: runner.show("base", value, max_bytes=10),
        lambda: runner.ls_tree("base", subpath=value),
        lambda: runner.archive_to("base", value, Path("unused"), ArchiveCaps()),
        lambda: runner.write_tree({value: TreeFile(b"x")}),
    )
    for call in calls:
        refusal(call, "path refused")


# ---- ls_tree ----


def test_ls_tree_lists_every_file_in_git_order_with_mode_id_and_size(runner: GitRunner) -> None:
    listing = runner.ls_tree("base")
    assert tuple(entry.path for entry in listing) == BASE_PATHS
    assert list(listing) == expected_entries(BASE_FILES)
    modes = {entry.path: entry.mode for entry in listing}
    assert modes["bin/run.sh"] == EXECUTABLE_MODE
    assert modes["README.md"] == FILE_MODE


def test_ls_tree_lists_a_link_as_a_blob_of_mode_120000_whose_size_is_its_target(
    runner: GitRunner,
) -> None:
    listing = runner.ls_tree("head")
    assert list(listing) == expected_entries(HEAD_FILES)
    link = next(entry for entry in listing if entry.path == "docs/link")
    assert (link.mode, link.kind, link.size) == (LINK_MODE, "blob", len(b"guide.md"))


def test_ls_tree_with_a_subpath_gives_paths_relative_to_it(runner: GitRunner) -> None:
    listing = runner.ls_tree("head", subpath="docs")
    assert tuple(entry.path for entry in listing) == (
        "deep/note.txt",
        "guide.md",
        "link",
        "new.md",
    )
    assert runner.ls_tree("base", subpath="a") == (
        TreeEntry(FILE_MODE, "blob", gitrepo.oid_of("blob", b"a/b\n"), 4, "b.txt"),
    )


def test_ls_tree_accepts_a_tree_id_and_a_commit_id(runner: GitRunner) -> None:
    assert runner.ls_tree(BASE_TREE) == runner.ls_tree("base") == runner.ls_tree(BASE_COMMIT)


@pytest.mark.parametrize("subpath", ["missing", "README.md", "docs/missing"])
def test_ls_tree_of_a_missing_subpath_or_a_file_exits_128(runner: GitRunner, subpath: str) -> None:
    failed_git_call(lambda: runner.ls_tree("base", subpath=subpath), "ls-tree", 128)


def test_ls_tree_of_an_unknown_ref_exits_128(runner: GitRunner) -> None:
    failed_git_call(lambda: runner.ls_tree("nope"), "ls-tree", 128)


# ---- diff_name_status ----


def test_diff_name_status_reports_a_d_m_and_t_sorted_by_path(runner: GitRunner) -> None:
    assert runner.diff_name_status("base", "head") == BASE_TO_HEAD


def test_diff_name_status_swaps_added_and_deleted_when_the_refs_swap(runner: GitRunner) -> None:
    assert runner.diff_name_status("head", "base") == HEAD_TO_BASE


def test_diff_name_status_of_a_revision_with_itself_is_empty(runner: GitRunner) -> None:
    assert runner.diff_name_status("head", "head") == ()
    assert runner.diff_name_status("base", BASE_COMMIT) == ()


def test_diff_name_status_accepts_tree_ids(runner: GitRunner) -> None:
    assert runner.diff_name_status(BASE_TREE, HEAD_TREE) == BASE_TO_HEAD


def test_diff_name_status_of_an_unknown_ref_exits_128(runner: GitRunner) -> None:
    failed_git_call(lambda: runner.diff_name_status("base", "nope"), "diff", 128)
    failed_git_call(lambda: runner.diff_name_status("nope", "base"), "diff", 128)


# ---- hash_object ----


@pytest.mark.parametrize(
    "data",
    [b"", b"hello\n", bytes(range(256)), b"line\r\nline\r\n", b"x" * 70_000],
    ids=["empty", "text", "all-bytes", "crlf", "large"],
)
def test_hash_object_gives_the_blob_id_the_object_text_defines(
    runner: GitRunner, data: bytes
) -> None:
    assert runner.hash_object(data) == gitrepo.oid_of("blob", data)


# ---- write_tree ----

TREE_FILES: Final[Mapping[str, TreeFile]] = {
    "a/b.txt": TreeFile(b"a/b\n"),
    "a.txt": TreeFile(b"a\n"),
    "bin/run.sh": TreeFile(SCRIPT, executable=True),
    "a-b.txt": TreeFile(b"a-b\n"),
    "docs/deep/note.txt": TreeFile(b"note\n"),
    "Z.md": TreeFile(b"z\n"),
}


def test_write_tree_of_no_files_is_the_empty_tree(runner: GitRunner) -> None:
    assert runner.write_tree({}) == EMPTY_TREE


def test_write_tree_orders_entries_as_git_does_whatever_the_order_given(runner: GitRunner) -> None:
    expected = oracle_tree(flat_of(TREE_FILES))
    assert runner.write_tree(TREE_FILES) == expected
    assert runner.write_tree(dict(reversed(list(TREE_FILES.items())))) == expected
    modes = {entry.path: entry.mode for entry in runner.ls_tree(expected)}
    assert modes["bin/run.sh"] == EXECUTABLE_MODE
    assert modes["a/b.txt"] == FILE_MODE


@pytest.mark.parametrize("base", [BASE_COMMIT, BASE_TREE, "base"], ids=["commit", "tree", "ref"])
def test_write_tree_with_a_base_adds_files_and_replaces_one_of_the_same_path(
    runner: GitRunner, base: str
) -> None:
    added = {"README.md": TreeFile(b"new\n"), "docs/extra.md": TreeFile(b"extra\n")}
    expected = oracle_tree({**flat_of(BASE_FILES), **flat_of(added)})
    assert runner.write_tree(added, base_tree=base) == expected


def test_write_tree_with_a_base_keeps_the_links_of_the_base(runner: GitRunner) -> None:
    added = {"new.txt": TreeFile(b"n\n")}
    expected = oracle_tree({**flat_of(HEAD_FILES), **flat_of(added)})
    assert runner.write_tree(added, base_tree="head") == expected


def test_write_tree_of_no_files_on_a_base_is_the_base_tree(runner: GitRunner) -> None:
    assert runner.write_tree({}, base_tree=BASE_COMMIT) == BASE_TREE


@pytest.mark.parametrize(
    ("files", "base"),
    [
        ({"a": TreeFile(b"x")}, BASE_TREE),
        ({"docs/guide.md/inner": TreeFile(b"x")}, BASE_TREE),
        ({"a": TreeFile(b"x"), "a/b": TreeFile(b"y")}, None),
    ],
    ids=["file over a folder", "folder below a file", "both in the new files"],
)
def test_write_tree_of_a_path_that_is_a_file_and_a_folder_is_a_failed_call(
    runner: GitRunner, files: Mapping[str, TreeFile], base: str | None
) -> None:
    failed_git_call(lambda: runner.write_tree(files, base_tree=base), "update-index", 128)


def test_write_tree_on_an_unknown_base_exits_128(runner: GitRunner) -> None:
    failed_git_call(lambda: runner.write_tree({}, base_tree="nope"), "read-tree", 128)


# ---- commit_tree ----


def commit(
    runner: GitRunner,
    tree: str,
    parents: tuple[str, ...],
    message: str,
    *,
    identity: Identity = IDENTITY,
    when: datetime = WHEN,
) -> str:
    return runner.commit_tree(tree, list(parents), message, identity=identity, when=when)


def test_commit_tree_gives_the_commit_id_the_object_text_defines(runner: GitRunner) -> None:
    assert commit(runner, BASE_TREE, (), "base") == BASE_COMMIT
    merge = commit(runner, HEAD_TREE, (BASE_COMMIT, HEAD_COMMIT), "merge")
    assert merge == oracle_commit(HEAD_TREE, (BASE_COMMIT, HEAD_COMMIT), "merge")


@pytest.mark.parametrize("tree", [BASE_COMMIT, "base"], ids=["commit id", "ref"])
def test_commit_tree_refuses_a_commit_for_the_tree_as_git_does(
    runner: GitRunner, tree: str
) -> None:
    failed_git_call(lambda: commit(runner, tree, (), "again"), "commit-tree", 128)


def test_commit_tree_takes_a_tree_id_and_a_ref_that_names_a_tree(runner: GitRunner) -> None:
    expected = oracle_commit(BASE_TREE, (), "again")
    assert commit(runner, BASE_TREE, (), "again") == expected
    runner.create_tag("treeref--v1.0.0", BASE_TREE)
    assert commit(runner, "treeref--v1.0.0", (), "again") == expected


def test_commit_tree_writes_the_date_in_utc_whatever_zone_it_is_given(runner: GitRunner) -> None:
    other_zone = WHEN.astimezone(timezone(timedelta(hours=5, minutes=30)))
    assert commit(runner, BASE_TREE, (), "base", when=other_zone) == BASE_COMMIT


@pytest.mark.parametrize(
    "message",
    ["subject\n\nbody line\n", "x\n", "naïve — ok", "a\n\n\nb"],
    ids=["multi-line", "ends with newline", "non-ascii", "blank lines"],
)
def test_commit_tree_keeps_the_message_and_adds_a_newline_only_when_missing(
    runner: GitRunner, message: str
) -> None:
    expected_message = message[:-1] if message.endswith("\n") else message
    expected = oracle_commit(BASE_TREE, (), expected_message)
    assert commit(runner, BASE_TREE, (), message) == expected


def test_commit_tree_ignores_a_parent_given_twice(runner: GitRunner) -> None:
    once = commit(runner, HEAD_TREE, (BASE_COMMIT,), "dup")
    assert commit(runner, HEAD_TREE, (BASE_COMMIT, BASE_COMMIT), "dup") == once


def test_commit_tree_tidies_the_ends_of_a_name_and_an_email_as_git_does(runner: GitRunner) -> None:
    tidy = commit(runner, BASE_TREE, (), "ident", identity=Identity("Ann", "ann@example.invalid"))
    untidy = Identity("  Ann; ", '"ann@example.invalid, ')
    assert commit(runner, BASE_TREE, (), "ident", identity=untidy) == tidy
    dotted = Identity("Ann.", "ann@example.invalid")
    assert commit(runner, BASE_TREE, (), "ident", identity=dotted) != tidy


@pytest.mark.parametrize(
    "name", [" , ", ",", "'\";"], ids=["blank and comma", "comma", "quotes and semicolon"]
)
def test_commit_tree_with_a_name_that_is_only_crud_is_a_failed_call(
    runner: GitRunner, name: str
) -> None:
    identity = Identity(name, "a@example.invalid")
    failed_git_call(
        lambda: commit(runner, BASE_TREE, (), "x", identity=identity), "commit-tree", 128
    )


@pytest.mark.parametrize("message", ["", "-x", "a\x00b", "\ud800"], ids=repr)
def test_commit_tree_refuses_a_message_git_could_not_take(runner: GitRunner, message: str) -> None:
    refusal(lambda: commit(runner, BASE_TREE, (), message), "message refused")


@pytest.mark.parametrize(
    "identity",
    [
        Identity("", "a@example.invalid"),
        Identity("a<b", "a@example.invalid"),
        Identity("Ann", "a>b"),
        Identity("A\nB", "a@example.invalid"),
    ],
    ids=["empty name", "angle in name", "angle in email", "newline in name"],
)
def test_commit_tree_refuses_an_identity_that_is_not_plain_text(
    runner: GitRunner, identity: Identity
) -> None:
    refusal(lambda: commit(runner, BASE_TREE, (), "m", identity=identity), "identity refused")


def test_commit_tree_refuses_a_date_before_1970_and_a_date_without_a_zone(
    runner: GitRunner,
) -> None:
    refusal(
        lambda: commit(runner, BASE_TREE, (), "m", when=datetime(1969, 12, 31, tzinfo=UTC)),
        "date refused",
    )
    with pytest.raises(ValueError, match="timezone"):
        commit(runner, BASE_TREE, (), "m", when=datetime(2001, 9, 9))


def test_commit_tree_of_an_unknown_tree_or_a_parent_that_is_not_a_commit_is_a_failed_call(
    runner: GitRunner,
) -> None:
    failed_git_call(lambda: commit(runner, "f" * 40, (), "m"), "commit-tree", 128)
    failed_git_call(lambda: commit(runner, BASE_TREE, (BASE_TREE,), "m"), "commit-tree", 128)
    failed_git_call(lambda: commit(runner, BASE_TREE, ("nope",), "m"), "commit-tree", 128)


# ---- tag_commit and create_tag ----


def test_tag_commit_of_a_name_without_a_tag_is_none(runner: GitRunner) -> None:
    assert runner.tag_commit("absent--v1.0.0") is None


def test_create_tag_makes_the_tag_that_tag_commit_and_rev_parse_find(runner: GitRunner) -> None:
    runner.create_tag("made--v1.0.0", HEAD_COMMIT)
    assert runner.tag_commit("made--v1.0.0") == HEAD_COMMIT
    assert runner.rev_parse("made--v1.0.0") == HEAD_COMMIT
    assert runner.tag_commit("made--v1.0.1") is None


def test_create_tag_accepts_a_ref_name_for_the_commit(runner: GitRunner) -> None:
    runner.create_tag("byref--v1.0.0", "base")
    assert runner.tag_commit("byref--v1.0.0") == BASE_COMMIT


def test_create_tag_never_overwrites_a_tag(runner: GitRunner) -> None:
    runner.create_tag("once--v1.0.0", BASE_COMMIT)
    failed_git_call(lambda: runner.create_tag("once--v1.0.0", HEAD_COMMIT), "tag", 128)
    assert runner.tag_commit("once--v1.0.0") == BASE_COMMIT
    failed_git_call(lambda: runner.create_tag("once--v1.0.0", BASE_COMMIT), "tag", 128)


def test_create_tag_at_an_unknown_commit_is_a_failed_call_and_leaves_no_tag(
    runner: GitRunner,
) -> None:
    failed_git_call(lambda: runner.create_tag("nowhere--v1.0.0", "f" * 40), "tag", 128)
    assert runner.tag_commit("nowhere--v1.0.0") is None


def test_a_tag_that_names_a_tree_can_be_made_but_names_no_commit(runner: GitRunner) -> None:
    runner.create_tag("tree--v1.0.0", BASE_TREE)
    failed_git_call(lambda: runner.tag_commit("tree--v1.0.0"), "rev-parse", 128)


@pytest.mark.parametrize("value", HOSTILE_TAGS)
def test_a_tag_name_that_is_not_plugin_dash_dash_v_version_is_refused_with_the_same_text(
    runner: GitRunner, value: str
) -> None:
    refusal(lambda: runner.tag_commit(value), "tag name refused")
    refusal(lambda: runner.create_tag(value, BASE_COMMIT), "tag name refused")


# ---- archive_to ----


def snapshot(root: Path) -> tuple[dict[str, tuple[bytes, int]], set[str]]:
    """The files below `root` with their content and permission bits, and its folders."""
    found = sorted(root.rglob("*"))
    files = {
        path.relative_to(root).as_posix(): (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
        for path in found
        if path.is_file() and not path.is_symlink()
    }
    folders = {path.relative_to(root).as_posix() for path in found if path.is_dir()}
    assert not any(path.is_symlink() for path in found)
    return files, folders


def test_archive_to_extracts_the_files_lists_the_links_and_creates_none(
    runner: GitRunner, tmp_path: Path
) -> None:
    result = runner.archive_to("head", "docs", tmp_path / "out", ArchiveCaps())
    assert result == ArchiveResult(files=2, bytes=DOCS_FILE_BYTES, symlinks=("guide.md", "link"))
    files, folders = snapshot(tmp_path / "out")
    assert files == {"deep/note.txt": (b"note\n", 0o644), "new.md": (b"new\n", 0o644)}
    assert folders == {"deep"}


def test_archive_to_gives_an_executable_file_the_mode_0755_and_a_plain_one_0644(
    runner: GitRunner, tmp_path: Path
) -> None:
    runner.archive_to("base", "bin", tmp_path / "base", ArchiveCaps())
    runner.archive_to("head", "bin", tmp_path / "head", ArchiveCaps())
    assert snapshot(tmp_path / "base")[0] == {"run.sh": (SCRIPT, 0o755)}
    assert snapshot(tmp_path / "head")[0] == {"run.sh": (SCRIPT, 0o644)}


def test_archive_to_keeps_the_folders_below_the_subpath(runner: GitRunner, tmp_path: Path) -> None:
    result = runner.archive_to("base", "docs", tmp_path / "out", ArchiveCaps())
    assert (result.files, result.bytes, result.symlinks) == (
        2,
        len(b"note\n") + len(b"guide\n"),
        (),
    )
    assert sorted(snapshot(tmp_path / "out")[0]) == ["deep/note.txt", "guide.md"]


@pytest.mark.parametrize(
    ("caps", "refused"),
    [
        (ArchiveCaps(max_files=DOCS_MEMBERS), False),
        (ArchiveCaps(max_files=DOCS_MEMBERS - 1), True),
        (ArchiveCaps(max_file_bytes=len(b"note\n")), False),
        (ArchiveCaps(max_file_bytes=len(b"note\n") - 1), True),
        (ArchiveCaps(max_total_bytes=DOCS_FILE_BYTES), False),
        (ArchiveCaps(max_total_bytes=DOCS_FILE_BYTES - 1), True),
    ],
    ids=[
        "members at the cap",
        "members over the cap",
        "file at the cap",
        "file over the cap",
        "total at the cap",
        "total over the cap",
    ],
)
def test_archive_to_keeps_the_caps_and_a_refusal_leaves_the_destination_absent(
    runner: GitRunner, tmp_path: Path, caps: ArchiveCaps, refused: bool
) -> None:
    dest = tmp_path / "out"
    if refused:
        failed_git_call(lambda: runner.archive_to("head", "docs", dest, caps), "archive", 0)
        assert not dest.exists()
    else:
        assert runner.archive_to("head", "docs", dest, caps).files == 2


def test_archive_to_refuses_two_names_that_one_case_insensitive_filesystem_would_merge(
    runner: GitRunner, tmp_path: Path
) -> None:
    dest = tmp_path / "out"
    failed_git_call(lambda: runner.archive_to("clash", "x", dest, ArchiveCaps()), "archive", 0)
    assert not dest.exists()


@pytest.mark.parametrize(
    ("ref", "subpath"),
    [("nope", "docs"), ("base", "missing"), ("base", "README.md"), ("base", "docs/guide.md")],
)
def test_archive_to_of_an_unknown_ref_a_missing_path_or_a_file_exits_128(
    runner: GitRunner, tmp_path: Path, ref: str, subpath: str
) -> None:
    dest = tmp_path / "out"
    failed_git_call(lambda: runner.archive_to(ref, subpath, dest, ArchiveCaps()), "archive", 128)
    assert not dest.exists()


# ---- the fake alone: the helpers that build and grow it ----


def test_from_files_and_set_ref_build_and_grow_a_repository_without_a_process() -> None:
    repo = FakeGit.from_files({"a.txt": b"a\n"})
    first = repo.rev_parse("main")
    assert repo.rev_parse("HEAD") == first
    tree = repo.write_tree({"b.txt": TreeFile(b"b\n")}, base_tree="main")
    second = commit(repo, tree, (first,), "second")
    repo.set_ref("next", second)
    assert repo.rev_parse("next") == second
    assert repo.rev_parse("HEAD") == first
    repo.set_ref("main", second, head=True)
    assert (repo.rev_parse("main"), repo.rev_parse("HEAD")) == (second, second)
    assert [entry.path for entry in repo.ls_tree("HEAD")] == ["a.txt", "b.txt"]
    assert repo.diff_name_status(first, second) == (DiffEntry("A", "b.txt"),)


def test_set_ref_refuses_head_a_hostile_name_and_an_unknown_commit() -> None:
    repo = FakeGit.from_files({"a.txt": b"a\n"})
    with pytest.raises(ValueError, match="HEAD"):
        repo.set_ref("HEAD", "main")
    refusal(lambda: repo.set_ref("-x", "main"), "ref refused")
    failed_git_call(lambda: repo.set_ref("next", "nope"), "rev-parse", 128)

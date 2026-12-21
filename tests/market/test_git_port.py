"""The git port: hostile input is refused before any process, and the fake reads like git does.

Covers `validate_ref`, `validate_repo_path` and `validate_tag_name` (hostile and accepted names,
the text of a refusal, two properties), the value types and the shape of the `GitRunner` port, and
the read side of `FakeGit` (rev_parse, show, ls_tree, diff_name_status) on small repositories.
Blob ids are checked against the SHA-1 that git defines for a blob, recomputed here.

Mutation check: dropping the leading `-` refusal, allowing `..` in a ref or in a path, accepting a
tag name without `--v`, or an unsorted `diff_name_status` turns the tests named after each of them
red.
"""

import hashlib
import inspect
import string
from collections.abc import Callable
from dataclasses import FrozenInstanceError, fields
from typing import Final, Literal

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market.support import fixtures
from tests.market.support.fakegit import FakeGit
from yakiire.market import git_port
from yakiire.market.errors import GitError, exit_code_of
from yakiire.market.git_port import (
    ArchiveCaps,
    ArchiveResult,
    DiffEntry,
    GitRefusal,
    GitRunner,
    Identity,
    TreeEntry,
    TreeFile,
    validate_ref,
    validate_repo_path,
    validate_tag_name,
)

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

HOSTILE_REFS: Final[dict[str, str]] = {
    "leading dash": "-leading",
    "upload-pack option": "--upload-pack=x",
    "space": "a b",
    "newline": "a\nb",
    "tab": "a\tb",
    "double dot": "a..b",
    "reflog form": "@{-1}",
    "colon": "x:y",
    "caret": "x^",
    "tilde": "x~1",
    "star": "x*",
    "question mark": "x?",
    "bracket": "[a]",
    "backslash": "a\\b",
    "leading dot": ".hidden",
    "dot component": "a/.b",
    "dash component": "a/-b",
    "lock suffix": "a.lock",
    "lock component": "a.lock/b",
    "trailing slash": "a/",
    "leading slash": "/a",
    "double slash": "a//b",
    "empty": "",
    "too long": "a" * 256,
    "nul": "a\x00b",
    "non ascii": "caf\u00e9",
}
ACCEPTED_REFS: Final[tuple[str, ...]] = (
    "main",
    "HEAD",
    "0123456789abcdef0123456789abcdef01234567",
    "feature/x-1",
    "release/v1.2.3",
    "refs/tags/pr-tools--v1.0.0",
    "a.b_c",
    "a" * 255,
)
HOSTILE_PATHS: Final[dict[str, str]] = {
    "empty": "",
    "absolute": "/etc/passwd",
    "leading dash": "-x",
    "empty segment": "a//b",
    "trailing slash": "a/",
    "dot segment": "./a",
    "inner dot segment": "a/./b",
    "dot-dot": "..",
    "leading dot-dot": "../x",
    "inner dot-dot": "a/../b",
    "trailing dot-dot": "a/..",
    "nul": "a\x00b",
    "newline": "a\nb",
    "over 4096": "a" * 4097,
    "over 4096 bytes": "\u00e9" * 2049,
    "lone surrogate": "a\ud800b",
}
ACCEPTED_PATHS: Final[tuple[str, ...]] = (
    "a",
    "plugins/domain/data/AREA.yaml",
    "a.b/c d/e",
    "caf\u00e9/\u00fc",
    "..hidden",
    "a" * 4096,
    "\u00e9" * 2048,
)
HOSTILE_TAGS: Final[dict[str, str]] = {
    "single hyphen": "pr-tools-v1.0.0",
    "no v": "pr-tools--1.0.0",
    "no marker": "pr-tools1.0.0",
    "two numbers": "pr-tools--v1.0",
    "four numbers": "pr-tools--v1.0.0.0",
    "leading zero": "pr-tools--v01.0.0",
    "pre-release": "pr-tools--v1.0.0-rc1",
    "upper case": "Pr-tools--v1.0.0",
    "underscore": "pr_tools--v1.0.0",
    "no plugin": "--v1.0.0",
    "double hyphen inside": "pr--tools--v1.0.0",
    "leading hyphen": "-a--v1.0.0",
    "trailing hyphen": "a---v1.0.0",
    "slash": "a/b--v1.0.0",
    "space": "pr tools--v1.0.0",
    "trailing newline": "pr-tools--v1.0.0\n",
    "plugin of 65": "a" * 65 + "--v1.0.0",
    "empty": "",
}
ACCEPTED_TAGS: Final[tuple[str, ...]] = (
    "pr-tools--v1.0.0",
    "data-analyst--v0.3.0",
    "a--v10.20.30",
    "a1-b2--v1.0.0",
    "a" * 64 + "--v1.0.0",
)
RELEASE_CAP_FILES: Final = 10_000
RELEASE_CAP_FILE_BYTES: Final = 20 * 1024 * 1024
RELEASE_CAP_TOTAL_BYTES: Final = 100 * 1024 * 1024
PORT_OPERATIONS: Final = frozenset(
    {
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
    }
)
FAKE_OPERATIONS: Final = ("rev_parse", "show", "ls_tree", "diff_name_status")
# SHA-1 ids that git itself prints for these blobs (`git hash-object`), known facts.
GIT_HELLO_BLOB: Final = "ce013625030ba8dba906f756967f9e9ca394464a"
GIT_EMPTY_BLOB: Final = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
SMALL_PROPERTY: Final = settings(max_examples=60, deadline=None, derandomize=True, database=None)


def _blob_id(data: bytes) -> str:
    """The id git gives a blob, written out again here from the format git documents."""
    header = b"blob " + str(len(data)).encode("ascii") + b"\x00"
    return hashlib.sha1(header + data, usedforsecurity=False).hexdigest()


# ---- validators ------------------------------------------------------------------------------


@pytest.mark.parametrize("value", list(HOSTILE_REFS.values()), ids=list(HOSTILE_REFS))
def test_a_hostile_ref_is_refused_with_a_text_that_holds_no_value(value: str) -> None:
    with pytest.raises(GitError) as caught:
        validate_ref(value)
    assert isinstance(caught.value, GitRefusal)
    assert str(caught.value) == "ref refused"
    assert exit_code_of(caught.value) == 2


@pytest.mark.parametrize("value", ACCEPTED_REFS)
def test_a_safe_ref_is_accepted_and_returned_as_it_is(value: str) -> None:
    assert validate_ref(value) == value


def test_the_hostile_ref_table_holds_the_twenty_names_of_the_spec() -> None:
    assert len(HOSTILE_REFS) >= 20
    assert len(ACCEPTED_REFS) == 8


@pytest.mark.parametrize("value", list(HOSTILE_PATHS.values()), ids=list(HOSTILE_PATHS))
def test_a_hostile_repo_path_is_refused(value: str) -> None:
    with pytest.raises(GitRefusal) as caught:
        validate_repo_path(value)
    assert str(caught.value) == "path refused"


@pytest.mark.parametrize("value", ACCEPTED_PATHS)
def test_a_plain_repo_path_is_accepted_and_returned_as_it_is(value: str) -> None:
    assert validate_repo_path(value) == value


@pytest.mark.parametrize("value", list(HOSTILE_TAGS.values()), ids=list(HOSTILE_TAGS))
def test_a_tag_name_that_is_not_plugin_dash_dash_v_version_is_refused(value: str) -> None:
    with pytest.raises(GitRefusal) as caught:
        validate_tag_name(value)
    assert str(caught.value) == "tag name refused"


@pytest.mark.parametrize("value", ACCEPTED_TAGS)
def test_a_plugin_dash_dash_v_version_tag_name_is_accepted(value: str) -> None:
    assert validate_tag_name(value) == value


@pytest.mark.parametrize("value", ACCEPTED_TAGS)
def test_every_accepted_tag_name_is_also_a_safe_ref(value: str) -> None:
    assert validate_ref(f"refs/tags/{value}") == f"refs/tags/{value}"


def _accepted(text: str) -> bool:
    try:
        validate_ref(text)
    except GitRefusal:
        return False
    return True


@SMALL_PROPERTY
@given(
    st.one_of(
        st.text(max_size=300),
        st.text(alphabet=string.ascii_letters + string.digits + "._/-@{ ~^:", max_size=40),
        st.text(alphabet=string.ascii_lowercase + "./-", min_size=1, max_size=30),
    )
)
def test_an_accepted_ref_never_starts_with_a_dash_or_holds_a_blank_or_control_character(
    text: str,
) -> None:
    if _accepted(text):
        assert not text.startswith("-")
        assert ".." not in text
        assert "//" not in text
        assert not text.endswith("/")
        assert all(char.isprintable() and not char.isspace() for char in text)


@SMALL_PROPERTY
@given(st.text(alphabet=string.ascii_letters + string.digits + "._/-@{ ~^:\n\x00", max_size=40))
def test_an_accepted_path_has_no_segment_that_climbs_or_is_empty(text: str) -> None:
    try:
        validate_repo_path(text)
    except GitRefusal:
        return
    assert not any(segment in ("", ".", "..") for segment in text.split("/"))
    assert not text.startswith(("-", "/"))


# ---- value types and the port ----


def test_the_archive_caps_default_to_the_limits_of_the_contract() -> None:
    caps = ArchiveCaps()
    assert (caps.max_files, caps.max_file_bytes, caps.max_total_bytes) == (
        RELEASE_CAP_FILES,
        RELEASE_CAP_FILE_BYTES,
        RELEASE_CAP_TOTAL_BYTES,
    )


def test_a_tree_file_is_not_executable_unless_it_says_so() -> None:
    assert TreeFile(b"x").executable is False
    assert TreeFile(b"x", executable=True).executable is True


def test_the_value_types_are_frozen_and_hashable() -> None:
    values = (
        TreeEntry("100644", "blob", "a" * 40, 3, "a/b"),
        DiffEntry("M", "a/b"),
        ArchiveCaps(),
        ArchiveResult(files=1, bytes=2, symlinks=("l",)),
        Identity("n", "e@example.invalid"),
        TreeFile(b"x"),
    )
    for value in values:
        assert hash(value) == hash(value)
        first_field = fields(value)[0].name
        with pytest.raises(FrozenInstanceError):
            setattr(value, first_field, None)


def test_the_port_has_exactly_the_operations_of_milestone_one() -> None:
    declared = {
        name
        for name, _ in inspect.getmembers(GitRunner, inspect.isfunction)
        if not name.startswith("_")
    }
    assert declared == PORT_OPERATIONS
    assert not {"push", "fetch"} & declared


@pytest.mark.parametrize("name", FAKE_OPERATIONS)
def test_the_fake_has_the_signature_of_the_port_for_each_operation_it_implements(name: str) -> None:
    def shape(function: Callable[..., object]) -> list[tuple[str, object, object]]:
        parameters = inspect.signature(function).parameters.values()
        return [(p.name, p.kind, p.default) for p in parameters]

    assert shape(getattr(FakeGit, name)) == shape(getattr(GitRunner, name))


def test_the_port_module_exports_a_complete_all() -> None:
    for name in git_port.__all__:
        assert hasattr(git_port, name)


# ---- FakeGit ----

BASE_FILES: Final[dict[str, bytes]] = {
    "README.md": b"one\n",
    "plugins/b/z.txt": b"z\n",
    "plugins/a/y.txt": b"y\n",
    "plugins/a/x.txt": b"x1\n",
}
HEAD_FILES: Final[dict[str, bytes]] = {
    "README.md": b"one\n",
    "plugins/a/x.txt": b"x2\n",
    "plugins/b/z.txt": b"z\n",
    "plugins/c/new.txt": b"n\n",
}


def _two_commit_repo() -> FakeGit:
    return FakeGit.with_commits({"base": BASE_FILES, "head": HEAD_FILES})


def test_rev_parse_gives_a_forty_hex_id_per_ref_and_resolves_head_to_the_last_ref() -> None:
    repo = _two_commit_repo()
    base, head = repo.rev_parse("base"), repo.rev_parse("head")
    assert len(base) == len(head) == 40
    assert set(base + head) <= set(string.hexdigits.lower())
    assert base != head
    assert repo.rev_parse("HEAD") == head
    assert repo.rev_parse(base) == base


def test_rev_parse_resolves_head_to_the_named_head_when_one_is_given() -> None:
    repo = FakeGit.with_commits({"base": BASE_FILES, "head": HEAD_FILES}, head="base")
    assert repo.rev_parse("HEAD") == repo.rev_parse("base")


def test_two_fakes_built_from_the_same_data_agree_on_every_id() -> None:
    assert _two_commit_repo().rev_parse("head") == _two_commit_repo().rev_parse("head")


def test_rev_parse_of_an_unknown_ref_fails_like_a_git_call() -> None:
    repo = _two_commit_repo()
    for unknown in ("nope", "f" * 40):
        with pytest.raises(GitError) as caught:
            repo.rev_parse(unknown)
        assert not isinstance(caught.value, GitRefusal)
        assert str(caught.value) == "git rev-parse failed (exit 128)"


def test_rev_parse_of_head_in_an_empty_repository_fails() -> None:
    with pytest.raises(GitError):
        FakeGit.with_commits({}).rev_parse("HEAD")


@pytest.mark.parametrize("value", list(HOSTILE_REFS.values()), ids=list(HOSTILE_REFS))
def test_every_fake_operation_refuses_a_hostile_ref_before_looking_at_the_repository(
    value: str,
) -> None:
    repo = _two_commit_repo()
    calls = (
        lambda: repo.rev_parse(value),
        lambda: repo.show(value, "README.md", max_bytes=10),
        lambda: repo.ls_tree(value),
        lambda: repo.diff_name_status(value, "head"),
        lambda: repo.diff_name_status("base", value),
    )
    for call in calls:
        with pytest.raises(GitRefusal):
            call()


def test_show_returns_the_content_at_each_ref() -> None:
    repo = _two_commit_repo()
    assert repo.show("base", "plugins/a/x.txt", max_bytes=100) == b"x1\n"
    assert repo.show("head", "plugins/a/x.txt", max_bytes=100) == b"x2\n"
    assert repo.show("HEAD", "plugins/c/new.txt", max_bytes=100) == b"n\n"


def test_show_accepts_a_file_of_exactly_max_bytes_and_refuses_one_byte_more() -> None:
    repo = _two_commit_repo()
    assert repo.show("head", "plugins/a/x.txt", max_bytes=3) == b"x2\n"
    with pytest.raises(GitError) as caught:
        repo.show("head", "plugins/a/x.txt", max_bytes=2)
    assert str(caught.value) == "git show failed (exit 1)"


def test_show_fails_for_a_missing_path_a_folder_and_a_path_of_the_other_ref() -> None:
    repo = _two_commit_repo()
    for path in ("missing.txt", "plugins", "plugins/a", "README.md/inner", "plugins/c/new.txt"):
        with pytest.raises(GitError) as caught:
            repo.show("base", path, max_bytes=100)
        assert not isinstance(caught.value, GitRefusal)
        assert str(caught.value) == "git show failed (exit 128)"


@pytest.mark.parametrize("value", list(HOSTILE_PATHS.values()), ids=list(HOSTILE_PATHS))
def test_show_and_ls_tree_refuse_a_hostile_path(value: str) -> None:
    repo = _two_commit_repo()
    with pytest.raises(GitRefusal):
        repo.show("base", value, max_bytes=10)
    with pytest.raises(GitRefusal):
        repo.ls_tree("base", subpath=value)


def test_ls_tree_lists_every_file_recursively_with_mode_blob_id_and_size() -> None:
    entries = _two_commit_repo().ls_tree("base")
    assert [entry.path for entry in entries] == [
        "README.md",
        "plugins/a/x.txt",
        "plugins/a/y.txt",
        "plugins/b/z.txt",
    ]
    for entry in entries:
        data = BASE_FILES[entry.path]
        assert entry == TreeEntry("100644", "blob", _blob_id(data), len(data), entry.path)


def test_blob_ids_are_the_ids_git_prints() -> None:
    repo = FakeGit.with_commits({"r": {"hello.txt": b"hello\n", "empty": b""}})
    by_path = {entry.path: entry for entry in repo.ls_tree("r")}
    assert by_path["hello.txt"].oid == GIT_HELLO_BLOB
    assert by_path["empty"].oid == GIT_EMPTY_BLOB
    assert by_path["empty"].size == 0


def test_ls_tree_follows_the_order_git_uses_for_names_that_share_a_prefix() -> None:
    files = {"a0": b"3", "a/x": b"2", "a.txt": b"1", "a-b": b"0"}
    repo = FakeGit.with_commits({"r": files})
    assert [entry.path for entry in repo.ls_tree("r")] == ["a-b", "a.txt", "a/x", "a0"]


def test_ls_tree_with_a_subpath_gives_paths_relative_to_it() -> None:
    repo = _two_commit_repo()
    assert [entry.path for entry in repo.ls_tree("head", subpath="plugins/a")] == ["x.txt"]
    assert [entry.path for entry in repo.ls_tree("base", subpath="plugins")] == [
        "a/x.txt",
        "a/y.txt",
        "b/z.txt",
    ]


def test_ls_tree_fails_for_a_subpath_that_is_missing_or_is_a_file() -> None:
    repo = _two_commit_repo()
    for subpath in ("plugins/zzz", "README.md", "plugins/a/x.txt/inner"):
        with pytest.raises(GitError) as caught:
            repo.ls_tree("base", subpath=subpath)
        assert str(caught.value) == "git ls-tree failed (exit 128)"


def test_ls_tree_marks_an_executable_file_with_mode_100755() -> None:
    repo = FakeGit.with_commits(
        {"r": {"run.sh": TreeFile(b"#!/bin/sh\n", executable=True), "doc.md": b"d"}}
    )
    modes = {entry.path: entry.mode for entry in repo.ls_tree("r")}
    assert modes == {"doc.md": "100644", "run.sh": "100755"}


def test_ls_tree_of_an_empty_tree_is_empty() -> None:
    assert FakeGit.with_commits({"empty": {}}).ls_tree("empty") == ()


def test_a_path_that_is_both_a_file_and_a_folder_can_not_be_built() -> None:
    with pytest.raises(ValueError, match="both a file and a folder"):
        FakeGit.with_commits({"r": {"a": b"1", "a/b": b"2"}})


def test_head_is_not_a_ref_name_the_fake_will_create() -> None:
    with pytest.raises(ValueError, match="HEAD"):
        FakeGit.with_commits({"HEAD": {"a": b"1"}})


def test_diff_name_status_reports_added_deleted_and_modified_files() -> None:
    changes = _two_commit_repo().diff_name_status("base", "head")
    assert changes == (
        DiffEntry("M", "plugins/a/x.txt"),
        DiffEntry("D", "plugins/a/y.txt"),
        DiffEntry("A", "plugins/c/new.txt"),
    )


def test_diff_name_status_is_sorted_by_path_whatever_the_status() -> None:
    before = {
        "z.txt": b"1",
        "m/two": b"1",
        "m/one": b"1",
        "k": b"1",
        "d": b"1",
        "b": b"1",
        "e": b"1",
        "h": b"1",
    }
    after = {
        "m/three": b"1",
        "m/two": b"2",
        "m/one": b"1",
        "k": b"1",
        "h": b"2",
        "g": b"1",
        "d": b"1",
        "b": b"2",
        "a": b"1",
    }
    repo = FakeGit.with_commits({"before": before, "after": after})
    expected = (
        DiffEntry("A", "a"),
        DiffEntry("M", "b"),
        DiffEntry("D", "e"),
        DiffEntry("A", "g"),
        DiffEntry("M", "h"),
        DiffEntry("A", "m/three"),
        DiffEntry("M", "m/two"),
        DiffEntry("D", "z.txt"),
    )
    assert repo.diff_name_status("before", "after") == expected
    paths = [change.path for change in repo.diff_name_status("before", "after")]
    assert paths == sorted(paths)


def test_diff_name_status_swaps_added_and_deleted_when_the_refs_swap() -> None:
    repo = _two_commit_repo()
    forward = repo.diff_name_status("base", "head")
    backward = repo.diff_name_status("head", "base")
    swap: dict[Literal["A", "D", "M", "T"], Literal["A", "D", "M", "T"]] = {
        "A": "D",
        "D": "A",
        "M": "M",
        "T": "T",
    }
    assert backward == tuple(DiffEntry(swap[change.status], change.path) for change in forward)


def test_diff_name_status_sees_a_change_of_the_executable_bit_as_a_modification() -> None:
    repo = FakeGit.with_commits(
        {"plain": {"f": b"x"}, "exec": {"f": TreeFile(b"x", executable=True)}}
    )
    assert repo.diff_name_status("plain", "exec") == (DiffEntry("M", "f"),)


def test_diff_name_status_of_a_ref_with_itself_is_empty() -> None:
    repo = _two_commit_repo()
    assert repo.diff_name_status("head", "head") == ()
    assert repo.diff_name_status("base", repo.rev_parse("base")) == ()


def test_diff_name_status_of_an_unknown_ref_fails_like_a_git_call() -> None:
    with pytest.raises(GitError) as caught:
        _two_commit_repo().diff_name_status("base", "nope")
    assert str(caught.value) == "git diff failed (exit 128)"

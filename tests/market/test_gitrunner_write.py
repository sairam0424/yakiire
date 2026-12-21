"""SubprocessGit write operations on real bare repositories: blobs, trees, commits, tags, archive.

What is pinned here:

- `hash_object` returns the id git itself computes (a second computation of the object text,
  `gitrepo.oid_of`), stores the blob unfiltered and reads the bytes from stdin.
- `write_tree` returns the id of the tree the object text describes (an independent oracle that
  builds nested trees by hand), with and without a base tree (a tree id or a commit id), keeps the
  executable flag as mode 100755, replaces a file of the same path, builds in a temporary index
  that is gone afterwards and never touches the index of the repository.
- `commit_tree` is idempotent, takes author, committer and date from its arguments and never from
  the clock, matches the commit text of `gitrepo.commit_body` and the commit that the builder
  `gitrepo.commit_files` writes for the same parts, and refuses a message that starts with a dash
  before any process exists.
- `tag_commit` of a name that has no tag is None (not a GitError) after one `tag --list` call;
  `create_tag` is never forced, so a second create is a GitError and the tag stays where it was.
- `archive_to` of the facade gives the result and the files that `gitarchive.archive_to` gives.
- A hostile ref, path, tag name, identity, message or date is refused before any process starts
  (`proc.run` spied: never reached), and no error text holds a path or a ref.

The repositories are built by `tests/market/support/gitrepo.py` with plumbing only, under a private
HOME. Git is started by `core.proc` alone and the tests that use a repository carry the `git`
marker.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from tests.market.support import fixtures, gitrepo
from yakiire.core import proc
from yakiire.market import gitarchive
from yakiire.market.errors import GitError
from yakiire.market.git_port import ArchiveCaps, GitRefusal, GitRunner, Identity, TreeFile
from yakiire.market.gitexec import GitExec, GitLimits
from yakiire.market.gitrunner import SubprocessGit

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

MARKER = "--end-of-options"
FILE_MODE = "100644"
EXECUTABLE_MODE = "100755"
FOLDER_MODE = "40000"
FIXED_WHEN = datetime(2001, 9, 9, 1, 46, 40, tzinfo=UTC)
FIXED_STAMP = "1000000000 +0000"
LATER_WHEN = datetime(2001, 9, 10, 1, 46, 40, tzinfo=UTC)
IDENTITY = Identity(gitrepo.AUTHOR_NAME, gitrepo.AUTHOR_EMAIL)
ABSENT_ID = "ab" * 20
SMALL_OUTPUT_LIMIT = 2048

TREE_FILES = {
    "README.md": TreeFile(b"readme\n"),
    "bin/run.sh": TreeFile(b"#!/bin/sh\necho run\n", executable=True),
    "docs/guide.md": TreeFile(b"guide\n"),
    "docs/deep/note.txt": TreeFile(b"note\n"),
}
ARCHIVE_FILES = {
    "skills/run/SKILL.md": b"---\nname: run\n---\n",
    "skills/run/scripts/run.sh": b"#!/bin/sh\necho run\n",
    "other.txt": b"other\n",
}
PORT_METHODS = (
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


@dataclass(frozen=True, slots=True)
class World:
    repo: gitrepo.Repo
    first: str
    second: str
    runner: SubprocessGit


@dataclass(frozen=True, slots=True)
class Call:
    argv: tuple[str, ...]
    env: Mapping[str, str]
    stdin: bytes | None


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> World:
    repo = gitrepo.make_repo(tmp_path_factory.mktemp("write"))
    first = gitrepo.commit_files(repo, {"a.txt": b"a\n"}, "first", FIXED_WHEN, branch=None)
    second = gitrepo.commit_files(
        repo,
        ARCHIVE_FILES,
        "second",
        LATER_WHEN,
        [first],
        executable=["skills/run/scripts/run.sh"],
    )
    return World(repo, first, second, SubprocessGit(repo.git_dir, env=repo.env))


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> list[Call]:
    """Records the argument list, the environment and the stdin of every `proc.run` call and then
    runs the real function."""
    real = proc.run
    calls: list[Call] = []

    def recording(argv: Sequence[str], **kwargs: Any) -> proc.RunResult:
        calls.append(Call(tuple(argv), dict(kwargs["env"]), kwargs.get("stdin")))
        return real(argv, **kwargs)

    monkeypatch.setattr(proc, "run", recording)
    return calls


def forms(calls: Sequence[Call]) -> list[list[str]]:
    """The argument lists without the program and the `--git-dir` argument."""
    return [list(call.argv[2:]) for call in calls]


def oracle_tree(files: Mapping[str, TreeFile]) -> str:
    """The id of the tree of `files`, from the object text alone (nested folders by hand)."""
    entries: dict[str, tuple[str, str]] = {}
    folders: dict[str, dict[str, TreeFile]] = {}
    for path, file in files.items():
        head, separator, rest = path.partition("/")
        if separator:
            folders.setdefault(head, {})[rest] = file
        else:
            mode = EXECUTABLE_MODE if file.executable else FILE_MODE
            entries[head] = (mode, gitrepo.oid_of("blob", file.data))
    for name, inner in folders.items():
        entries[name] = (FOLDER_MODE, oracle_tree(inner))
    return gitrepo.oid_of("tree", gitrepo.tree_body(entries))


def modes_of(runner: SubprocessGit, tree: str) -> dict[str, str]:
    return {entry.path: entry.mode for entry in runner.ls_tree(tree)}


def snapshot(root: Path) -> dict[str, tuple[bytes, bool]]:
    return {
        path.relative_to(root).as_posix(): (path.read_bytes(), bool(path.stat().st_mode & 0o100))
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


# --- the facade -------------------------------------------------------------------------------


def test_the_runner_has_every_operation_of_the_port_and_no_push_or_fetch() -> None:
    for name in PORT_METHODS:
        assert callable(getattr(SubprocessGit, name))
    assert not hasattr(SubprocessGit, "push")
    assert not hasattr(SubprocessGit, "fetch")


@pytest.mark.git
def test_the_runner_can_stand_in_for_the_port(world: World) -> None:
    port: GitRunner = world.runner
    assert port.rev_parse("main") == world.second


# --- hash_object ------------------------------------------------------------------------------

PAYLOADS = [
    b"",
    b"text\n",
    b"windows\r\nlines\r\n",
    bytes(range(256)) * 64,
    "unicode \u00fcn\u00ef\n".encode(),
]


@pytest.mark.git
@pytest.mark.parametrize("data", PAYLOADS)
def test_hash_object_returns_the_id_git_computes_and_stores_the_bytes_unfiltered(
    world: World, data: bytes
) -> None:
    oid = world.runner.hash_object(data)
    assert oid == gitrepo.oid_of("blob", data)
    assert gitrepo.git_ok(world.repo, ["show", MARKER, oid]) == data


@pytest.mark.git
def test_hash_object_sends_the_bytes_on_stdin_with_the_argument_list_of_contract_c10(
    world: World, spy: list[Call]
) -> None:
    world.runner.hash_object(b"on stdin\n")
    assert forms(spy) == [["hash-object", "-w", "--stdin", "--no-filters"]]
    assert spy[0].stdin == b"on stdin\n"


# --- write_tree -------------------------------------------------------------------------------


@pytest.mark.git
def test_write_tree_returns_the_id_of_the_tree_the_object_text_describes(world: World) -> None:
    tree = world.runner.write_tree(TREE_FILES)
    assert tree == oracle_tree(TREE_FILES)
    assert world.runner.write_tree(TREE_FILES) == tree


@pytest.mark.git
def test_write_tree_keeps_the_executable_flag_as_mode_100755(world: World) -> None:
    tree = world.runner.write_tree(TREE_FILES)
    assert modes_of(world.runner, tree) == {
        "README.md": FILE_MODE,
        "bin/run.sh": EXECUTABLE_MODE,
        "docs/deep/note.txt": FILE_MODE,
        "docs/guide.md": FILE_MODE,
    }


@pytest.mark.git
def test_write_tree_of_no_files_is_the_empty_tree(world: World) -> None:
    assert world.runner.write_tree({}) == gitrepo.oid_of("tree", b"")


@pytest.mark.git
def test_write_tree_with_a_base_tree_adds_files_and_replaces_the_same_path(world: World) -> None:
    base = world.runner.write_tree(TREE_FILES)
    added = {
        "docs/guide.md": TreeFile(b"replaced\n"),
        "bin/run.sh": TreeFile(b"#!/bin/sh\necho run\n"),
        "extra/new.txt": TreeFile(b"new\n"),
    }
    merged = world.runner.write_tree(added, base_tree=base)
    assert merged == oracle_tree({**TREE_FILES, **added})
    assert modes_of(world.runner, merged)["bin/run.sh"] == FILE_MODE
    assert world.runner.write_tree(TREE_FILES) == base
    assert modes_of(world.runner, base)["bin/run.sh"] == EXECUTABLE_MODE


@pytest.mark.git
def test_write_tree_takes_a_commit_id_as_the_base(world: World) -> None:
    added = {"b.txt": TreeFile(b"b\n")}
    merged = world.runner.write_tree(added, base_tree=world.first)
    assert merged == oracle_tree({"a.txt": TreeFile(b"a\n"), **added})


@pytest.mark.git
def test_write_tree_builds_in_a_temporary_index_that_is_removed(
    world: World, spy: list[Call]
) -> None:
    world.runner.write_tree(TREE_FILES)
    indexes = {call.env["GIT_INDEX_FILE"] for call in spy if "GIT_INDEX_FILE" in call.env}
    assert len(indexes) == 1
    index = Path(next(iter(indexes)))
    assert index.is_absolute()
    assert not index.parent.exists()
    assert not (world.repo.git_dir / "index").exists()
    verbs = [call.argv[2] for call in spy]
    assert verbs[0] == "read-tree"
    assert verbs[-1] == "write-tree"
    assert all(("GIT_INDEX_FILE" in call.env) == (call.argv[2] != "hash-object") for call in spy)


@pytest.mark.git
def test_write_tree_builds_the_argument_lists_of_contract_c10(
    world: World, spy: list[Call]
) -> None:
    blob = gitrepo.oid_of("blob", b"#!/bin/sh\n")
    world.runner.write_tree({"a b.sh": TreeFile(b"#!/bin/sh\n", executable=True)})
    assert forms(spy) == [
        ["read-tree", "--empty"],
        ["hash-object", "-w", "--stdin", "--no-filters"],
        ["update-index", "--add", "--cacheinfo", f"100755,{blob},a b.sh"],
        ["write-tree"],
    ]
    spy.clear()
    world.runner.write_tree({}, base_tree=world.first)
    assert forms(spy) == [["read-tree", MARKER, world.first], ["write-tree"]]


@pytest.mark.git
def test_write_tree_removes_the_temporary_index_when_git_refuses(
    world: World, spy: list[Call]
) -> None:
    clash = {"a": TreeFile(b"file\n"), "a/b": TreeFile(b"inner\n")}
    with pytest.raises(GitError) as raised:
        world.runner.write_tree(clash)
    assert str(raised.value).startswith("git update-index failed (exit ")
    assert "a/b" not in str(raised.value)
    index = Path(next(call.env["GIT_INDEX_FILE"] for call in spy if "GIT_INDEX_FILE" in call.env))
    assert not index.parent.exists()


@pytest.mark.git
@pytest.mark.parametrize(
    "files",
    [
        {"../x": TreeFile(b"1")},
        {"/abs": TreeFile(b"1")},
        {"-x": TreeFile(b"1")},
        {"a//b": TreeFile(b"1")},
        {"a/./b": TreeFile(b"1")},
        {"a\nb": TreeFile(b"1")},
        {"": TreeFile(b"1")},
        {"fine.txt": TreeFile(b"1"), "../x": TreeFile(b"2")},
    ],
)
def test_write_tree_refuses_a_hostile_path_before_any_process(
    world: World, spy: list[Call], files: Mapping[str, TreeFile]
) -> None:
    with pytest.raises(GitRefusal):
        world.runner.write_tree(files)
    assert spy == []


@pytest.mark.git
@pytest.mark.parametrize("base", ["--upload-pack=x", "a..b", "", "main^", "a b"])
def test_write_tree_refuses_a_hostile_base_before_any_process(
    world: World, spy: list[Call], base: str
) -> None:
    with pytest.raises(GitRefusal):
        world.runner.write_tree(TREE_FILES, base_tree=base)
    assert spy == []


# --- commit_tree ------------------------------------------------------------------------------


@pytest.mark.git
def test_commit_tree_gives_the_commit_the_object_text_describes(world: World) -> None:
    tree = world.runner.write_tree(TREE_FILES)
    root = world.runner.commit_tree(tree, [], "root", identity=IDENTITY, when=FIXED_WHEN)
    assert root == gitrepo.oid_of("commit", gitrepo.commit_body(tree, [], "root", FIXED_WHEN))
    parents = [world.first, world.second]
    merge = world.runner.commit_tree(tree, parents, "merge", identity=IDENTITY, when=LATER_WHEN)
    assert merge == gitrepo.oid_of(
        "commit", gitrepo.commit_body(tree, parents, "merge", LATER_WHEN)
    )
    assert root != merge


@pytest.mark.git
def test_commit_tree_matches_the_commit_the_repository_builder_writes(world: World) -> None:
    built = gitrepo.commit_files(
        world.repo, {"a.txt": b"a\n"}, "same parts", FIXED_WHEN, [world.first], branch=None
    )
    tree = world.runner.write_tree({"a.txt": TreeFile(b"a\n")})
    ours = world.runner.commit_tree(
        tree, [world.first], "same parts", identity=IDENTITY, when=FIXED_WHEN
    )
    assert ours == built


@pytest.mark.git
def test_commit_tree_twice_with_the_same_inputs_gives_the_same_id(world: World) -> None:
    tree = world.runner.write_tree(TREE_FILES)
    ids = {
        world.runner.commit_tree(tree, [world.first], "again", identity=IDENTITY, when=FIXED_WHEN)
        for _ in range(3)
    }
    assert len(ids) == 1


@pytest.mark.git
def test_commit_tree_takes_the_date_from_when_not_from_the_clock(world: World) -> None:
    tree = world.runner.write_tree(TREE_FILES)
    commit = world.runner.commit_tree(tree, [], "dated", identity=IDENTITY, when=FIXED_WHEN)
    assert commit == gitrepo.oid_of("commit", gitrepo.commit_body(tree, [], "dated", FIXED_WHEN))
    later = world.runner.commit_tree(tree, [], "dated", identity=IDENTITY, when=LATER_WHEN)
    assert later != commit


@pytest.mark.git
def test_commit_tree_writes_one_instant_whatever_the_zone_of_when(world: World) -> None:
    tree = world.runner.write_tree(TREE_FILES)
    zone = timezone(timedelta(hours=5, minutes=30))
    local = FIXED_WHEN.astimezone(zone)
    assert local.utcoffset() == timedelta(hours=5, minutes=30)
    in_zone = world.runner.commit_tree(tree, [], "zoned", identity=IDENTITY, when=local)
    in_utc = world.runner.commit_tree(tree, [], "zoned", identity=IDENTITY, when=FIXED_WHEN)
    assert in_zone == in_utc


@pytest.mark.git
def test_commit_tree_keeps_a_multi_line_unicode_message(world: World) -> None:
    tree = world.runner.write_tree(TREE_FILES)
    message = "subject line\n\nbody with \u00fcn\u00ef and a trailing dash -"
    commit = world.runner.commit_tree(tree, [], message, identity=IDENTITY, when=FIXED_WHEN)
    assert commit == gitrepo.oid_of("commit", gitrepo.commit_body(tree, [], message, FIXED_WHEN))


@pytest.mark.git
def test_commit_tree_builds_the_argument_list_and_the_identity_variables(
    world: World, spy: list[Call]
) -> None:
    tree = world.runner.write_tree({})
    spy.clear()
    world.runner.commit_tree(
        tree, [world.first, world.second], "msg", identity=IDENTITY, when=FIXED_WHEN
    )
    assert forms(spy) == [
        ["commit-tree", "-p", world.first, "-p", world.second, "-m", "msg", MARKER, tree]
    ]
    env = spy[0].env
    assert env["GIT_AUTHOR_NAME"] == env["GIT_COMMITTER_NAME"] == gitrepo.AUTHOR_NAME
    assert env["GIT_AUTHOR_EMAIL"] == env["GIT_COMMITTER_EMAIL"] == gitrepo.AUTHOR_EMAIL
    assert env["GIT_AUTHOR_DATE"] == env["GIT_COMMITTER_DATE"] == FIXED_STAMP


@pytest.mark.git
@pytest.mark.parametrize("message", ["-m", "-", "--help", "-x message", "", "a\x00b", "lone\ud800"])
def test_commit_tree_refuses_a_bad_message_before_any_process(
    world: World, spy: list[Call], message: str
) -> None:
    with pytest.raises(GitRefusal) as raised:
        world.runner.commit_tree(ABSENT_ID, [], message, identity=IDENTITY, when=FIXED_WHEN)
    assert str(raised.value) == "message refused"
    assert spy == []


@pytest.mark.git
@pytest.mark.parametrize(
    ("tree", "parents"),
    [
        ("--upload-pack=x", []),
        ("a..b", []),
        ("", []),
        (ABSENT_ID, ["-x"]),
        (ABSENT_ID, [ABSENT_ID, "a b"]),
    ],
)
def test_commit_tree_refuses_a_hostile_tree_or_parent_before_any_process(
    world: World, spy: list[Call], tree: str, parents: Sequence[str]
) -> None:
    with pytest.raises(GitRefusal):
        world.runner.commit_tree(tree, parents, "msg", identity=IDENTITY, when=FIXED_WHEN)
    assert spy == []


@pytest.mark.git
@pytest.mark.parametrize(
    "identity",
    [
        Identity("", "a@example.invalid"),
        Identity("Name", ""),
        Identity("Na<me", "a@example.invalid"),
        Identity("Name", "a>@example.invalid"),
        Identity("Name\nTwo", "a@example.invalid"),
        Identity("Name", "a@example.invalid\x00"),
    ],
)
def test_commit_tree_refuses_a_bad_identity_before_any_process(
    world: World, spy: list[Call], identity: Identity
) -> None:
    with pytest.raises(GitRefusal) as raised:
        world.runner.commit_tree(ABSENT_ID, [], "msg", identity=identity, when=FIXED_WHEN)
    assert str(raised.value) == "identity refused"
    assert spy == []


@pytest.mark.git
def test_commit_tree_refuses_a_date_without_a_zone_or_before_1970_before_any_process(
    world: World, spy: list[Call]
) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        world.runner.commit_tree(
            ABSENT_ID, [], "msg", identity=IDENTITY, when=datetime(2001, 9, 9, 1, 46, 40)
        )
    with pytest.raises(GitRefusal) as raised:
        world.runner.commit_tree(
            ABSENT_ID, [], "msg", identity=IDENTITY, when=datetime(1969, 12, 31, tzinfo=UTC)
        )
    assert str(raised.value) == "date refused"
    assert spy == []


@pytest.mark.git
def test_commit_tree_of_a_missing_tree_is_a_git_error_without_the_id(world: World) -> None:
    with pytest.raises(GitError) as raised:
        world.runner.commit_tree(ABSENT_ID, [], "msg", identity=IDENTITY, when=FIXED_WHEN)
    assert str(raised.value).startswith("git commit-tree failed (exit ")
    assert ABSENT_ID not in str(raised.value)


# --- tags -------------------------------------------------------------------------------------


@pytest.mark.git
def test_a_created_tag_is_found_and_names_its_commit(world: World, spy: list[Call]) -> None:
    name = "created--v1.0.0"
    world.runner.create_tag(name, world.second)
    ref = world.repo.git_dir / "refs" / "tags" / name
    assert ref.read_text(encoding="ascii") == f"{world.second}\n"
    spy.clear()
    assert world.runner.tag_commit(name) == world.second
    assert forms(spy) == [
        ["tag", "--list", MARKER, name],
        ["rev-parse", "--verify", MARKER, f"refs/tags/{name}^{{commit}}"],
    ]


@pytest.mark.git
def test_a_name_without_a_tag_is_none_after_one_list_call_not_a_git_error(
    world: World, spy: list[Call]
) -> None:
    assert world.runner.tag_commit("absent--v9.9.9") is None
    assert forms(spy) == [["tag", "--list", MARKER, "absent--v9.9.9"]]


@pytest.mark.git
def test_a_tag_whose_name_only_starts_like_the_asked_one_is_not_found(world: World) -> None:
    world.runner.create_tag("longer--v1.0.10", world.first)
    assert world.runner.tag_commit("longer--v1.0.1") is None
    assert world.runner.tag_commit("longer--v1.0.10") == world.first


@pytest.mark.git
def test_a_second_create_is_a_git_error_and_the_tag_stays_where_it_was(
    world: World, spy: list[Call]
) -> None:
    name = "twice--v1.0.0"
    world.runner.create_tag(name, world.first)
    spy.clear()
    for commit in (world.first, world.second):
        with pytest.raises(GitError) as raised:
            world.runner.create_tag(name, commit)
        assert str(raised.value).startswith("git tag failed (exit ")
        assert name not in str(raised.value)
    assert world.runner.tag_commit(name) == world.first
    assert forms(spy[:2]) == [
        ["tag", MARKER, name, world.first],
        ["tag", MARKER, name, world.second],
    ]
    assert not any("-f" in call.argv or "--force" in call.argv for call in spy)


@pytest.mark.git
def test_create_tag_at_a_missing_commit_is_a_git_error_and_makes_no_tag(world: World) -> None:
    with pytest.raises(GitError):
        world.runner.create_tag("missing--v1.0.0", ABSENT_ID)
    assert world.runner.tag_commit("missing--v1.0.0") is None


@pytest.mark.git
def test_an_annotated_tag_is_peeled_to_its_commit(world: World) -> None:
    name = "annotated--v1.0.0"
    committer = {
        "GIT_COMMITTER_NAME": gitrepo.AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": gitrepo.timestamp_text(FIXED_WHEN),
    }
    gitrepo.git_ok(
        world.repo, ["tag", "-a", "-m", "note", MARKER, name, world.first], env_extra=committer
    )
    ref = world.repo.git_dir / "refs" / "tags" / name
    assert ref.read_text(encoding="ascii") != f"{world.first}\n"
    assert world.runner.tag_commit(name) == world.first


@pytest.mark.git
@pytest.mark.parametrize(
    "name",
    [
        "v1.0.0",
        "a--v1.0",
        "A--v1.0.0",
        "../x--v1.0.0",
        "-x--v1.0.0",
        "a--v01.0.0",
        "",
        "a--v1.0.0\n",
    ],
)
def test_a_bad_tag_name_is_refused_before_any_process(
    world: World, spy: list[Call], name: str
) -> None:
    with pytest.raises(GitRefusal):
        world.runner.tag_commit(name)
    with pytest.raises(GitRefusal):
        world.runner.create_tag(name, world.first)
    assert spy == []


@pytest.mark.git
@pytest.mark.parametrize("commit", ["--upload-pack=x", "a..b", "", "main^", "a b"])
def test_create_tag_refuses_a_hostile_commit_before_any_process(
    world: World, spy: list[Call], commit: str
) -> None:
    with pytest.raises(GitRefusal):
        world.runner.create_tag("fine--v1.0.0", commit)
    assert spy == []


# --- archive_to -------------------------------------------------------------------------------


@pytest.mark.git
def test_archive_to_through_the_facade_equals_the_archive_module(
    world: World, tmp_path: Path
) -> None:
    caps = ArchiveCaps()
    via_facade = world.runner.archive_to("main", "skills/run", tmp_path / "facade", caps)
    direct = gitarchive.archive_to(
        GitExec(world.repo.git_dir, env=world.repo.env),
        "main",
        "skills/run",
        tmp_path / "direct",
        caps,
    )
    assert via_facade == direct
    assert via_facade.files == 2
    facade_files = snapshot(tmp_path / "facade")
    assert facade_files == snapshot(tmp_path / "direct")
    assert {path: data for path, (data, _) in facade_files.items()} == {
        "SKILL.md": ARCHIVE_FILES["skills/run/SKILL.md"],
        "scripts/run.sh": ARCHIVE_FILES["skills/run/scripts/run.sh"],
    }


@pytest.mark.git
def test_archive_to_is_limited_by_the_caps_not_by_the_output_limit_of_the_runner(
    world: World, tmp_path: Path
) -> None:
    limits = GitLimits(max_output_bytes=SMALL_OUTPUT_LIMIT)
    plain = GitExec(world.repo.git_dir, env=world.repo.env, limits=limits)
    with pytest.raises(GitError) as refused:
        gitarchive.archive_to(plain, "main", "skills/run", tmp_path / "plain", ArchiveCaps())
    assert refused.value.detail == gitarchive.ARCHIVE_TOO_LARGE
    runner = SubprocessGit(world.repo.git_dir, env=world.repo.env, limits=limits)
    result = runner.archive_to("main", "skills/run", tmp_path / "facade", ArchiveCaps())
    assert result.files == 2


@pytest.mark.git
def test_archive_to_refuses_a_hostile_ref_or_path_before_any_process(
    world: World, spy: list[Call], tmp_path: Path
) -> None:
    with pytest.raises(GitRefusal):
        world.runner.archive_to("main", "../x", tmp_path / "out", ArchiveCaps())
    with pytest.raises(GitRefusal):
        world.runner.archive_to("--x", "skills", tmp_path / "out", ArchiveCaps())
    assert spy == []
    assert not (tmp_path / "out").exists()

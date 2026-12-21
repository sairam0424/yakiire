"""GitTreeEditor and move_branch_name: a tier move is built in the object database.

What is pinned here:

- The editor runs exactly `read-tree --empty`, the blobs of the extra files, one
  `update-index -z --index-info` (with `-z` BEFORE `--index-info`) and `write-tree`, all index calls
  under a temporary GIT_INDEX_FILE in a private folder that exists during the calls and is gone
  afterwards, also when a call fails. An existing blob is never read or written again.
- The stdin of the index call is `MODE SP ID TAB PATH NUL` per entry, sorted by path.
- A hostile path, mode, id or kind, a duplicate path, a path that is both file and folder and a list
  over MAX_TREE_ENTRIES are refused before any process (the fake run saw no call).
- On a real bare repository, rebuild(ls_tree(commit), {}) equals the tree of the commit (an oracle
  that builds the tree text by hand, in git's order), a moved folder keeps every blob id, executable
  bit, symbolic link, submodule entry, CRLF content, space and non-ASCII path, an extra file is
  added with mode 100644, and an ambient GIT_INDEX_FILE and the repository's own index stay unused.
- move_branch_name gives `yakiire/<kind>-<plugin>-<from>-to-<to>` and `yakiire/retire-<plugin>`,
  refuses a hostile plugin or tier, and MoveError is a MarketError with exit code 2.
"""

import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal, cast

import pytest

from tests.market.support import fixtures, gitrepo, m3env
from yakiire.market.errors import GitError, MarketError, exit_code_of
from yakiire.market.git_port import GitRefusal, TreeEntry
from yakiire.market.gitexec import GitExec
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.gittree import (
    MAX_TREE_ENTRIES,
    GitTreeEditor,
    MoveError,
    MoveKind,
    TreeEditor,
)
from yakiire.market.gittree import move_branch_name as branch_name
from yakiire.market.models import Tier

no_network = fixtures.no_network
clean_git_env = m3env.clean_git_env
pytestmark = pytest.mark.usefixtures("no_network", "clean_git_env")

type Kind = Literal["blob", "tree", "commit"]

OID: Final = "aa" * 20
TREE_ID: Final = "cd" * 20
FILE, EXEC, LINK, GITLINK = "100644", "100755", "120000", "160000"
FOLDER = "40000"
WHEN = datetime(2001, 9, 9, 1, 46, 40, tzinfo=UTC)
INDEX_VARIABLE = "GIT_INDEX_FILE"
UPDATE = ["update-index", "-z", "--index-info"]


# --- a fake git for the argument and refusal tests ----------------------------------------------


@dataclass
class Seen:
    args: tuple[str, ...]
    stdin: bytes | None
    index: str | None
    folder_existed: bool


@dataclass
class FakeRun:
    """A GitRun that records every call and answers like git (blob ids, one tree id)."""

    fail_on: str | None = None
    tree_output: bytes = (TREE_ID + "\n").encode()
    calls: list[Seen] = field(default_factory=list)

    def run(
        self,
        args: Sequence[str],
        *,
        stdin: bytes | None = None,
        env_extra: Mapping[str, str] | None = None,
    ) -> bytes:
        index = (env_extra or {}).get(INDEX_VARIABLE)
        existed = index is not None and Path(index).parent.is_dir()
        self.calls.append(Seen(tuple(args), stdin, index, existed))
        if args[0] == self.fail_on:
            raise GitError(args[0], 128, "refused by the fake")
        if args[0] == "hash-object":
            return (gitrepo.oid_of("blob", stdin or b"") + "\n").encode()
        return self.tree_output if args[0] == "write-tree" else b""

    def verbs(self) -> list[str]:
        return [call.args[0] for call in self.calls]


def entry(path: str, mode: str = FILE, oid: str = OID, kind: Kind | None = None) -> TreeEntry:
    shown: Kind = kind or ("commit" if mode == GITLINK else "blob")
    return TreeEntry(mode, shown, oid, None if shown == "commit" else 1, path)


def refused(
    editor: GitTreeEditor,
    fake: FakeRun,
    entries: Sequence[TreeEntry],
    extra: Mapping[str, bytes],
    text: str,
) -> None:
    with pytest.raises(GitRefusal) as caught:
        editor.rebuild(entries, extra)
    assert str(caught.value) == text
    assert fake.calls == []


def test_the_editor_stands_in_for_the_protocol_and_runs_the_four_calls_in_order() -> None:
    fake = FakeRun()
    editor: TreeEditor = GitTreeEditor(fake)
    assert editor.rebuild([entry("b.md"), entry("a/x.md")], {"new.json": b"{}\n"}) == TREE_ID
    assert [list(call.args) for call in fake.calls] == [
        ["read-tree", "--empty"],
        ["hash-object", "-w", "--stdin", "--no-filters"],
        UPDATE,
        ["write-tree"],
    ]
    assert UPDATE.index("-z") < UPDATE.index("--index-info")
    assert fake.calls[1].stdin == b"{}\n"


def test_the_index_stdin_has_one_nul_terminated_line_per_entry_sorted_by_path() -> None:
    fake = FakeRun()
    other, link, sub = "bb" * 20, "cc" * 20, "dd" * 20
    entries = [
        entry("z last.md", EXEC, other),
        entry("m/link", LINK, link),
        entry("vendor/sub", GITLINK, sub),
        entry("a/\u00fc.md", FILE, OID),
    ]
    GitTreeEditor(fake).rebuild(entries, {"e/new.json": b"x"})
    blob = gitrepo.oid_of("blob", b"x")
    expected = (
        f"{FILE} {OID}\ta/\u00fc.md\0{FILE} {blob}\te/new.json\0{LINK} {link}\tm/link\0"
        f"{GITLINK} {sub}\tvendor/sub\0{EXEC} {other}\tz last.md\0"
    ).encode()
    assert next(call for call in fake.calls if call.args[0] == "update-index").stdin == expected


def test_existing_blobs_are_never_read_or_rewritten() -> None:
    fake = FakeRun()
    GitTreeEditor(fake).rebuild([entry("a.md"), entry("b.md", EXEC)], {})
    assert fake.verbs() == ["read-tree", "update-index", "write-tree"]


def test_an_empty_list_writes_the_empty_tree_without_an_index_call() -> None:
    fake = FakeRun()
    assert GitTreeEditor(fake).rebuild([], {}) == TREE_ID
    assert fake.verbs() == ["read-tree", "write-tree"]


def test_the_index_is_a_temporary_file_in_a_private_folder_that_is_gone_afterwards() -> None:
    fake = FakeRun()
    GitTreeEditor(fake).rebuild([entry("a.md")], {"x": b"1"})
    with_index = [call for call in fake.calls if call.index is not None]
    assert [call.args[0] for call in with_index] == ["read-tree", "update-index", "write-tree"]
    assert {call.index for call in with_index} == {with_index[0].index}
    assert all(call.folder_existed for call in with_index)
    folder = Path(str(with_index[0].index)).parent
    assert Path(tempfile.gettempdir()).resolve() in folder.resolve().parents
    assert not folder.exists()


@pytest.mark.parametrize("failing", ["read-tree", "hash-object", "update-index", "write-tree"])
def test_the_temporary_folder_is_removed_when_a_call_fails(failing: str) -> None:
    fake = FakeRun(fail_on=failing)
    with pytest.raises(GitError):
        GitTreeEditor(fake).rebuild([entry("a.md")], {"x": b"1"})
    folders = {Path(call.index).parent for call in fake.calls if call.index is not None}
    assert folders
    assert not any(folder.exists() for folder in folders)


@pytest.mark.parametrize("output", [b"", b"not an id\n", b"AB" * 20, b"ab" * 19, b"\xff" * 40])
def test_a_tree_answer_that_is_not_an_object_id_is_a_git_error(output: bytes) -> None:
    with pytest.raises(GitError) as caught:
        GitTreeEditor(FakeRun(tree_output=output)).rebuild([entry("a.md")], {})
    assert (caught.value.verb, caught.value.returncode) == ("write-tree", 0)


HOSTILE_PATHS = [
    "../x",
    "/abs",
    "-opt",
    "a//b",
    "a/./b",
    "a/../b",
    "a\nb",
    "a\0b",
    "",
    ".",
    "x" * 5000,
]


@pytest.mark.parametrize("path", HOSTILE_PATHS)
def test_a_hostile_path_is_refused_before_any_process(path: str) -> None:
    fake = FakeRun()
    refused(GitTreeEditor(fake), fake, [entry(path)], {}, "path refused")
    refused(GitTreeEditor(fake), fake, [entry("ok.md")], {path: b"x"}, "path refused")


@pytest.mark.parametrize(
    "bad",
    [
        entry("a", "100664"),
        entry("a", "040000", kind="tree"),
        entry("a", "644"),
        entry("a", FILE, "AA" * 20),
        entry("a", FILE, "aa" * 19),
        entry("a", FILE, ""),
        entry("a", FILE, kind="tree"),
        entry("a", FILE, kind="commit"),
        entry("a", GITLINK, kind="blob"),
    ],
)
def test_a_bad_mode_id_or_kind_is_refused_before_any_process(bad: TreeEntry) -> None:
    fake = FakeRun()
    refused(GitTreeEditor(fake), fake, [entry("ok.md"), bad], {}, "tree entry refused")


@pytest.mark.parametrize(
    ("entries", "extra"),
    [
        ([entry("a.md"), entry("a.md", EXEC)], {}),
        ([entry("a.md")], {"a.md": b"x"}),
        ([entry("a"), entry("a/b")], {}),
        ([entry("docs")], {"docs/new.md": b"x"}),
        ([entry("a/b/c.md")], {"a/b": b"x"}),
    ],
)
def test_a_duplicate_path_and_a_file_that_is_also_a_folder_are_refused(
    entries: list[TreeEntry], extra: dict[str, bytes]
) -> None:
    fake = FakeRun()
    refused(GitTreeEditor(fake), fake, entries, extra, "tree refused")


def test_more_than_the_entry_limit_is_refused_before_any_process() -> None:
    fake = FakeRun()
    many = [entry(f"f{number}.md") for number in range(MAX_TREE_ENTRIES)]
    refused(GitTreeEditor(fake), fake, [*many, entry("one-more.md")], {}, "tree refused")
    refused(GitTreeEditor(fake), fake, many, {"one-more.md": b"x"}, "tree refused")


# --- branch names and the move error -------------------------------------------------------------

DOMAIN, CORE, ALWAYS_ON = Tier.DOMAIN.value, Tier.CORE.value, Tier.ALWAYS_ON.value


@pytest.mark.parametrize(
    ("kind", "tiers", "expected"),
    [
        ("graduate", (DOMAIN, CORE), "yakiire/graduate-lint-guard-domain-to-core"),
        ("graduate", (CORE, ALWAYS_ON), "yakiire/graduate-lint-guard-core-to-always-on"),
        ("demote", (ALWAYS_ON, CORE), "yakiire/demote-lint-guard-always-on-to-core"),
        ("demote", (CORE, DOMAIN), "yakiire/demote-lint-guard-core-to-domain"),
        ("retire", (None, None), "yakiire/retire-lint-guard"),
        ("retire", (DOMAIN, CORE), "yakiire/retire-lint-guard"),
    ],
)
def test_the_branch_name_of_a_move(
    kind: MoveKind, tiers: tuple[str | None, str | None], expected: str
) -> None:
    assert branch_name(kind, "lint-guard", *tiers) == expected


@pytest.mark.parametrize(
    "plugin",
    ["../evil", "a/b", "-x", "A B", "", "x..y", "x.lock", "a\nb", "Upper", "a_b", "x" * 65],
)
def test_a_hostile_plugin_is_refused(plugin: str) -> None:
    with pytest.raises(GitRefusal):
        branch_name("graduate", plugin, DOMAIN, CORE)
    with pytest.raises(GitRefusal):
        branch_name("retire", plugin)


@pytest.mark.parametrize("tier", ["a/b", "../x", "-x", "", "Core", "a b", "x" * 33])
def test_a_hostile_tier_is_refused(tier: str) -> None:
    with pytest.raises(GitRefusal):
        branch_name("demote", "p", tier, CORE)
    with pytest.raises(GitRefusal):
        branch_name("demote", "p", CORE, tier)


@pytest.mark.parametrize("tiers", [(None, None), (CORE, None), (None, CORE)])
def test_a_move_without_both_tiers_and_an_unknown_kind_are_move_errors(
    tiers: tuple[str | None, str | None],
) -> None:
    kinds: tuple[MoveKind, MoveKind] = ("graduate", "demote")
    for kind in kinds:
        with pytest.raises(MoveError):
            branch_name(kind, "p", *tiers)
    with pytest.raises(MoveError):
        branch_name(cast(MoveKind, "promote"), "p", *tiers)


def test_a_move_error_is_a_market_error_with_exit_code_2() -> None:
    assert issubclass(MoveError, MarketError)
    assert exit_code_of(MoveError("x")) == 2


# --- real git ---------------------------------------------------------------------------------

OLD, NEW = "plugins/domain/area/p/", "plugins/core/p/"
SUBMODULE_ID = "ab" * 20
CRLF = b"---\r\nname: p\r\n---\r\nwindows\r\nlines\r\n"
WORLD_FILES: dict[str, tuple[str, bytes]] = {
    "README.md": (FILE, b"readme\n"),
    "a.txt": (FILE, b"sorts before the folder a\n"),
    "a/inner.txt": (FILE, b"inner\n"),
    OLD + "SKILL.md": (FILE, CRLF),
    OLD + "run.sh": (EXEC, b"#!/bin/sh\necho run\n"),
    OLD + "link": (LINK, b"SKILL.md"),
    OLD + "my notes.md": (FILE, b"a space in the path\n"),
    OLD + "n\u00e4me-\u00fc.md": (FILE, b"non-ascii\n"),
    OLD + "deep/er/x.txt": (FILE, b"x\n"),
    "vendor/sub": (GITLINK, SUBMODULE_ID.encode()),
}


@dataclass(frozen=True, slots=True)
class World:
    repo: gitrepo.Repo
    commit: str
    ids: Mapping[str, tuple[str, str]]  # path -> (mode, object id)
    runner: SubprocessGit


def build_commit(
    repo: gitrepo.Repo, files: Mapping[str, tuple[str, bytes]]
) -> tuple[str, dict[str, tuple[str, str]]]:
    """A commit of `files` (path -> mode, payload) built with `--cacheinfo`, not with the editor."""
    ids: dict[str, tuple[str, str]] = {}
    for path, (mode, payload) in files.items():
        if mode == GITLINK:
            ids[path] = (mode, payload.decode("ascii"))
        else:
            stored = gitrepo.git_ok(
                repo, ["hash-object", "-w", "--stdin", "--no-filters"], stdin=payload
            )
            ids[path] = (mode, stored.decode("ascii").strip())
    index = {INDEX_VARIABLE: str(Path(tempfile.mkdtemp(dir=repo.scratch)) / "index")}
    gitrepo.git_ok(repo, ["read-tree", "--empty"], env_extra=index)
    for path in sorted(ids):
        mode, oid = ids[path]
        gitrepo.git_ok(
            repo, ["update-index", "--add", "--cacheinfo", f"{mode},{oid},{path}"], env_extra=index
        )
    tree = gitrepo.git_ok(repo, ["write-tree"], env_extra=index).decode("ascii").strip()
    stamp = gitrepo.timestamp_text(WHEN)
    person = {
        "GIT_AUTHOR_NAME": gitrepo.AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_NAME": gitrepo.AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": gitrepo.AUTHOR_EMAIL,
        "GIT_COMMITTER_DATE": stamp,
    }
    commit = gitrepo.git_ok(
        repo, ["commit-tree", "-m", "world", "--end-of-options", tree], env_extra=person
    )
    return commit.decode("ascii").strip(), ids


def oracle_tree(files: Mapping[str, tuple[str, str]]) -> str:
    """The id of the tree of path -> (mode, id), from the object text alone, in git's order (a
    folder sorts as if its name ended in a slash)."""
    rows: list[tuple[bytes, bytes, str, str]] = []
    folders: dict[str, dict[str, tuple[str, str]]] = {}
    for path, item in files.items():
        head, separator, rest = path.partition("/")
        if separator:
            folders.setdefault(head, {})[rest] = item
        else:
            rows.append((head.encode(), head.encode(), item[0], item[1]))
    for name, inner in folders.items():
        rows.append((name.encode() + b"/", name.encode(), FOLDER, oracle_tree(inner)))
    body = b"".join(
        mode.encode() + b" " + name + b"\0" + bytes.fromhex(oid)
        for _, name, mode, oid in sorted(rows)
    )
    return gitrepo.oid_of("tree", body)


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> World:
    repo = gitrepo.make_repo(tmp_path_factory.mktemp("tree"))
    commit, ids = build_commit(repo, WORLD_FILES)
    return World(repo, commit, ids, SubprocessGit(repo.git_dir, env=repo.env))


@dataclass
class Recording:
    """A GitRun over the real GitExec that notes the verb and the temporary index of each call."""

    inner: GitExec
    verbs: list[str] = field(default_factory=list)
    indexes: list[Path] = field(default_factory=list)

    def run(
        self,
        args: Sequence[str],
        *,
        stdin: bytes | None = None,
        env_extra: Mapping[str, str] | None = None,
    ) -> bytes:
        self.verbs.append(args[0])
        if env_extra and INDEX_VARIABLE in env_extra:
            self.indexes.append(Path(env_extra[INDEX_VARIABLE]))
        return self.inner.run(args, stdin=stdin, env_extra=env_extra)


def editor_of(world: World) -> tuple[GitTreeEditor, Recording]:
    recording = Recording(GitExec(world.repo.git_dir, env=world.repo.env))
    return GitTreeEditor(recording), recording


def tree_of_commit(world: World, commit: str) -> str:
    text = gitrepo.git_ok(world.repo, ["cat-file", "-p", "--", commit]).decode("utf-8")
    return text.splitlines()[0].removeprefix("tree ")


def listing(world: World, tree: str) -> dict[str, tuple[str, str]]:
    return {item.path: (item.mode, item.oid) for item in world.runner.ls_tree(tree)}


@pytest.mark.git
def test_rebuilding_the_listing_of_a_commit_gives_the_tree_of_that_commit(world: World) -> None:
    editor, recording = editor_of(world)
    entries = world.runner.ls_tree(world.commit)
    assert {item.path for item in entries} == set(WORLD_FILES)
    rebuilt = editor.rebuild(entries, {})
    assert rebuilt == tree_of_commit(world, world.commit) == oracle_tree(world.ids)
    assert recording.verbs == ["read-tree", "update-index", "write-tree"]


@pytest.mark.git
def test_a_moved_folder_keeps_every_id_mode_and_byte(world: World) -> None:
    editor, _ = editor_of(world)
    moved = [
        TreeEntry(item.mode, item.kind, item.oid, item.size, NEW + item.path.removeprefix(OLD))
        if item.path.startswith(OLD)
        else item
        for item in world.runner.ls_tree(world.commit)
    ]
    expected = {
        (NEW + path.removeprefix(OLD) if path.startswith(OLD) else path): item
        for path, item in world.ids.items()
    }
    tree = editor.rebuild(moved, {})
    assert tree == oracle_tree(expected)
    assert listing(world, tree) == expected
    assert listing(world, tree)[NEW + "run.sh"][0] == EXEC
    assert listing(world, tree)[NEW + "link"][0] == LINK
    assert listing(world, tree)["vendor/sub"] == (GITLINK, SUBMODULE_ID)
    assert world.runner.show(tree, NEW + "SKILL.md", max_bytes=1024) == CRLF


@pytest.mark.git
def test_an_extra_file_is_added_with_mode_100644(world: World) -> None:
    editor, recording = editor_of(world)
    extra = {"evidence/move.json": b'{"ok": true}\n'}
    tree = editor.rebuild(world.runner.ls_tree(world.commit), extra)
    blob = gitrepo.oid_of("blob", extra["evidence/move.json"])
    assert tree == oracle_tree({**world.ids, "evidence/move.json": (FILE, blob)})
    assert listing(world, tree)["evidence/move.json"] == (FILE, blob)
    assert (
        world.runner.show(tree, "evidence/move.json", max_bytes=64) == extra["evidence/move.json"]
    )
    assert recording.verbs == ["read-tree", "hash-object", "update-index", "write-tree"]


@pytest.mark.git
def test_the_temporary_index_is_outside_the_git_dir_and_gone_afterwards(world: World) -> None:
    editor, recording = editor_of(world)
    editor.rebuild(world.runner.ls_tree(world.commit), {})
    assert len(set(recording.indexes)) == 1
    folder = recording.indexes[0].parent
    assert world.repo.git_dir not in folder.parents
    assert Path(tempfile.gettempdir()).resolve() in folder.resolve().parents
    assert not folder.exists()
    assert not (world.repo.git_dir / "index").exists()


@pytest.mark.git
def test_an_ambient_git_index_file_is_not_used_and_not_written(
    world: World, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    planted = tmp_path / "planted-index"
    monkeypatch.setenv(INDEX_VARIABLE, str(planted))
    editor, _ = editor_of(world)
    tree = editor.rebuild(world.runner.ls_tree(world.commit), {})
    assert tree == oracle_tree(world.ids)
    assert not planted.exists()
    assert not (world.repo.git_dir / "index").exists()


@pytest.mark.git
def test_a_failing_real_call_is_a_git_error_and_leaves_no_folder(world: World) -> None:
    editor, recording = editor_of(world)
    missing = entry("ghost.md", FILE, "ee" * 20)
    with pytest.raises(GitError) as caught:
        editor.rebuild([missing], {})
    assert caught.value.verb == "write-tree"
    assert not recording.indexes[0].parent.exists()

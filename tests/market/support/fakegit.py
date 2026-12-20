"""An in-memory git repository that implements the read side of `GitRunner` (contract C10).

The fake keeps real git objects: a blob, tree or commit id is the SHA-1 of the same bytes git
hashes, so a listing from the fake and one from `git ls-tree` agree for the same content. Trees
are stored in git's own order and layout, which is also what the later write operations of this
fake (unit U20) build on: they add objects through `_store`, trees through `_write_tree` and refs
through `_refs`.

This unit implements `rev_parse`, `show`, `ls_tree` and `diff_name_status`. The fake runs no
process and opens no socket. Every call validates its ref and path first, as the real runner does,
and a ref or path that does not exist fails as a failed git call would: `GitError(verb, 128)`.
"""

import hashlib
from collections.abc import Iterator, Mapping
from typing import Final, Self

from yakiire.market.errors import GitError
from yakiire.market.git_port import (
    HEAD_REF,
    DiffEntry,
    TreeEntry,
    TreeFile,
    validate_ref,
    validate_repo_path,
)

FILE_MODE: Final = "100644"
EXECUTABLE_MODE: Final = "100755"
TREE_MODE_RAW: Final = "40000"
FAILED_GIT_EXIT: Final = 128
OVER_LIMIT_EXIT: Final = 1
OBJECT_ID_BYTES: Final = 20
FAKE_PERSON: Final = "Fake Author <fake@example.invalid>"
FAKE_TIMESTAMP: Final = 1_700_000_000

TreeNode = tuple[str, str]  # (raw mode, object id)


def _encode_tree(entries: Mapping[str, TreeNode]) -> bytes:
    """A tree object: entries sorted as git sorts them (a tree compares as its name plus `/`)."""

    def sort_key(name: str) -> bytes:
        suffix = b"/" if entries[name][0] == TREE_MODE_RAW else b""
        return name.encode("utf-8") + suffix

    parts = []
    for name in sorted(entries, key=sort_key):
        mode, oid = entries[name]
        parts.append(mode.encode("ascii") + b" " + name.encode("utf-8") + b"\x00")
        parts.append(bytes.fromhex(oid))
    return b"".join(parts)


def _decode_tree(content: bytes) -> list[tuple[str, str, str]]:
    """The `(raw mode, name, object id)` entries of a tree object, in stored order."""
    entries = []
    position = 0
    while position < len(content):
        space = content.index(b" ", position)
        nul = content.index(b"\x00", space)
        oid_end = nul + 1 + OBJECT_ID_BYTES
        entries.append(
            (
                content[position:space].decode("ascii"),
                content[space + 1 : nul].decode("utf-8"),
                content[nul + 1 : oid_end].hex(),
            )
        )
        position = oid_end
    return entries


def _as_file(value: bytes | TreeFile) -> TreeFile:
    return value if isinstance(value, TreeFile) else TreeFile(value)


class FakeGit:
    """A repository held in memory; build it with `FakeGit.with_commits`."""

    def __init__(self) -> None:
        self._objects: dict[str, tuple[str, bytes]] = {}
        self._refs: dict[str, str] = {}
        self._head: str | None = None

    @classmethod
    def with_commits(
        cls,
        commits: Mapping[str, Mapping[str, bytes | TreeFile]],
        *,
        head: str | None = None,
    ) -> Self:
        """One root commit per ref, each holding exactly the files given for it.

        `HEAD` resolves to the last ref given, or to `head` when that is named.
        """
        repo = cls()
        for ref, files in commits.items():
            validate_ref(ref)
            if ref == HEAD_REF:
                raise ValueError("HEAD is not a ref name to create")
            tree = repo._write_tree({path: _as_file(value) for path, value in files.items()})
            body = (
                f"tree {tree}\nauthor {FAKE_PERSON} {FAKE_TIMESTAMP} +0000\n"
                f"committer {FAKE_PERSON} {FAKE_TIMESTAMP} +0000\n\n{ref}\n"
            )
            repo._refs[ref] = repo._store("commit", body.encode("utf-8"))
        names = list(commits)
        chosen = head if head is not None else (names[-1] if names else None)
        if chosen is not None:
            repo._head = repo._refs[chosen]
        return repo

    # -- objects -----------------------------------------------------------------------------

    def _store(self, kind: str, content: bytes) -> str:
        header = f"{kind} {len(content)}".encode("ascii") + b"\x00"
        oid = hashlib.sha1(header + content, usedforsecurity=False).hexdigest()
        self._objects[oid] = (kind, content)
        return oid

    def _write_tree(self, files: Mapping[str, TreeFile]) -> str:
        entries: dict[str, TreeNode] = {}
        nested: dict[str, dict[str, TreeFile]] = {}
        for path, file in files.items():
            validate_repo_path(path)
            name, separator, rest = path.partition("/")
            if separator:
                nested.setdefault(name, {})[rest] = file
            else:
                mode = EXECUTABLE_MODE if file.executable else FILE_MODE
                entries[name] = (mode, self._store("blob", file.data))
        if entries.keys() & nested.keys():
            raise ValueError("a path is both a file and a folder")
        for name, below in nested.items():
            entries[name] = (TREE_MODE_RAW, self._write_tree(below))
        return self._store("tree", _encode_tree(entries))

    def _commit_of(self, ref: str, verb: str) -> str:
        validate_ref(ref)
        if ref == HEAD_REF:
            found = self._head
        elif ref in self._refs:
            found = self._refs[ref]
        else:
            found = ref if self._objects.get(ref, ("", b""))[0] == "commit" else None
        if found is None:
            raise GitError(verb, FAILED_GIT_EXIT, "unknown revision")
        return found

    def _tree_of(self, ref: str, verb: str) -> str:
        first_line = self._objects[self._commit_of(ref, verb)][1].split(b"\n", 1)[0]
        return first_line.decode("ascii").removeprefix("tree ")

    def _find(self, tree: str, path: str) -> TreeNode | None:
        """The `(raw mode, object id)` at a path below a tree, or None when there is none."""
        node: TreeNode = (TREE_MODE_RAW, tree)
        for part in path.split("/"):
            if node[0] != TREE_MODE_RAW:
                return None
            below = {name: (mode, oid) for mode, name, oid in self._read_tree(node[1])}
            found = below.get(part)
            if found is None:
                return None
            node = found
        return node

    def _read_tree(self, tree: str) -> list[tuple[str, str, str]]:
        return _decode_tree(self._objects[tree][1])

    def _walk(self, tree: str, prefix: str) -> Iterator[TreeEntry]:
        for mode, name, oid in self._read_tree(tree):
            if mode == TREE_MODE_RAW:
                yield from self._walk(oid, f"{prefix}{name}/")
            else:
                content = self._objects[oid][1]
                yield TreeEntry(mode, "blob", oid, len(content), f"{prefix}{name}")

    # -- the GitRunner operations of this unit ---------------------------------------------------

    def rev_parse(self, ref: str) -> str:
        return self._commit_of(ref, "rev-parse")

    def show(self, ref: str, path: str, *, max_bytes: int) -> bytes:
        found = self._find(self._tree_of(ref, "show"), validate_repo_path(path))
        if found is None or found[0] == TREE_MODE_RAW:
            raise GitError("show", FAILED_GIT_EXIT, "path is not a file at that ref")
        data = self._objects[found[1]][1]
        if len(data) > max_bytes:
            raise GitError("show", OVER_LIMIT_EXIT, "output over the byte limit")
        return data

    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        tree = self._tree_of(ref, "ls-tree")
        if subpath is not None:
            found = self._find(tree, validate_repo_path(subpath))
            if found is None or found[0] != TREE_MODE_RAW:
                raise GitError("ls-tree", FAILED_GIT_EXIT, "path is not a tree at that ref")
            tree = found[1]
        return tuple(self._walk(tree, ""))

    def diff_name_status(self, base: str, head: str) -> tuple[DiffEntry, ...]:
        before = {e.path: (e.mode, e.oid) for e in self._walk(self._tree_of(base, "diff"), "")}
        after = {e.path: (e.mode, e.oid) for e in self._walk(self._tree_of(head, "diff"), "")}
        changes = []
        for path in sorted(before.keys() | after.keys()):
            if path not in after:
                changes.append(DiffEntry("D", path))
            elif path not in before:
                changes.append(DiffEntry("A", path))
            elif before[path] != after[path]:
                changes.append(DiffEntry("M", path))
        return tuple(changes)

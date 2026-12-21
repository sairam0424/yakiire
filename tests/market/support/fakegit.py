"""An in-memory git repository that implements the whole `GitRunner` port (contract C10).

The fake keeps real git objects: a blob, tree or commit id is the SHA-1 of the same bytes git
hashes, so a listing, a tree id or a commit id from the fake and from real git agree for the same
content, identity, date and message. Trees are stored in git's own order (a folder sorts as its
name plus `/`). `tests/market/test_gitrunner_fake.py` runs one contract body against
`SubprocessGit` and this fake; the real runner is the spec, so a divergence is fixed here.

Every operation validates its ref, path, tag name, message, identity and date first, as the real
runner does, and a ref or path that does not exist fails as a failed git call would:
`GitError(verb, 128)` with the verb of the real call. The fake runs no process and opens no socket;
`archive_to` writes files below `dest` with plain file calls.

Known divergence, pinned by `test_git_port.py` and not edited here: when the real runner refuses an
answer that git gave (`show` of a folder, `show` over `max_bytes`) it raises `GitError` with the
exit status 0, while this fake keeps 128 and 1. The type, the verb and the text form are the same.

Build a repository with `FakeGit.with_commits` (one root commit per ref) or `FakeGit.from_files`
(one commit), grow it with `write_tree`, `commit_tree`, `create_tag` and `set_ref`.
"""

import hashlib
import os
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Self

from yakiire.market.errors import GitError
from yakiire.market.git_port import (
    HEAD_REF,
    ArchiveCaps,
    ArchiveResult,
    DiffEntry,
    GitRefusal,
    Identity,
    TreeEntry,
    TreeFile,
    validate_ref,
    validate_repo_path,
    validate_tag_name,
)

FILE_MODE: Final = "100644"
EXECUTABLE_MODE: Final = "100755"
LINK_MODE: Final = "120000"
TREE_MODE_RAW: Final = "40000"
EXTRACTED_FILE_PERMISSIONS: Final = 0o644
EXTRACTED_EXECUTABLE_PERMISSIONS: Final = 0o755
FAILED_GIT_EXIT: Final = 128
OVER_LIMIT_EXIT: Final = 1
REFUSED_ANSWER_EXIT: Final = 0
OBJECT_ID_BYTES: Final = 20
FAKE_IDENTITY: Final = Identity("Fake Author", "fake@example.invalid")
FAKE_WHEN: Final = datetime.fromtimestamp(1_700_000_000, UTC)

MESSAGE_REFUSED: Final = "message refused"
IDENTITY_REFUSED: Final = "identity refused"
DATE_REFUSED: Final = "date refused"
FORBIDDEN_IDENTITY_CHARS: Final = frozenset("<>")
# What git strips from both ends of a name and an e-mail: controls, blank, commas, colons,
# semicolons, angle brackets and quotes (a dot stays).
IDENT_CRUD: Final = "".join(chr(code) for code in range(33)) + ",:;<>\"\\'"

TreeNode = tuple[str, str]  # (raw mode, object id)


@dataclass(frozen=True, slots=True)
class Symlink:
    """A symbolic link to put in a tree: git stores its target as the content of a mode 120000
    entry."""

    target: str


FileSpec = bytes | TreeFile | Symlink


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


def _mode_and_data(value: FileSpec) -> tuple[str, bytes]:
    if isinstance(value, Symlink):
        return LINK_MODE, value.target.encode("utf-8")
    if isinstance(value, TreeFile):
        return (EXECUTABLE_MODE if value.executable else FILE_MODE), value.data
    return FILE_MODE, value


def _checked_message(message: str) -> None:
    """The refusals of the real runner: empty, a leading dash, a NUL or a lone surrogate."""
    try:
        message.encode("utf-8")
    except UnicodeEncodeError:
        raise GitRefusal(MESSAGE_REFUSED) from None
    if not message or message.startswith("-") or "\x00" in message:
        raise GitRefusal(MESSAGE_REFUSED)


def _is_plain_person_text(text: str) -> bool:
    return bool(text) and text.isprintable() and not FORBIDDEN_IDENTITY_CHARS.intersection(text)


def _git_date(when: datetime) -> str:
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError("when must be a timezone-aware datetime")
    epoch = int(when.astimezone(UTC).timestamp())
    if epoch < 0:
        raise GitRefusal(DATE_REFUSED)
    return f"{epoch} +0000"


def _person(identity: Identity, when: datetime) -> str:
    """`Name <email> epoch +0000` as git writes it: the ends of name and e-mail lose their crud
    (blanks, commas, quotes...) and a name that is nothing but crud is a failed commit."""
    if not (_is_plain_person_text(identity.name) and _is_plain_person_text(identity.email)):
        raise GitRefusal(IDENTITY_REFUSED)
    stamp = _git_date(when)
    name = identity.name.strip(IDENT_CRUD)
    if not name:
        raise GitError("commit-tree", FAILED_GIT_EXIT, "empty ident name")
    return f"{name} <{identity.email.strip(IDENT_CRUD)}> {stamp}"


def _name_key(name: str) -> str:
    """The name as a case-insensitive, normalization-insensitive filesystem sees it."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", name).casefold())


def _refused_archive(reason: str) -> GitError:
    return GitError("archive", REFUSED_ANSWER_EXIT, reason)


class FakeGit:
    """A repository held in memory; build it with `FakeGit.with_commits` or `FakeGit.from_files`."""

    def __init__(self) -> None:
        self._objects: dict[str, tuple[str, bytes]] = {}
        self._refs: dict[str, str] = {}
        self._tags: dict[str, str] = {}
        self._head: str | None = None

    @classmethod
    def with_commits(
        cls,
        commits: Mapping[str, Mapping[str, FileSpec]],
        *,
        head: str | None = None,
        identity: Identity = FAKE_IDENTITY,
        when: datetime = FAKE_WHEN,
    ) -> Self:
        """One root commit per ref, each holding exactly the files given for it; its message is
        the ref name and its author, committer and date are `identity` and `when`.

        `HEAD` resolves to the last ref given, or to `head` when that is named.
        """
        repo = cls()
        for ref, files in commits.items():
            validate_ref(ref)
            if ref == HEAD_REF:
                raise ValueError("HEAD is not a ref name to create")
            flat = {validate_repo_path(path): repo._node(value) for path, value in files.items()}
            tree = repo._write_flat(flat)
            repo._refs[ref] = repo.commit_tree(tree, [], ref, identity=identity, when=when)
        names = list(commits)
        chosen = head if head is not None else (names[-1] if names else None)
        if chosen is not None:
            repo._head = repo._refs[chosen]
        return repo

    @classmethod
    def from_files(cls, files: Mapping[str, FileSpec], *, ref: str = "main") -> Self:
        """A repository of one root commit on `ref` (also `HEAD`) holding exactly `files`."""
        return cls.with_commits({ref: files})

    def set_ref(self, name: str, commit: str, *, head: bool = False) -> None:
        """Point the ref `name` at a commit (a ref, an id or a tag); `head` moves `HEAD` there too.

        This is the test counterpart of writing a ref file in a real repository.
        """
        validate_ref(name)
        if name == HEAD_REF:
            raise ValueError("HEAD is not a ref name to create")
        found = self._commit_of(commit, "rev-parse")
        self._refs[name] = found
        if head:
            self._head = found

    # -- objects -----------------------------------------------------------------------------

    def _store(self, kind: str, content: bytes) -> str:
        header = f"{kind} {len(content)}".encode("ascii") + b"\x00"
        oid = hashlib.sha1(header + content, usedforsecurity=False).hexdigest()
        self._objects[oid] = (kind, content)
        return oid

    def _node(self, value: FileSpec) -> TreeNode:
        mode, data = _mode_and_data(value)
        return mode, self._store("blob", data)

    def _write_flat(self, flat: Mapping[str, TreeNode]) -> str:
        """The tree of a flat `path -> (mode, id)` mapping, folders built as git builds them."""
        entries: dict[str, TreeNode] = {}
        nested: dict[str, dict[str, TreeNode]] = {}
        for path, node in flat.items():
            name, separator, rest = path.partition("/")
            if separator:
                nested.setdefault(name, {})[rest] = node
            else:
                entries[name] = node
        if entries.keys() & nested.keys():
            raise ValueError("a path is both a file and a folder")
        for name, below in nested.items():
            entries[name] = (TREE_MODE_RAW, self._write_flat(below))
        return self._store("tree", _encode_tree(entries))

    def _flat_tree(self, tree: str, prefix: str = "") -> dict[str, TreeNode]:
        flat: dict[str, TreeNode] = {}
        for mode, name, oid in self._read_tree(tree):
            if mode == TREE_MODE_RAW:
                flat.update(self._flat_tree(oid, f"{prefix}{name}/"))
            else:
                flat[f"{prefix}{name}"] = (mode, oid)
        return flat

    def _revision(self, ref: str) -> str | None:
        """The object a ref names: `HEAD`, an object id, a tag or a branch; None when none."""
        validate_ref(ref)
        if ref == HEAD_REF:
            return self._head
        if ref in self._objects:
            return ref
        return self._tags.get(ref) or self._refs.get(ref)

    def _kind_of(self, oid: str | None) -> str:
        return self._objects[oid][0] if oid is not None else ""

    def _commit_of(self, ref: str, verb: str) -> str:
        found = self._revision(ref)
        if found is None or self._kind_of(found) != "commit":
            raise GitError(verb, FAILED_GIT_EXIT, "unknown revision")
        return found

    def _tree_of(self, ref: str, verb: str) -> str:
        """The tree a tree-ish names: a tree id itself, a commit's tree, or that of a ref or tag."""
        found = self._revision(ref)
        kind = self._kind_of(found)
        if found is not None and kind == "tree":
            return found
        if found is not None and kind == "commit":
            first_line = self._objects[found][1].split(b"\n", 1)[0]
            return first_line.decode("ascii").removeprefix("tree ")
        raise GitError(verb, FAILED_GIT_EXIT, "unknown revision")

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

    def _members(self, tree: str, prefix: str) -> Iterator[tuple[str, str, str]]:
        """What `git archive` writes below a tree: every folder, file and link, folders first."""
        for mode, name, oid in self._read_tree(tree):
            full = f"{prefix}{name}"
            yield full, mode, oid
            if mode == TREE_MODE_RAW:
                yield from self._members(oid, f"{full}/")

    # -- the read operations ---------------------------------------------------------------------

    def rev_parse(self, ref: str) -> str:
        return self._commit_of(ref, "rev-parse")

    def show(self, ref: str, path: str, *, max_bytes: int) -> bytes:
        validate_ref(ref)
        validate_repo_path(path)
        if max_bytes < 0:
            raise ValueError("max_bytes must not be negative")
        found = self._find(self._tree_of(ref, "show"), path)
        if found is None or found[0] == TREE_MODE_RAW:
            raise GitError("show", FAILED_GIT_EXIT, "path is not a file at that ref")
        data = self._objects[found[1]][1]
        if len(data) > max_bytes:
            raise GitError("show", OVER_LIMIT_EXIT, "output over the byte limit")
        return data

    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        validate_ref(ref)
        if subpath is not None:
            validate_repo_path(subpath)
        tree = self._tree_of(ref, "ls-tree")
        if subpath is not None:
            found = self._find(tree, subpath)
            if found is None or found[0] != TREE_MODE_RAW:
                raise GitError("ls-tree", FAILED_GIT_EXIT, "path is not a tree at that ref")
            tree = found[1]
        return tuple(self._walk(tree, ""))

    def diff_name_status(self, base: str, head: str) -> tuple[DiffEntry, ...]:
        validate_ref(base)
        validate_ref(head)
        before = {e.path: e for e in self._walk(self._tree_of(base, "diff"), "")}
        after = {e.path: e for e in self._walk(self._tree_of(head, "diff"), "")}
        changes = []
        for path in sorted(before.keys() | after.keys()):
            if path not in after:
                changes.append(DiffEntry("D", path))
            elif path not in before:
                changes.append(DiffEntry("A", path))
            elif (before[path].mode, before[path].oid) != (after[path].mode, after[path].oid):
                changed_type = (before[path].mode == LINK_MODE) != (after[path].mode == LINK_MODE)
                changes.append(DiffEntry("T" if changed_type else "M", path))
        return tuple(changes)

    def archive_to(self, ref: str, subpath: str, dest: Path, caps: ArchiveCaps) -> ArchiveResult:
        validate_ref(ref)
        validate_repo_path(subpath)
        found = self._find(self._tree_of(ref, "archive"), subpath)
        if found is None or found[0] != TREE_MODE_RAW:
            raise GitError("archive", FAILED_GIT_EXIT, "path is not a tree at that ref")
        members = list(self._members(found[1], ""))
        files, total, links = self._check_archive(members, caps)
        dest.mkdir(parents=True, exist_ok=True)
        for name, mode, oid in members:
            target = dest / name
            if mode == TREE_MODE_RAW:
                target.mkdir(parents=True, exist_ok=True)
            elif mode != LINK_MODE:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(self._objects[oid][1])
                permissions = (
                    EXTRACTED_EXECUTABLE_PERMISSIONS
                    if mode == EXECUTABLE_MODE
                    else EXTRACTED_FILE_PERMISSIONS
                )
                os.chmod(target, permissions)
        return ArchiveResult(files=files, bytes=total, symlinks=tuple(sorted(links)))

    def _check_archive(
        self, members: Sequence[tuple[str, str, str]], caps: ArchiveCaps
    ) -> tuple[int, int, list[str]]:
        """The rules of the real extraction: the caps, and no two names that one case-insensitive
        or normalizing filesystem would merge. Returns the file count, the bytes and the links."""
        if len(members) > caps.max_files:
            raise _refused_archive("member count over the cap")
        keys: dict[str, str] = {}
        for name, _, _ in members:
            if keys.setdefault(_name_key(name), name) != name:
                raise _refused_archive("duplicate or conflicting member name")
        files = total = 0
        links: list[str] = []
        for name, mode, oid in members:
            if mode == LINK_MODE:
                links.append(name)
            elif mode != TREE_MODE_RAW:
                size = len(self._objects[oid][1])
                if size > caps.max_file_bytes:
                    raise _refused_archive("member over the file size cap")
                files += 1
                total += size
                if total > caps.max_total_bytes:
                    raise _refused_archive("files over the total size cap")
        return files, total, links

    # -- the local write operations --------------------------------------------------------------

    def hash_object(self, data: bytes) -> str:
        return self._store("blob", data)

    def write_tree(self, files: Mapping[str, TreeFile], *, base_tree: str | None = None) -> str:
        checked = [(validate_repo_path(path), files[path]) for path in sorted(files)]
        flat: dict[str, TreeNode] = {}
        if base_tree is not None:
            validate_ref(base_tree)
            flat.update(self._flat_tree(self._tree_of(base_tree, "read-tree")))
        for path, file in checked:
            flat[path] = self._node(file)
        try:
            return self._write_flat(flat)
        except ValueError:
            raise GitError("update-index", FAILED_GIT_EXIT, "path is a file and a folder") from None

    def commit_tree(
        self,
        tree: str,
        parents: Sequence[str],
        message: str,
        *,
        identity: Identity,
        when: datetime,
    ) -> str:
        validate_ref(tree)
        for parent in parents:
            validate_ref(parent)
        _checked_message(message)
        person = _person(identity, when)
        tree_id = self._revision(tree)
        if tree_id is None or self._kind_of(tree_id) != "tree":
            raise GitError("commit-tree", FAILED_GIT_EXIT, "not a tree object")
        parent_ids = list(dict.fromkeys(self._commit_of(p, "commit-tree") for p in parents))
        header = [f"tree {tree_id}", *(f"parent {oid}" for oid in parent_ids)]
        header += [f"author {person}", f"committer {person}"]
        ending = "" if message.endswith("\n") else "\n"
        body = "".join(f"{line}\n" for line in header) + f"\n{message}{ending}"
        return self._store("commit", body.encode("utf-8"))

    def tag_commit(self, name: str) -> str | None:
        validate_tag_name(name)
        target = self._tags.get(name)
        if target is None:
            return None
        if self._kind_of(target) != "commit":
            raise GitError("rev-parse", FAILED_GIT_EXIT, "tag does not name a commit")
        return target

    def create_tag(self, name: str, commit: str) -> None:
        validate_tag_name(name)
        target = self._revision(commit)
        if target is None:
            raise GitError("tag", FAILED_GIT_EXIT, "unknown revision")
        if name in self._tags:
            raise GitError("tag", FAILED_GIT_EXIT, "tag already exists")
        self._tags[name] = target

"""The tree editor and the move errors of graduate, demote and retire (milestone M3, blocker B2).

`core.proc` has no row for `git mv`, `add`, `commit`, `branch` or `switch`, so a tier move is built
in the object database: `GitTreeEditor.rebuild` writes a tree from a COMPLETE list of `TreeEntry`
(the shape `GitRunner.ls_tree` returns, already edited by the caller) plus a few new files, and the
caller commits that tree with `GitRunner.commit_tree` and publishes it by id. No branch ref is
created; `move_branch_name` is the name a pull request is opened from.

Three rules hold:

- Everything is checked before the first process. A path passes `validate_repo_path`; a mode is one
  of 100644, 100755, 120000 or 160000 and fits the kind of the entry (a submodule entry is a
  'commit', the rest are 'blob'); an id is 40 lowercase hex; a path that appears twice, or is a file
  in one entry and a folder in another, is refused; at most `MAX_TREE_ENTRIES` entries and files in
  all. A refusal is a `GitRefusal` whose text names the kind of the input, never the input.
- A blob that already exists is never read or written again: its id and mode go into the new tree as
  they were given, so a CRLF file, an executable, a symbolic link and a submodule entry survive a
  move byte for byte. Only the `extra` files (mode 100644) are written, with
  `hash-object -w --stdin --no-filters`.
- The tree is built in a temporary index file in a fresh private temporary folder (never inside the
  git directory, removed again on success and on failure), so the index of the repository and an
  ambient GIT_INDEX_FILE are never touched. The calls are `read-tree --empty`, one
  `update-index -z --index-info` with the stdin lines `MODE SP ID TAB PATH NUL`, and `write-tree`.
  `-z` stays BEFORE `--index-info`: git reads the stdin while it parses `--index-info`, so a `-z`
  that follows would be too late and the NUL-terminated lines would be misread. (`core.proc` takes
  both switches in either order, so only the tests catch a reorder.)

PROPOSALS: an `extra` path that is also the path of an entry is refused, not replaced (the caller
drops the old entry first); a hostile plugin or tier text is a `GitRefusal` like any hostile ref,
while a wrong use of the call (an unknown move kind, a missing tier) is a `MoveError`.
"""

import re
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, Literal, Protocol

from yakiire.market.errors import GitError, MarketError
from yakiire.market.git_port import GitRefusal, TreeEntry, validate_ref, validate_repo_path
from yakiire.market.layout import MK_KEBAB, PLUGIN_NAME_MAX
from yakiire.market.remote_port import GitRun

__all__ = [
    "MAX_TREE_ENTRIES",
    "GitTreeEditor",
    "MoveError",
    "MoveKind",
    "TreeEditor",
    "move_branch_name",
]

type MoveKind = Literal["graduate", "demote", "retire"]

MAX_TREE_ENTRIES: Final = 200_000
MAX_TIER_NAME_CHARS: Final = 32
GITLINK_MODE: Final = "160000"
BLOB_MODES: Final = frozenset(("100644", "100755", "120000"))
EXTRA_FILE_MODE: Final = "100644"
INDEX_FILE_VARIABLE: Final = "GIT_INDEX_FILE"
INDEX_FOLDER_PREFIX: Final = "yakiire-market-tree-"
INDEX_FILE_NAME: Final = "index"
REFUSED_ANSWER_RETURNCODE: Final = 0
BRANCH_PREFIX: Final = "yakiire/"

ENTRY_REFUSED: Final = "tree entry refused"
TREE_REFUSED: Final = "tree refused"
NAME_REFUSED: Final = "branch name refused"

_MK_OBJECT_ID: Final = re.compile(r"[0-9a-f]{40}")
_MOVE_KINDS: Final = frozenset(("graduate", "demote", "retire"))

type _Line = tuple[str, str, str]  # path, mode, object id


class MoveError(MarketError):
    """A tier move cannot be built: the input does not fit the kind of move. Exit code 2."""


def _kebab(text: str, limit: int) -> str:
    if len(text) <= limit and MK_KEBAB.fullmatch(text) is not None:
        return text
    raise GitRefusal(NAME_REFUSED)


def move_branch_name(
    kind: MoveKind,
    plugin: str,
    from_tier: str | None = None,
    to_tier: str | None = None,
) -> str:
    """`yakiire/<kind>-<plugin>-<from>-to-<to>`, and `yakiire/retire-<plugin>` for a retirement.

    The plugin and the tiers must be kebab-case (so a name can not add a `/` component or a dot),
    and the whole name passes `validate_ref`. A retirement has no tiers; any that are given are
    ignored. `MoveError` for an unknown kind or a graduation or demotion without both tiers.
    """
    if kind not in _MOVE_KINDS:
        raise MoveError("unknown move kind")
    name = _kebab(plugin, PLUGIN_NAME_MAX)
    if kind == "retire":
        return validate_ref(f"{BRANCH_PREFIX}retire-{name}")
    if from_tier is None or to_tier is None:
        raise MoveError(f"a {kind} needs a from tier and a to tier")
    source = _kebab(from_tier, MAX_TIER_NAME_CHARS)
    target = _kebab(to_tier, MAX_TIER_NAME_CHARS)
    return validate_ref(f"{BRANCH_PREFIX}{kind}-{name}-{source}-to-{target}")


class TreeEditor(Protocol):
    """What graduate, demote and retire need to write the tree of a tier move."""

    def rebuild(self, entries: Sequence[TreeEntry], extra: Mapping[str, bytes]) -> str:
        """The id of the tree of exactly `entries` plus the `extra` files (path to bytes)."""
        ...


def _object_id(output: bytes, verb: str) -> str:
    """The 40-hex id git printed; else a `GitError` with exit status 0 (git ended well, the answer
    was refused)."""
    try:
        text = output.decode("ascii").strip()
    except UnicodeDecodeError:
        text = ""
    if not _MK_OBJECT_ID.fullmatch(text):
        raise GitError(verb, REFUSED_ANSWER_RETURNCODE, "output is not an object id")
    return text


def _checked_entry(entry: TreeEntry) -> _Line:
    path = validate_repo_path(entry.path)
    is_gitlink = entry.mode == GITLINK_MODE
    kind_fits = entry.kind == ("commit" if is_gitlink else "blob")
    mode_known = is_gitlink or entry.mode in BLOB_MODES
    if not (mode_known and kind_fits and _MK_OBJECT_ID.fullmatch(entry.oid)):
        raise GitRefusal(ENTRY_REFUSED)
    return path, entry.mode, entry.oid


def _check_shape(paths: Sequence[str]) -> None:
    """Refuse a path that appears twice and a path that is a file and also holds files."""
    seen = set(paths)
    if len(seen) != len(paths):
        raise GitRefusal(TREE_REFUSED)
    for path in paths:
        folder = path
        while "/" in folder:
            folder = folder.rpartition("/")[0]
            if folder in seen:
                raise GitRefusal(TREE_REFUSED)


def _index_info(lines: Sequence[_Line]) -> bytes:
    """The stdin of `update-index -z --index-info`: `MODE SP ID TAB PATH NUL`, sorted by path."""
    records = sorted(
        (path.encode("utf-8", "surrogateescape"), mode, oid) for path, mode, oid in lines
    )
    return b"".join(f"{mode} {oid}\t".encode("ascii") + raw + b"\0" for raw, mode, oid in records)


class GitTreeEditor:
    """`TreeEditor` over a `GitRun` (`market.gitexec.GitExec` satisfies it)."""

    __slots__ = ("_run",)

    def __init__(self, run: GitRun) -> None:
        self._run = run

    def rebuild(self, entries: Sequence[TreeEntry], extra: Mapping[str, bytes]) -> str:
        """Write the tree of a COMPLETE entry list plus the extra files and return its id.

        Entries keep their mode and id exactly as given; the extra files are new blobs of mode
        100644. Raises `GitRefusal` for anything it refuses before a process starts and `GitError`
        when git fails or answers with something that is not an id.
        """
        if len(entries) + len(extra) > MAX_TREE_ENTRIES:
            raise GitRefusal(TREE_REFUSED)
        lines = [_checked_entry(entry) for entry in entries]
        added = [(validate_repo_path(path), extra[path]) for path in sorted(extra)]
        _check_shape([path for path, _, _ in lines] + [path for path, _ in added])
        with tempfile.TemporaryDirectory(prefix=INDEX_FOLDER_PREFIX) as folder:
            index = {INDEX_FILE_VARIABLE: str(Path(folder) / INDEX_FILE_NAME)}
            self._run.run(["read-tree", "--empty"], env_extra=index)
            for path, data in added:
                blob = self._run.run(["hash-object", "-w", "--stdin", "--no-filters"], stdin=data)
                lines.append((path, EXTRA_FILE_MODE, _object_id(blob, "hash-object")))
            if lines:
                self._run.run(
                    ["update-index", "-z", "--index-info"],
                    stdin=_index_info(lines),
                    env_extra=index,
                )
            output = self._run.run(["write-tree"], env_extra=index)
        return _object_id(output, "write-tree")

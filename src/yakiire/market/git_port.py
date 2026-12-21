"""The git port of the marketplace: the operations it needs, their value types and the validators.

This module is pure. It starts no process and imports nothing outside the standard library and
`yakiire.market.errors`; the one implementation that runs git is `gitexec` (a later unit), and the
tests use an in-memory fake. Milestone M1 has no push and no fetch, so the port has none either.

Every value that reaches git is checked here first, before any process exists:

- `validate_ref` accepts a full object id, `HEAD` or a plain ref name, and nothing else;
- `validate_repo_path` accepts a relative posix path without empty, `.` or `..` segments;
- `validate_tag_name` accepts only `<kebab plugin>--v<X.Y.Z>`.

A refusal is a `GitRefusal`, a `GitError` whose text is the kind of the input and the word
"refused" (for example "ref refused") and never the value itself (contract C5). Callers that catch
`GitError` see a refusal as well. `GitError` itself needs a verb and an exit status, so a refusal,
which has neither, is its own small subclass.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final, Literal, Protocol

from yakiire.market.errors import GitError

__all__ = [
    "DEFAULT_MAX_FILES",
    "DEFAULT_MAX_FILE_BYTES",
    "DEFAULT_MAX_TOTAL_BYTES",
    "HEAD_REF",
    "MAX_PATH_BYTES",
    "MAX_REF_CHARS",
    "ArchiveCaps",
    "ArchiveResult",
    "DiffEntry",
    "GitRefusal",
    "GitRunner",
    "Identity",
    "TreeEntry",
    "TreeFile",
    "validate_ref",
    "validate_repo_path",
    "validate_tag_name",
]

HEAD_REF: Final = "HEAD"
MAX_REF_CHARS: Final = 255
MAX_PATH_BYTES: Final = 4096
MAX_PLUGIN_NAME_CHARS: Final = 64
REFUSED_RETURNCODE: Final = -1

# The archive limits of contract C9; a configuration may only lower them.
DEFAULT_MAX_FILES: Final = 10_000
DEFAULT_MAX_FILE_BYTES: Final = 20 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES: Final = 100 * 1024 * 1024

REF_REFUSED: Final = "ref refused"
PATH_REFUSED: Final = "path refused"
TAG_REFUSED: Final = "tag name refused"

_MK_OBJECT_ID: Final = re.compile(r"[0-9a-f]{40}")
_MK_REF_NAME: Final = re.compile(rf"[A-Za-z0-9._/-]{{1,{MAX_REF_CHARS}}}")
_MK_TAG_NAME: Final = re.compile(
    r"(?P<plugin>[a-z0-9]+(?:-[a-z0-9]+)*)"
    r"--v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
)


class GitRefusal(GitError):
    """An input was refused before any process started. The text never holds the input."""

    def __init__(self, message: str) -> None:
        super().__init__("validate", REFUSED_RETURNCODE)
        self.args = (message,)


def _is_ref_component(part: str) -> bool:
    return bool(part) and part[0] not in ".-" and not part.endswith(".lock")


def validate_ref(ref: str) -> str:
    """The ref when it is a 40-hex object id, `HEAD` or a safe ref name; else `GitRefusal`.

    A name has 1 to 255 characters from `A-Za-z0-9._/-`, every `/` component is non-empty, does
    not start with `.` or `-` and does not end in `.lock`, and the name holds no `..`. The
    character set already rules out `@{`, a colon, a caret, a tilde, wildcards, whitespace and
    control characters, and the rule on components rules out a leading `-`, a leading or
    trailing `/` and `//`.
    """
    if ref == HEAD_REF or _MK_OBJECT_ID.fullmatch(ref):
        return ref
    if (
        _MK_REF_NAME.fullmatch(ref)
        and ".." not in ref
        and all(_is_ref_component(part) for part in ref.split("/"))
    ):
        return ref
    raise GitRefusal(REF_REFUSED)


def _byte_length(text: str) -> int | None:
    """The UTF-8 length of the text (escaped bytes count once), or None when it has no form."""
    try:
        return len(text.encode("utf-8", "surrogateescape"))
    except UnicodeEncodeError:
        return None


def validate_repo_path(path: str) -> str:
    """The path when it is a relative posix path git can be asked about; else `GitRefusal`.

    No empty, `.` or `..` segment, no NUL or newline, at most 4096 bytes, and it does not start
    with `-` or `/`. The length is counted in bytes (PROPOSAL: the spec says 4096 and does not
    say of what, bytes are the stricter reading).
    """
    length = _byte_length(path)
    if (
        length is None
        or length > MAX_PATH_BYTES
        or path.startswith(("-", "/"))
        or "\x00" in path
        or "\n" in path
        or any(segment in ("", ".", "..") for segment in path.split("/"))
    ):
        raise GitRefusal(PATH_REFUSED)
    return path


def validate_tag_name(name: str) -> str:
    """The name when it is `<kebab plugin>--v<X.Y.Z>`; else `GitRefusal`.

    The plugin is kebab-case of 1 to 64 characters, so the double hyphen of `--v` can not be part
    of it, and each number of the version is a plain integer without a leading zero.
    """
    match = _MK_TAG_NAME.fullmatch(name)
    if match is None or len(match.group("plugin")) > MAX_PLUGIN_NAME_CHARS:
        raise GitRefusal(TAG_REFUSED)
    return name


@dataclass(frozen=True, slots=True)
class TreeEntry:
    """One line of `git ls-tree -r -l`: a path below a tree, with its mode, kind, id and size."""

    mode: str
    kind: Literal["blob", "tree", "commit"]
    oid: str
    size: int | None
    path: str


@dataclass(frozen=True, slots=True)
class DiffEntry:
    """One line of `git diff --name-status`: added, deleted, modified or type changed."""

    status: Literal["A", "D", "M", "T"]
    path: str


@dataclass(frozen=True, slots=True)
class ArchiveCaps:
    """The limits an archive extraction must keep (contract C9)."""

    max_files: int = DEFAULT_MAX_FILES
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES


@dataclass(frozen=True, slots=True)
class ArchiveResult:
    """What an extraction wrote: the file count, the byte total and the links it met."""

    files: int
    bytes: int
    symlinks: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Identity:
    """The name and the e-mail a commit is written under."""

    name: str
    email: str


@dataclass(frozen=True, slots=True)
class TreeFile:
    """The content of one file of a tree to write, and whether it is executable."""

    data: bytes
    executable: bool = False


class GitRunner(Protocol):
    """The git operations of milestone M1, read and local write; no push and no fetch.

    Every method refuses a hostile ref, path or tag name with `GitRefusal` before any process,
    and turns a failed git call into `GitError` (a `GitError` with its text 'git <verb> failed
    (exit N)'). No method shells out through a shell, and no value is ever part of a message.
    """

    def rev_parse(self, ref: str) -> str:
        """The 40-hex id the ref resolves to."""
        ...

    def show(self, ref: str, path: str, *, max_bytes: int) -> bytes:
        """The content of one file at a ref; `GitError` if it is missing, not a file or over
        `max_bytes`."""
        ...

    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        """Every file below the tree, recursive, in git order; with `subpath` the paths are
        relative to it (the tree-ish is '<ref>:<subpath>')."""
        ...

    def diff_name_status(self, base: str, head: str) -> tuple[DiffEntry, ...]:
        """The files that differ between two refs, without rename detection, sorted by path."""
        ...

    def archive_to(self, ref: str, subpath: str, dest: Path, caps: ArchiveCaps) -> ArchiveResult:
        """Extract the files below `subpath` of a ref into `dest`, within the caps."""
        ...

    def tag_commit(self, name: str) -> str | None:
        """The commit a tag points at, or None when no tag of that name exists."""
        ...

    def create_tag(self, name: str, commit: str) -> None:
        """Create a tag at a commit; an existing tag is never overwritten (`GitError`)."""
        ...

    def hash_object(self, data: bytes) -> str:
        """Write the data as a blob and return its 40-hex id."""
        ...

    def write_tree(self, files: Mapping[str, TreeFile], *, base_tree: str | None = None) -> str:
        """Write a tree of the given files and return its id; with `base_tree` the files are
        added to that tree and replace a file of the same path (PROPOSAL: the release tree is the
        main tree plus two generated files)."""
        ...

    def commit_tree(
        self,
        tree: str,
        parents: Sequence[str],
        message: str,
        *,
        identity: Identity,
        when: datetime,
    ) -> str:
        """Write a commit of the tree with the given parents and return its 40-hex id."""
        ...

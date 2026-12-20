"""The local write operations of the git runner, as a mixin over `GitExec` (contracts C3, C5, C10).

`GitWriteOps` holds `hash_object`, `write_tree`, `commit_tree`, `tag_commit` and `create_tag`. It
starts no process itself: every call goes through `self._exec`, the `GitExec` of the class that
mixes it in, so `gitexec` stays the one module that reads `core.proc.run`. There is no push and no
fetch here; milestone M1 has none (the transport of `core.proc` is https and ssh only).

Rules that hold for every operation:

- Every ref, path, tag name, identity, date and message is checked first, before any process
  exists, so a hostile value is a `GitRefusal` (or a `ValueError` for a date without a time
  zone). The text of a refusal names the kind of the input, never the value.
- Every argument list puts `--end-of-options` before the positionals that a caller supplied, so a
  value is never read as an option.
- A tree is built in a temporary index file inside a private temporary folder that is removed
  again, so the index of the repository is never touched. The same files, base tree, parents,
  message, identity and date always give the same ids (an idempotent publish).
- A tag is never overwritten: `create_tag` does not force, so an existing tag is a `GitError`.
  `tag_commit` asks for the name with `tag --list` first, because `rev-parse` of an unknown name
  ends with 128 like every other fatal error and could not be told from a real failure.

PROPOSAL: an empty message and a date before 1970 are refused; the spec fixes neither.
"""

import re
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from yakiire.market.errors import GitError
from yakiire.market.git_port import (
    GitRefusal,
    Identity,
    TreeFile,
    validate_ref,
    validate_repo_path,
    validate_tag_name,
)
from yakiire.market.gitexec import GitExec

__all__ = ["GitWriteOps"]

END_OF_OPTIONS: Final = "--end-of-options"
REFUSED_ANSWER_RETURNCODE: Final = 0
FILE_MODE: Final = "100644"
EXECUTABLE_MODE: Final = "100755"
INDEX_FILE_VARIABLE: Final = "GIT_INDEX_FILE"
INDEX_FOLDER_PREFIX: Final = "yakiire-market-index-"
INDEX_FILE_NAME: Final = "index"

MESSAGE_REFUSED: Final = "message refused"
IDENTITY_REFUSED: Final = "identity refused"
DATE_REFUSED: Final = "date refused"
FORBIDDEN_IDENTITY_CHARS: Final = frozenset("<>")

_MK_OBJECT_ID: Final = re.compile(r"[0-9a-f]{40}")


def _object_id(output: bytes, verb: str) -> str:
    """The 40-hex id git printed, or a `GitError` (exit status 0: git ended well, the answer was
    refused) when the output is anything else."""
    try:
        text = output.decode("ascii").strip()
    except UnicodeDecodeError:
        text = ""
    if not _MK_OBJECT_ID.fullmatch(text):
        raise GitError(verb, REFUSED_ANSWER_RETURNCODE, "output is not an object id")
    return text


def _checked_files(files: Mapping[str, TreeFile]) -> list[tuple[str, TreeFile]]:
    """Every file of the tree to write, by path order, after every path was validated."""
    return [(validate_repo_path(path), files[path]) for path in sorted(files)]


def _checked_message(message: str) -> str:
    """The message when git can take it as the value of `-m`; else `GitRefusal`.

    It must not be empty, must not start with a dash (it would read as an option), must hold no NUL
    and must be encodable as UTF-8 (a lone surrogate has no bytes).
    """
    try:
        message.encode("utf-8")
    except UnicodeEncodeError:
        raise GitRefusal(MESSAGE_REFUSED) from None
    if not message or message.startswith("-") or "\x00" in message:
        raise GitRefusal(MESSAGE_REFUSED)
    return message


def _is_plain_person_text(text: str) -> bool:
    return bool(text) and text.isprintable() and not FORBIDDEN_IDENTITY_CHARS.intersection(text)


def _git_date(when: datetime) -> str:
    """The raw date git reads: epoch seconds and a UTC offset. UTC is always written, so one
    instant has one text whatever zone `when` carries."""
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError("when must be a timezone-aware datetime")
    epoch = int(when.astimezone(UTC).timestamp())
    if epoch < 0:
        raise GitRefusal(DATE_REFUSED)
    return f"{epoch} +0000"


def _commit_env(identity: Identity, when: datetime) -> dict[str, str]:
    """The author and committer variables of a commit: the same person and the same date."""
    if not (_is_plain_person_text(identity.name) and _is_plain_person_text(identity.email)):
        raise GitRefusal(IDENTITY_REFUSED)
    stamp = _git_date(when)
    return {
        "GIT_AUTHOR_NAME": identity.name,
        "GIT_AUTHOR_EMAIL": identity.email,
        "GIT_AUTHOR_DATE": stamp,
        "GIT_COMMITTER_NAME": identity.name,
        "GIT_COMMITTER_EMAIL": identity.email,
        "GIT_COMMITTER_DATE": stamp,
    }


class GitWriteOps:
    """`hash_object`, `write_tree`, `commit_tree`, `tag_commit` and `create_tag` over `self._exec`.

    The class that mixes this in sets `_exec` to a `GitExec` in its constructor; this class has no
    state of its own.
    """

    __slots__ = ()

    _exec: GitExec

    def hash_object(self, data: bytes) -> str:
        """Write the data as a blob (no filters, no conversion) and return its 40-hex id."""
        output = self._exec.run(["hash-object", "-w", "--stdin", "--no-filters"], stdin=data)
        return _object_id(output, "hash-object")

    def write_tree(self, files: Mapping[str, TreeFile], *, base_tree: str | None = None) -> str:
        """Write a tree of the files and return its id.

        Without `base_tree` the tree holds exactly the files; with it the tree is that tree plus
        the files, and a file replaces the one of the same path. A file is a plain file (mode
        100644) or an executable one (100755). Paths are validated first; a path that is a file in
        one place and a folder in another is refused by git (`GitError`).
        """
        entries = _checked_files(files)
        if base_tree is not None:
            validate_ref(base_tree)
        with tempfile.TemporaryDirectory(prefix=INDEX_FOLDER_PREFIX) as folder:
            index = {INDEX_FILE_VARIABLE: str(Path(folder) / INDEX_FILE_NAME)}
            if base_tree is None:
                self._exec.run(["read-tree", "--empty"], env_extra=index)
            else:
                self._exec.run(["read-tree", END_OF_OPTIONS, base_tree], env_extra=index)
            for path, file in entries:
                mode = EXECUTABLE_MODE if file.executable else FILE_MODE
                entry = f"{mode},{self.hash_object(file.data)},{path}"
                self._exec.run(["update-index", "--add", "--cacheinfo", entry], env_extra=index)
            output = self._exec.run(["write-tree"], env_extra=index)
        return _object_id(output, "write-tree")

    def commit_tree(
        self,
        tree: str,
        parents: Sequence[str],
        message: str,
        *,
        identity: Identity,
        when: datetime,
    ) -> str:
        """Write a commit of the tree with the given parents and return its 40-hex id.

        Author and committer are `identity` and the date is `when` (any zone, written as UTC), never
        the clock, so the same inputs give the same commit. The message must not start with `-`.
        """
        validate_ref(tree)
        for parent in parents:
            validate_ref(parent)
        _checked_message(message)
        environment = _commit_env(identity, when)
        args = ["commit-tree"]
        for parent in parents:
            args += ["-p", parent]
        args += ["-m", message, END_OF_OPTIONS, tree]
        return _object_id(self._exec.run(args, env_extra=environment), "commit-tree")

    def tag_commit(self, name: str) -> str | None:
        """The 40-hex id of the commit a tag points at, or None when no tag has that name."""
        validate_tag_name(name)
        listed = self._exec.run(["tag", "--list", END_OF_OPTIONS, name])
        if name.encode("ascii") not in listed.splitlines():
            return None
        spec = f"refs/tags/{name}^{{commit}}"
        output = self._exec.run(["rev-parse", "--verify", END_OF_OPTIONS, spec])
        return _object_id(output, "rev-parse")

    def create_tag(self, name: str, commit: str) -> None:
        """Create a lightweight tag at the commit; never forced, so an existing tag is a
        `GitError` and keeps pointing where it did."""
        validate_tag_name(name)
        validate_ref(commit)
        self._exec.run(["tag", END_OF_OPTIONS, name, commit])

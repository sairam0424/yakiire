"""The git runner: `SubprocessGit` over `gitexec` (contracts C3, C5, C10).

`SubprocessGit` answers the four read questions of the `GitRunner` port with real git:
`rev_parse`, `show`, `ls_tree` and `diff_name_status`. The local write operations (`hash_object`,
`write_tree`, `commit_tree`, `tag_commit`, `create_tag`) come from the `GitWriteOps` mixin of
`gitwrite`, and `archive_to` hands the extraction to `gitarchive`. It starts no process itself;
every call goes through `GitExec`, the one module that reads `core.proc.run`. There is no push and
no fetch (milestone M1).

Three rules hold for every operation:

- Every ref and every path passes the validators of `git_port` first, so a hostile value is a
  `GitRefusal` before any process exists; what reaches git is then a plain name or a 40-hex id.
- Every argument list ends in `--end-of-options` followed by the ref or path, so a value can never
  be read as an option. The path of a file is joined to its ref as `<ref>:<path>`.
- A failure never carries what was asked: git's own failures arrive as `GitError('git <verb>
  failed (exit N)')` from `GitExec`, and an answer this module rejects (not a file, over the byte
  limit, output it cannot read) is a `GitError` with the exit status 0, which says that git ended
  well and the result was refused, and a short reason on `detail`. PROPOSAL: the status 0 for a
  refused answer; the spec only fixes the text form.

Records are read as bytes: `ls-tree` and `diff` run with `-z`, so a path with a space, a quote, a
newline-free odd name or non-ASCII letters is never quoted or split. A path is decoded as UTF-8 with
`surrogateescape`, which keeps two different byte paths apart (the validators count bytes the same
way).
"""

import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, Literal

from yakiire.market import gitarchive
from yakiire.market.errors import GitError
from yakiire.market.git_port import (
    ArchiveCaps,
    ArchiveResult,
    DiffEntry,
    TreeEntry,
    validate_ref,
    validate_repo_path,
)
from yakiire.market.gitexec import DEFAULT_LIMITS, GitExec, GitLimits, default_git_env
from yakiire.market.gitwrite import GitWriteOps

__all__ = ["SubprocessGit"]

END_OF_OPTIONS: Final = "--end-of-options"
REFUSED_ANSWER_RETURNCODE: Final = 0
BLOB_TYPE: Final = b"blob"
NUL: Final = b"\0"
TAB: Final = b"\t"
NO_SIZE: Final = "-"

_MK_OBJECT_ID: Final = re.compile(r"[0-9a-f]{40}")
_MK_FILE_MODE: Final = re.compile(r"[0-7]{6}")
_MK_SIZE: Final = re.compile(r"[0-9]{1,18}")

_KINDS: Final[Mapping[str, Literal["blob", "tree", "commit"]]] = {
    "blob": "blob",
    "tree": "tree",
    "commit": "commit",
}
_STATUSES: Final[Mapping[str, Literal["A", "D", "M", "T"]]] = {
    "A": "A",
    "D": "D",
    "M": "M",
    "T": "T",
}


def _refused_answer(verb: str, reason: str) -> GitError:
    """A `GitError` for an answer git gave but this module will not use."""
    return GitError(verb, REFUSED_ANSWER_RETURNCODE, reason)


def _ascii(raw: bytes, verb: str) -> str:
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        raise _refused_answer(verb, "unreadable output") from None


def _path_text(raw: bytes, verb: str) -> str:
    if not raw:
        raise _refused_answer(verb, "empty path in the output")
    return raw.decode("utf-8", "surrogateescape")


def _tree_entry(record: bytes) -> TreeEntry:
    """One `ls-tree -z -l` record: `<mode> <kind> <id> <size>` TAB `<path>`."""
    meta, tab, raw_path = record.partition(TAB)
    fields = _ascii(meta, "ls-tree").split()
    if not tab or len(fields) != 4:
        raise _refused_answer("ls-tree", "unreadable record")
    mode, kind_text, oid, size_text = fields
    kind = _KINDS.get(kind_text)
    is_known_size = size_text == NO_SIZE or _MK_SIZE.fullmatch(size_text)
    if (
        kind is None
        or not _MK_FILE_MODE.fullmatch(mode)
        or not _MK_OBJECT_ID.fullmatch(oid)
        or not is_known_size
    ):
        raise _refused_answer("ls-tree", "unreadable record")
    size = None if size_text == NO_SIZE else int(size_text)
    return TreeEntry(mode, kind, oid, size, _path_text(raw_path, "ls-tree"))


def _nul_records(output: bytes, verb: str) -> list[bytes]:
    """The NUL-terminated records of `output`, none when it is empty."""
    if not output:
        return []
    if not output.endswith(NUL):
        raise _refused_answer(verb, "output is not NUL-terminated")
    return output.split(NUL)[:-1]


def _diff_entries(output: bytes) -> tuple[DiffEntry, ...]:
    """The `diff --name-status -z` fields, status and path in turn, sorted by path."""
    fields = _nul_records(output, "diff")
    if len(fields) % 2 != 0:
        raise _refused_answer("diff", "unreadable record")
    entries = []
    for raw_status, raw_path in zip(fields[0::2], fields[1::2], strict=True):
        status = _STATUSES.get(_ascii(raw_status, "diff"))
        if status is None:
            raise _refused_answer("diff", "unknown change status")
        entries.append(DiffEntry(status, _path_text(raw_path, "diff")))
    return tuple(sorted(entries, key=lambda entry: entry.path))


class SubprocessGit(GitWriteOps):
    """The operations of the `GitRunner` port, run with git against one bare repository.

    `env`, `limits` and `cwd` are those of `GitExec`: the environment is built, never inherited
    (`env=None` takes HOME, PATH and GIT_CONFIG_GLOBAL from the real environment), `limits` caps the
    time and the output of one call, and `cwd` defaults to the repository folder.
    """

    __slots__ = ("_cwd", "_env", "_exec", "_git_dir", "_limits")

    def __init__(
        self,
        git_dir: Path,
        *,
        env: Mapping[str, str] | None = None,
        limits: GitLimits = DEFAULT_LIMITS,
        cwd: Path | None = None,
    ) -> None:
        self._git_dir = git_dir
        self._env = dict(env) if env is not None else default_git_env()
        self._limits = limits
        self._cwd = cwd
        self._exec = GitExec(git_dir, env=self._env, limits=limits, cwd=cwd)

    def _run_as(self, verb: str, args: Sequence[str]) -> bytes:
        """Run git, and name `verb` in the error when this operation needed a helper command."""
        try:
            return self._exec.run(args)
        except GitError as exc:
            raise GitError(verb, exc.returncode, exc.detail) from exc

    def rev_parse(self, ref: str) -> str:
        """The 40-hex id of the commit the ref resolves to (a tag is peeled to its commit)."""
        validate_ref(ref)
        output = self._exec.run(["rev-parse", "--verify", END_OF_OPTIONS, f"{ref}^{{commit}}"])
        commit = _ascii(output, "rev-parse").strip()
        if not _MK_OBJECT_ID.fullmatch(commit):
            raise _refused_answer("rev-parse", "output is not an object id")
        return commit

    def show(self, ref: str, path: str, *, max_bytes: int) -> bytes:
        """The content of one file at a ref.

        `GitError` when the path is missing, is a folder or a submodule entry (git would print a
        listing for a folder, so the type is asked first with `cat-file -t`), or when the content is
        longer than `max_bytes`. A symbolic link is a file whose content is its target.
        """
        validate_ref(ref)
        validate_repo_path(path)
        if max_bytes < 0:
            raise ValueError("max_bytes must not be negative")
        spec = f"{ref}:{path}"
        kind = self._run_as("show", ["cat-file", "-t", END_OF_OPTIONS, spec])
        if kind.strip() != BLOB_TYPE:
            raise _refused_answer("show", "path is not a file at that ref")
        content = self._exec.run(["show", END_OF_OPTIONS, spec])
        if len(content) > max_bytes:
            raise _refused_answer("show", "output over the byte limit")
        return content

    def ls_tree(self, ref: str, *, subpath: str | None = None) -> tuple[TreeEntry, ...]:
        """Every file below the tree of the ref, recursive, in git order.

        With `subpath` the tree-ish is `<ref>:<subpath>` and the paths are relative to it. A
        submodule entry has the kind 'commit' and the size None.
        """
        validate_ref(ref)
        tree_ish = ref
        if subpath is not None:
            tree_ish = f"{ref}:{validate_repo_path(subpath)}"
        output = self._exec.run(["ls-tree", "-r", "-z", "-l", END_OF_OPTIONS, tree_ish])
        return tuple(_tree_entry(record) for record in _nul_records(output, "ls-tree"))

    def diff_name_status(self, base: str, head: str) -> tuple[DiffEntry, ...]:
        """The files that differ between two refs, without rename detection, sorted by path."""
        validate_ref(base)
        validate_ref(head)
        output = self._exec.run(
            [
                "diff",
                "--name-status",
                "-z",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                END_OF_OPTIONS,
                base,
                head,
            ]
        )
        return _diff_entries(output)

    def archive_to(self, ref: str, subpath: str, dest: Path, caps: ArchiveCaps) -> ArchiveResult:
        """Extract the files below `subpath` of a ref into `dest`, within `caps`.

        The work is `gitarchive.archive_to`. PROPOSAL: it runs on an exec built with
        `archive_git_exec`, so the output limit of this call is the one the caps allow (a plugin
        between the default 64 MiB output limit and the 100 MiB total cap is not refused as too
        large), while the timeout, the environment and the working folder are those of this
        runner.
        """
        archive_exec = gitarchive.archive_git_exec(
            self._git_dir,
            caps,
            env=self._env,
            timeout_s=self._limits.timeout_s,
            cwd=self._cwd,
        )
        return gitarchive.archive_to(archive_exec, ref, subpath, dest, caps)

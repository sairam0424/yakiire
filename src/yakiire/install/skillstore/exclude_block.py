"""Spec 5.5 step 5: the managed block of `<git common dir>/info/exclude`.

The block lists `/.agents/skills/<name>/`, `/.claude/skills/<name>` and the single entry
`/.yakiire/tmp/`, each prefixed with the repository-relative scope root for a `dir` layer (the
spec gives repository-root-relative paths only; that is a spec gap, marked here). It never touches
a tracked `.gitignore`. A BEGIN line without
its END line (a second BEGIN inside a block too) is `E_PATH_ESCAPE` with reason
`unterminated_block`: nothing is written, on add and on remove, so no line of the user is lost.

Where the file lives is decided with care (review LENS-5): git runs with an environment built from
scratch (no GIT_DIR, GIT_WORK_TREE or other ambient variable, global and system config off,
GIT_OPTIONAL_LOCKS=0, 120 s), the file is `realpath(git rev-parse --git-common-dir)/info/exclude`,
and that common dir is accepted only when it belongs to the scope root: it is the repository's own
`.git` folder, or the `.git` file of a linked worktree or submodule links back to the scope root
(`gitdir` and `commondir` agree and the admin folder sits in `<common>/worktrees`, or
`core.worktree` resolves to it). A `.git` file that points at another repository is refused.
The file must be a regular file of ours and at most 1 MiB (a bigger one is refused, never cut);
it is rewritten through a temporary file and one `os.replace` in the same folder: the temporary
name carries a random token (a taken name is retried a few times, then refused), every byte is
written (a short write is not the end) and the file is fsynced before the replace. The only write
outside the jail.

Git is asked, and its exit class is read (R-11): only the `--show-toplevel` question is classified.
An exit of 128 that says "not a git repository" is a plain `skipped`; one that says "dubious
ownership" or names `safe.directory` is `skipped_unsafe_repo` (nothing is written and
`exclude_warning` gives the `W_GIT_UNSAFE_REPO` line for the caller); any other non-zero exit is
`E_AGENT_CMD_FAILED` with the return code, so a missing git (127) or a usage error (129) is never
mistaken for a folder outside a repository. The `info` folder is lstat'ed first: a link or a file
there is refused, never followed.

The read, the edit, the temporary write and the `os.replace` run under an exclusive `flock` taken
on a descriptor of the `info` folder itself (opened `O_DIRECTORY | O_NOFOLLOW`, and ours), so no
file is added beside the exclude file and a refusal leaves the folder as it was. `flock` locks the
open file description, so a second call contends even inside one process. A lock still held when
the deadline (`lock_timeout_s`, 10 s by default) passes is `E_PATH_ESCAPE` with reason `lock_busy`
and the exclude file is untouched. The file holds one block per common dir that each call replaces
wholesale, so the lock only removes the interleaving of the read-modify-write: it does not make two
worktrees keep each other's block.
"""

import errno
import fcntl
import os
import secrets
import stat
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from yakiire.core import proc
from yakiire.core.safeio import UnsafeFile, read_untrusted_text
from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import AuditSink, write_all
from yakiire.install.plan_model import PlanWarning
from yakiire.install.roots import real
from yakiire.install.skillstore.locks import InstallLock

BEGIN_MARKER: Final = "# BEGIN yakiire managed entries"
END_MARKER: Final = "# END yakiire managed entries"
AGENTS_ROOT: Final = ".agents/skills"
CLAUDE_ROOT: Final = ".claude/skills"
TMP_ENTRY: Final = ".yakiire/tmp"
GIT_TIMEOUT_S: Final = 120.0
GIT_MAX_OUTPUT: Final = 1 << 20
SMALL_FILE_BYTES: Final = 4096
EXCLUDE_MAX_BYTES: Final = 1 << 20
READ_CHUNK_BYTES: Final = 1 << 16
FILE_MODE: Final = 0o644
TEMP_TOKEN_BYTES: Final = 8
TEMP_ATTEMPTS: Final = 8
LOCK_TIMEOUT_S: Final = 10.0
LOCK_POLL_S: Final = 0.05
LOCK_BUSY_PATH: Final = "info"
GIT_FATAL_EXIT: Final = 128
NOT_A_REPO_TEXT: Final = "not a git repository"
UNSAFE_REPO_TEXTS: Final = ("dubious ownership", "safe.directory")
UNSAFE_REPO_WARNING: Final = "W_GIT_UNSAFE_REPO"
UNSAFE_REPO_ITEM: Final = "exclude block"
UNSAFE_REPO_SUBJECT: Final = (
    "git refused the repository (dubious ownership): the exclude block was not written"
)

Runner = Callable[..., proc.RunResult]
Clock = Callable[[], float]
Sleep = Callable[[float], None]


@dataclass(frozen=True, slots=True)
class ExcludeResult:
    path: Path | None
    action: Literal["written", "noop", "removed", "skipped", "skipped_unsafe_repo"]
    entries: tuple[str, ...] = ()


type _Skip = Literal["skipped", "skipped_unsafe_repo"]


@dataclass(frozen=True, slots=True)
class _Reply:
    """What one git call answered: the exit status and both outputs as stripped text."""

    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True, slots=True)
class _Wait:
    """How long to wait for the folder lock, read from which clock, paused with which sleep."""

    timeout_s: float
    clock: Clock
    sleep: Sleep


def exclude_warning(result: ExcludeResult) -> PlanWarning | None:
    """The `W_GIT_UNSAFE_REPO` line for a repository git refused, else None."""
    if result.action != "skipped_unsafe_repo":
        return None
    return PlanWarning(UNSAFE_REPO_WARNING, None, UNSAFE_REPO_ITEM, UNSAFE_REPO_SUBJECT)


def block_entries(names: Sequence[str], *, prefix: str = "") -> tuple[str, ...]:
    """The exclude entries of `names` (sorted); `prefix` is the repository-relative scope root."""
    clean = prefix.strip("/")
    base = f"/{clean}/" if clean else "/"
    ordered = sorted(set(names))
    return (
        *(f"{base}{AGENTS_ROOT}/{name}/" for name in ordered),
        *(f"{base}{CLAUDE_ROOT}/{name}" for name in ordered),
        f"{base}{TMP_ENTRY}/",
    )


def write_exclude_block(
    scope_root: Path,
    names: Sequence[str],
    *,
    home: Path,
    audit: AuditSink | None = None,
    run: Runner = proc.run,
    timeout_s: float = GIT_TIMEOUT_S,
    lock_timeout_s: float = LOCK_TIMEOUT_S,
    clock: Clock = time.monotonic,
    sleep: Sleep = time.sleep,
) -> ExcludeResult:
    """Write (or, with no names, remove) the managed block.

    `skipped` is a folder outside a repository; `skipped_unsafe_repo` is a repository git refuses
    for its ownership (see `exclude_warning`); any other git failure raises `E_AGENT_CMD_FAILED`.
    The rewrite is serialised per common dir: a folder lock that stays held past `lock_timeout_s`
    raises `E_PATH_ESCAPE` (reason `lock_busy`) and leaves the exclude file as it was.
    """
    git = _Git(run, _git_env(home), timeout_s)
    root = real(scope_root)
    found = _locate(git, root)
    if isinstance(found, str):
        return ExcludeResult(None, found)
    path, prefix = found
    entries = block_entries(names, prefix=prefix) if names else ()
    action = _rewrite(path, entries, audit, _Wait(lock_timeout_s, clock, sleep))
    return ExcludeResult(path, action, entries)


class _Git:
    def __init__(self, run: Runner, env: dict[str, str], timeout_s: float) -> None:
        self._run, self._env, self._timeout_s = run, env, timeout_s

    def out(self, cwd: Path, *args: str) -> str | None:
        """Stdout of `git <args>` (one line, stripped), or None when git exits non-zero."""
        reply = self.run(cwd, *args)
        return None if reply.returncode != 0 else reply.stdout

    def run(self, cwd: Path, *args: str) -> _Reply:
        """`git <args>` as it answered: exit status, stdout and stderr (both stripped text)."""
        try:
            result = self._run(
                ["git", *args],
                cwd=cwd,
                env=self._env,
                timeout_s=self._timeout_s,
                max_output_bytes=GIT_MAX_OUTPUT,
            )
        except proc.ProcError as exc:
            raise install_error(
                "E_AGENT_CMD_FAILED", f"git could not be run: {exc}", {"program": "git"}
            ) from exc
        return _Reply(result.returncode, _text(result.stdout), _text(result.stderr))


def _text(output: bytes | str) -> str:
    return (output.decode("utf-8", "replace") if isinstance(output, bytes) else output).strip()


def _git_env(home: Path) -> dict[str, str]:
    env = proc.pick_env(("PATH",))
    env.update(
        {
            "HOME": str(home),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
        }
    )
    return env


def _skip_class(reply: _Reply) -> _Skip:
    """What a failed `--show-toplevel` means: a skip for the two known sentences, else an error."""
    if reply.returncode == GIT_FATAL_EXIT:
        said = reply.stderr.lower()
        if any(text in said for text in UNSAFE_REPO_TEXTS):
            return "skipped_unsafe_repo"
        if NOT_A_REPO_TEXT in said:
            return "skipped"
    raise install_error(
        "E_AGENT_CMD_FAILED",
        f"git exited with status {reply.returncode}",
        {"program": "git", "returncode": reply.returncode},
    )


def _locate(git: _Git, root: Path) -> tuple[Path, str] | _Skip:
    top = git.run(root, "rev-parse", "--show-toplevel")
    if top.returncode != 0:
        return _skip_class(top)
    toplevel = real(top.stdout)
    if not root.is_relative_to(toplevel):
        raise _refuse("toplevel", f"{toplevel} is not the scope root or a parent of it")
    git_dir_text = git.out(root, "rev-parse", "--git-dir")
    if git_dir_text is None:
        raise _refuse("no_common_dir", "git did not report a common directory")
    common = _common_dir(real(root / git_dir_text))
    _verify_link_back(git, toplevel, common)
    relative = root.relative_to(toplevel).as_posix()
    return common / "info" / "exclude", "" if relative == "." else relative


def _common_dir(git_dir: Path) -> Path:
    """The folder `git_dir` shares: where its `commondir` file points, or itself without one.

    This is what `git rev-parse --git-common-dir` prints, read the way git reads it, so that no
    git option outside the `core.proc` allow-list is needed.
    """
    commondir = git_dir / "commondir"
    if commondir.is_file():
        return real(git_dir / _small_text(commondir))
    return git_dir


def _verify_link_back(git: _Git, toplevel: Path, common: Path) -> None:
    """Accept `common` only when the repository at `toplevel` really owns it."""
    dot_git = toplevel / ".git"
    try:
        info = os.lstat(dot_git)
    except OSError:
        raise _refuse("no_dot_git", f"{toplevel} has no .git of its own") from None
    if stat.S_ISDIR(info.st_mode):
        if real(dot_git) != common:
            raise _refuse("foreign_git_dir", f"{dot_git} is not {common}")
        return
    git_dir = _gitfile_target(dot_git, toplevel)
    gitdir_file, commondir_file = git_dir / "gitdir", git_dir / "commondir"
    if gitdir_file.is_file() and commondir_file.is_file():
        linked = _small_text(gitdir_file)
        shared = real(git_dir / _small_text(commondir_file))
        in_worktrees = git_dir.parent == real(common / "worktrees")
        if real(linked) == real(dot_git) and shared == common and in_worktrees:
            return
    elif git_dir == common and git_dir != toplevel:
        # With an explicit git dir and no `core.worktree`, git takes the working folder for the
        # top, so the question is asked from the git dir: only a configured `core.worktree` can
        # make the answer the folder that holds the `.git` file.
        worktree = git.out(git_dir, f"--git-dir={git_dir}", "rev-parse", "--show-toplevel")
        if worktree is not None and real(worktree) == toplevel:
            return
    raise _refuse("foreign_git_dir", f"{dot_git} points at {git_dir}, which is not linked back")


def _gitfile_target(dot_git: Path, toplevel: Path) -> Path:
    text = _small_text(dot_git)
    if not text.startswith("gitdir:"):
        raise _refuse("bad_gitfile", f"{dot_git} is not a gitdir file")
    return real(toplevel / text.removeprefix("gitdir:").strip())


def _small_text(path: Path) -> str:
    try:
        return read_untrusted_text(path, max_bytes=SMALL_FILE_BYTES).strip()
    except (UnsafeFile, OSError) as exc:
        raise _refuse("unreadable_git_file", f"{path} cannot be read safely") from exc


def _rewrite(
    path: Path, entries: tuple[str, ...], audit: AuditSink | None, wait: _Wait
) -> Literal["written", "noop", "removed"]:
    _require_info_dir(path.parent)
    with _lock_info_dir(path.parent, wait):
        return _rewrite_locked(path, entries, audit)


def _rewrite_locked(
    path: Path, entries: tuple[str, ...], audit: AuditSink | None
) -> Literal["written", "noop", "removed"]:
    existing = _read_exclude(path)
    text = "" if existing is None else existing.decode("utf-8", "surrogateescape")
    eol = "\r\n" if "\r\n" in text else "\n"
    kept, had_block = _without_block(text.splitlines(keepends=True), path)
    if entries:
        if kept and not kept[-1].endswith(("\n", "\r")):
            kept[-1] += eol
        kept += [BEGIN_MARKER + eol, *(entry + eol for entry in entries), END_MARKER + eol]
    new = "".join(kept).encode("utf-8", "surrogateescape")
    if (existing is None and not entries) or new == existing:
        return "noop"
    if audit is not None:
        audit.record(path)
    _atomic_write(path, new)
    return "written" if entries else "removed" if had_block else "noop"


def _without_block(lines: list[str], path: Path) -> tuple[list[str], bool]:
    """The lines outside every managed block, and whether there was one.

    A BEGIN line without its END line, also a second BEGIN inside a block, is refused: where the
    managed lines stop is then unknown, and the lines after them may be the user's own.
    """
    kept: list[str] = []
    inside = found = False
    for line in lines:
        bare = line.rstrip("\r\n")
        if bare == BEGIN_MARKER:
            if inside:
                break  # the block before this line was never closed
            inside = found = True
        elif inside and bare == END_MARKER:
            inside = False
        elif not inside:
            kept.append(line)
    if inside:
        raise _refuse(
            "unterminated_block",
            f"{path} has a '{BEGIN_MARKER}' line without its '{END_MARKER}' line",
        )
    return kept, found


def _read_exclude(path: Path) -> bytes | None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        raise _refuse("exclude_not_regular", f"{path} is not a plain file of ours")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        return _read_capped(fd, path)
    finally:
        os.close(fd)


def _read_capped(fd: int, path: Path) -> bytes:
    """All bytes of the open file; a file over the cap is refused, never read in part."""
    chunks: list[bytes] = []
    total = 0
    while chunk := os.read(fd, READ_CHUNK_BYTES):
        total += len(chunk)
        if total > EXCLUDE_MAX_BYTES:
            raise _refuse("exclude_too_large", f"{path} is larger than {EXCLUDE_MAX_BYTES} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _require_info_dir(info_dir: Path) -> None:
    """The `info` folder is a real folder (a link or a file is refused, never followed), or made."""
    try:
        info = os.lstat(info_dir)
    except FileNotFoundError:
        os.mkdir(info_dir, 0o755)
        return
    if not stat.S_ISDIR(info.st_mode):
        raise _refuse("info_not_a_folder", f"{info_dir} is not a folder")


def _lock_info_dir(info_dir: Path, wait: _Wait) -> InstallLock:
    """The exclusive lock on the `info` folder; one still held at the deadline is `lock_busy`."""
    fd = _open_info_dir(info_dir)
    deadline = wait.clock() + wait.timeout_s
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return InstallLock(fd)
            except BlockingIOError:
                if wait.clock() >= deadline:
                    raise install_error(
                        "E_PATH_ESCAPE",
                        f"another install holds the lock of {info_dir}",
                        {"reason": "lock_busy", "path": LOCK_BUSY_PATH},
                    ) from None
                wait.sleep(LOCK_POLL_S)
    except BaseException:
        os.close(fd)
        raise


def _open_info_dir(info_dir: Path) -> int:
    """A descriptor of the `info` folder: a real folder (never a link) and ours, else refused."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(info_dir, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise _refuse("info_not_a_folder", f"{info_dir} is not a folder") from exc
        raise
    if os.fstat(fd).st_uid != os.geteuid():
        os.close(fd)
        raise _refuse("info_not_ours", f"{info_dir} is not a folder of ours")
    return fd


def _atomic_write(path: Path, data: bytes) -> None:
    temporary, fd = _create_temporary(path)
    try:
        try:
            write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, path)
    except BaseException:
        if os.path.lexists(temporary):
            os.unlink(temporary)
        raise


def _create_temporary(path: Path) -> tuple[Path, int]:
    """A new file beside `path`, created exclusively under a name that cannot meet a stale one.

    A file left by an earlier run, or one planted, is never opened: its name is skipped and a new
    token is drawn, up to TEMP_ATTEMPTS times, and then the write is refused.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    for _ in range(TEMP_ATTEMPTS):
        temporary = path.with_name(f".yakiire-{secrets.token_hex(TEMP_TOKEN_BYTES)}.tmp")
        try:
            return temporary, os.open(temporary, flags, FILE_MODE)
        except FileExistsError:
            continue
    raise _refuse(
        "temp_exists", f"no free temporary name beside {path} after {TEMP_ATTEMPTS} tries"
    )


def _refuse(reason: str, text: str) -> InstallError:
    return install_error("E_PATH_ESCAPE", f"exclude block refused: {text}", {"reason": reason})

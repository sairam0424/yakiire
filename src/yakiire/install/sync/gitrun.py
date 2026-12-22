"""Hermetic git for the sync lane: the argv builders, the pinned environment and the transport.

This is the one sync module (besides spawn.py) that reads `yakiire.core.proc`. Three rules keep a
call hermetic, as in `market.gitexec`:

- The environment is built, never inherited. `sync_git_env` takes HOME, PATH, GIT_CONFIG_GLOBAL
  and SSH_AUTH_SOCK from the given mapping with `proc.pick_env` and pins GIT_CONFIG_NOSYSTEM=1,
  GIT_TERMINAL_PROMPT=0, LC_ALL=C (so the stderr patterns below are stable) and
  GIT_CEILING_DIRECTORIES (the parent of the working folder). A GIT_DIR, GIT_INDEX_FILE,
  GIT_WORK_TREE, GIT_SSH_COMMAND or YAKIIRE_* variable of the caller is never asked for, so it
  never reaches a child, and `extra` may not name a pinned variable or any GIT_ one.
- Every argv is spelled here and nowhere else, and each shape was read against
  `core.proc.ARGUMENT_RULES`: a repository is `--git-dir=<absolute>`, every positional comes after
  `--` (`--end-of-options` for archive), a branch is the full `refs/heads/<ref>`.
- A failure never carries what was asked. `str(GitRunError)` holds the verb, a kind and the exit
  status; the first part of stderr is kept in `detail`, cleaned by `scrub_detail` (userinfo of a
  URL removed, secrets redacted, terminal controls made visible, cut).

`GIT_ALLOW_PROTOCOL=https:ssh` is forced by `core.proc` (B1, recorded): real git started here can
never fetch or ls-remote a local path or a `file://` URL, it reports `transport_not_allowed`.

PROPOSALS where the spec is silent: `init` runs in the parent folder of the repository; every
other verb runs there too with `--git-dir`; the ceiling is set per call from that folder; an exit
status 128 of ls-remote or fetch is `unreachable` unless stderr names a missing ref or a refused
transport; a stderr is judged only by its text, never by its length.
"""

import re
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Final, Literal, Protocol

from yakiire.core import proc
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.install.sync.urls import (
    SYNC_SHA_PATTERN,
    check_marketplace_url,
    check_sha,
    full_ref,
    scrub_detail,
)

__all__ = [
    "FETCH_HEAD_MAX_BYTES",
    "FETCH_OUTPUT_LIMIT",
    "GIT_TIMEOUT_S",
    "INIT_OUTPUT_LIMIT",
    "LS_REMOTE_OUTPUT_LIMIT",
    "SYNC_LS_REMOTE_LINE_PATTERN",
    "SYNC_REF_MISSING_PATTERN",
    "SYNC_TRANSPORT_PATTERN",
    "GitErrorKind",
    "GitRunError",
    "GitTransport",
    "ProcGit",
    "archive_argv",
    "build_git_env",
    "fetch_argv",
    "init_argv",
    "ls_remote_argv",
    "parse_ls_remote",
    "read_fetch_head",
    "sync_git_env",
]

GIT_TIMEOUT_S: Final = 120.0
LS_REMOTE_OUTPUT_LIMIT: Final = 64 * 1024
FETCH_OUTPUT_LIMIT: Final = 1024 * 1024
INIT_OUTPUT_LIMIT: Final = 64 * 1024
FETCH_HEAD_MAX_BYTES: Final = 4096
NOT_COMPLETED_RETURNCODE: Final = -1
UNREACHABLE_EXIT: Final = 128
GIT_PROGRAM: Final = "git"
FETCH_HEAD_NAME: Final = "FETCH_HEAD"
ENV_VERB: Final = "env"

HOME_NAME: Final = "HOME"
PATH_NAME: Final = "PATH"
CONFIG_GLOBAL_NAME: Final = "GIT_CONFIG_GLOBAL"
SSH_SOCKET_NAME: Final = "SSH_AUTH_SOCK"
CEILING_NAME: Final = "GIT_CEILING_DIRECTORIES"
PICKED_NAMES: Final = (HOME_NAME, PATH_NAME, CONFIG_GLOBAL_NAME, SSH_SOCKET_NAME)
PINNED_VALUES: Final = (("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_TERMINAL_PROMPT", "0"), ("LC_ALL", "C"))
PINNED_NAMES: Final = frozenset(
    {HOME_NAME, PATH_NAME, CONFIG_GLOBAL_NAME, CEILING_NAME, *(name for name, _ in PINNED_VALUES)}
)
GIT_NAME_PREFIX: Final = "GIT_"

SYNC_TRANSPORT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"transport '[A-Za-z0-9+.-]{1,32}' not allowed"
)
SYNC_REF_MISSING_PATTERN: Final[re.Pattern[str]] = re.compile(r"couldn't find remote ref")
SYNC_LS_REMOTE_LINE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?P<sha>[0-9a-f]{40})\t(?P<name>[^\x00-\x20\x7f]{1,1024})"
)

type GitErrorKind = Literal[
    "unreachable",
    "ref_missing",
    "timeout",
    "output_too_large",
    "refused",
    "not_found",
    "transport_not_allowed",
    "failed",
]

_REMOTE_VERBS: Final = frozenset({"ls-remote", "fetch"})
_PROC_KINDS: Final[tuple[tuple[type[proc.ProcError], GitErrorKind], ...]] = (
    (proc.ProcTimeout, "timeout"),
    (proc.OutputTooLarge, "output_too_large"),
    (proc.ProgramNotFound, "not_found"),
    (proc.ProcError, "refused"),
)


class GitRunError(Exception):
    """A git call that did not give what was asked. `str()` names the verb, the kind and the exit
    status (-1 when no exit status exists) and never a URL; `detail` is scrubbed text."""

    def __init__(self, kind: GitErrorKind, verb: str, returncode: int, detail: str = "") -> None:
        super().__init__(f"git {verb} failed ({kind}, exit {returncode})")
        self.kind: GitErrorKind = kind
        self.verb = verb
        self.returncode = returncode
        self.detail = scrub_detail(detail)


# --- environment -----------------------------------------------------------------------------


def _checked_extra(extra: Mapping[str, str] | None) -> dict[str, str]:
    """A copy of `extra`, refused when it names a pinned variable or any GIT_ one (GIT_DIR,
    GIT_INDEX_FILE, GIT_WORK_TREE, GIT_SSH_COMMAND ...). The error names variables, no values."""
    checked = dict(extra) if extra is not None else {}
    clashes = sorted(
        name for name in checked if name in PINNED_NAMES or name.startswith(GIT_NAME_PREFIX)
    )
    if clashes:
        raise ValueError(f"the environment variable(s) {', '.join(clashes)} may not be set here")
    return checked


def build_git_env(
    *,
    home: Path,
    config_global: Path,
    path: str,
    ceiling: Path,
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """The whole environment of a git call from explicit values (a test passes temporary ones).

    `core.proc` refuses a relative HOME, GIT_CONFIG_GLOBAL, ceiling or PATH folder, so the caller
    passes absolute values."""
    return {
        **_checked_extra(extra),
        HOME_NAME: str(home),
        PATH_NAME: path,
        CONFIG_GLOBAL_NAME: str(config_global),
        CEILING_NAME: str(ceiling),
        **dict(PINNED_VALUES),
    }


def _value_of(picked: Mapping[str, str], wanted: str) -> str | None:
    """One value of what `pick_env` returned. The names come from PICKED_NAMES and the mapping
    from an injected source, so this is not a read of the process environment by key."""
    for name, value in picked.items():
        if name == wanted:
            return value
    return None


def sync_git_env(*, cwd: Path, source: Mapping[str, str] | None = None) -> dict[str, str]:
    """The environment of a git call that runs in `cwd`, from `source` (the real environment when
    None): HOME, PATH, GIT_CONFIG_GLOBAL (default `<HOME>/.gitconfig`, where git looks without
    it) and SSH_AUTH_SOCK, plus the pins. Nothing else of `source` comes along."""
    if not cwd.is_absolute():
        raise ValueError("cwd must be an absolute folder")
    picked = proc.pick_env(PICKED_NAMES, source=source)
    home = _value_of(picked, HOME_NAME)
    path = _value_of(picked, PATH_NAME)
    if home is None or path is None:
        raise GitRunError(
            "refused", ENV_VERB, NOT_COMPLETED_RETURNCODE, "HOME and PATH must be set"
        )
    config = _value_of(picked, CONFIG_GLOBAL_NAME) or str(Path(home) / ".gitconfig")
    socket = _value_of(picked, SSH_SOCKET_NAME)
    return build_git_env(
        home=Path(home),
        config_global=Path(config),
        path=path,
        ceiling=cwd.parent,
        extra=None if socket is None else {SSH_SOCKET_NAME: socket},
    )


# --- argv builders: the only place a git argv is spelled ---------------------------------------


def _git_dir_option(git_dir: Path) -> str:
    return f"--git-dir={git_dir}"


def _remote_url(url: str) -> str:
    """The URL as text for git. Local paths pass the grammar here because the engine already
    decided `allow_local`; real git refuses them anyway (B1)."""
    return check_marketplace_url(url, allow_local=True).text


def init_argv(target: Path) -> list[str]:
    return [GIT_PROGRAM, "init", "--bare", "--quiet", "--", str(target)]


def ls_remote_argv(git_dir: Path, url: str, ref: str) -> list[str]:
    return [
        GIT_PROGRAM,
        _git_dir_option(git_dir),
        "ls-remote",
        "--heads",
        "--quiet",
        "--",
        _remote_url(url),
        full_ref(ref),
    ]


def fetch_argv(git_dir: Path, url: str, ref: str) -> list[str]:
    return [
        GIT_PROGRAM,
        _git_dir_option(git_dir),
        "fetch",
        "--depth",
        "1",
        "--no-tags",
        "--quiet",
        "--",
        _remote_url(url),
        full_ref(ref),
    ]


def archive_argv(git_dir: Path, sha: str) -> list[str]:
    return [
        GIT_PROGRAM,
        _git_dir_option(git_dir),
        "archive",
        "--format=tar",
        "--end-of-options",
        check_sha(sha),
    ]


# --- what git printed --------------------------------------------------------------------------


def parse_ls_remote(stdout: bytes, full_ref_name: str) -> str | None:
    """The sha of the ref that is exactly `full_ref_name`, or None when no line names it (a
    missing ref is not an error). ls-remote patterns match the tail of a name, so a line counts
    only when its whole name is equal. A line that is not `<40 hex><TAB><name>` (a CR counts as
    part of the name, so a CRLF line is malformed) and two lines for the ref are `failed`."""
    try:
        text = stdout.decode("utf-8")
    except UnicodeDecodeError:
        raise GitRunError("failed", "ls-remote", 0, "output is not text") from None
    if text == "":
        return None
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    found: list[str] = []
    for line in lines:
        match = SYNC_LS_REMOTE_LINE_PATTERN.fullmatch(line)
        if match is None:
            raise GitRunError("failed", "ls-remote", 0, "a line of the output is malformed")
        if match.group("name") == full_ref_name:
            found.append(match.group("sha"))
    if len(found) > 1:
        raise GitRunError("failed", "ls-remote", 0, "the ref is listed more than once")
    return found[0] if found else None


def read_fetch_head(git_dir: Path) -> str:
    """The commit a fetch brought: the first token of FETCH_HEAD, read as untrusted (a FIFO, a
    link, a device or an oversize file is `failed`, never a hang)."""
    try:
        raw = read_untrusted_bytes(git_dir / FETCH_HEAD_NAME, max_bytes=FETCH_HEAD_MAX_BYTES)
    except UnsafeFile as exc:
        raise GitRunError("failed", "fetch", 0, f"FETCH_HEAD is {exc.reason}") from exc
    tokens = raw.split(maxsplit=1)
    token = tokens[0].decode("ascii", errors="replace") if tokens else ""
    if SYNC_SHA_PATTERN.fullmatch(token) is None:
        raise GitRunError("failed", "fetch", 0, "FETCH_HEAD holds no commit")
    return token


# --- the port and its production adapter -------------------------------------------------------


class GitTransport(Protocol):
    """What the engine needs from git: a repository, the sha of a branch, a fetch, an archive."""

    def ensure_repo(self, git_dir: Path) -> None: ...

    def remote_sha(self, git_dir: Path, url: str, ref: str) -> str | None: ...

    def fetch(self, git_dir: Path, url: str, ref: str) -> str: ...

    def archive(self, git_dir: Path, sha: str, *, max_bytes: int) -> bytes: ...


def _refuse_link(git_dir: Path, verb: str) -> None:
    """A repository folder that is a link is refused by every verb (it could lead out of the
    marketplace folder)."""
    if git_dir.is_symlink():
        raise GitRunError("refused", verb, NOT_COMPLETED_RETURNCODE, "repository folder is a link")


def _is_repository(git_dir: Path) -> bool:
    return (git_dir / "HEAD").is_file() and (git_dir / "objects").is_dir()


def _kind_of_exit(verb: str, returncode: int, stderr: str) -> GitErrorKind:
    if SYNC_TRANSPORT_PATTERN.search(stderr) is not None:
        return "transport_not_allowed"
    if verb in _REMOTE_VERBS and SYNC_REF_MISSING_PATTERN.search(stderr) is not None:
        return "ref_missing"
    if verb in _REMOTE_VERBS and returncode == UNREACHABLE_EXIT:
        return "unreachable"
    return "failed"


class ProcGit:
    """The production GitTransport: `core.proc.run` with a fixed environment and limits.

    `run` and `trusted_dirs` are injectable for tests. The ceiling of GIT_CEILING_DIRECTORIES is
    set on each call from the folder the call runs in, so one instance serves any marketplace."""

    __slots__ = ("_env", "_run", "_timeout_s", "_trusted_dirs")

    def __init__(
        self,
        env: Mapping[str, str],
        *,
        timeout_s: float = GIT_TIMEOUT_S,
        run: Callable[..., proc.RunResult] = proc.run,
        trusted_dirs: Iterable[Path] = (),
    ) -> None:
        self._env = dict(env)
        self._timeout_s = timeout_s
        self._run = run
        self._trusted_dirs = tuple(trusted_dirs)

    def _call(
        self, verb: str, argv: list[str], *, cwd: Path, max_output_bytes: int
    ) -> proc.RunResult:
        env = {**self._env, CEILING_NAME: str(cwd.parent)}
        try:
            result = self._run(
                argv,
                cwd=cwd,
                env=env,
                timeout_s=self._timeout_s,
                max_output_bytes=max_output_bytes,
                trusted_dirs=self._trusted_dirs,
            )
        except proc.ProcError as exc:
            kind = next(kind for error_type, kind in _PROC_KINDS if isinstance(exc, error_type))
            raise GitRunError(kind, verb, NOT_COMPLETED_RETURNCODE, str(exc)) from exc
        if result.returncode != 0:
            stderr = result.stderr.decode("utf-8", errors="replace")
            kind = _kind_of_exit(verb, result.returncode, stderr)
            raise GitRunError(kind, verb, result.returncode, stderr)
        return result

    def ensure_repo(self, git_dir: Path) -> None:
        _refuse_link(git_dir, "init")
        if _is_repository(git_dir):
            return
        self._call(
            "init", init_argv(git_dir), cwd=git_dir.parent, max_output_bytes=INIT_OUTPUT_LIMIT
        )

    def remote_sha(self, git_dir: Path, url: str, ref: str) -> str | None:
        _refuse_link(git_dir, "ls-remote")
        result = self._call(
            "ls-remote",
            ls_remote_argv(git_dir, url, ref),
            cwd=git_dir.parent,
            max_output_bytes=LS_REMOTE_OUTPUT_LIMIT,
        )
        return parse_ls_remote(result.stdout, full_ref(ref))

    def fetch(self, git_dir: Path, url: str, ref: str) -> str:
        _refuse_link(git_dir, "fetch")
        self._call(
            "fetch",
            fetch_argv(git_dir, url, ref),
            cwd=git_dir.parent,
            max_output_bytes=FETCH_OUTPUT_LIMIT,
        )
        return read_fetch_head(git_dir)

    def archive(self, git_dir: Path, sha: str, *, max_bytes: int) -> bytes:
        _refuse_link(git_dir, "archive")
        result = self._call(
            "archive",
            archive_argv(git_dir, sha),
            cwd=git_dir.parent,
            max_output_bytes=max_bytes,
        )
        return result.stdout

"""core.proc: the one audited place where yakiire starts a program (IC-30, OD-W2-3 A).

Wave A started one program (`claude plugin validate`) from one call site. Wave 2 starts more: the
marketplace reads (S02), the installer (S03) and the SkillSpector run (S12). IC-30 allows one place
to start a process, so this module is that place, and each rule below is kept here once instead of
in every caller.

Three entry points share one set of rules:

* `run` starts a program, waits for it under a timeout and an output cap, returns what it printed;
* `spawn_detached` starts a program that outlives the caller, its output in a private log file;
* `exec_replace` replaces the running process with a program (the hand-over of a command).

The rules:

* argv is a list of strings. There is no shell, ever. argv[0] never starts with a hyphen, and its
  base name is one of PROGRAM_NAMES (the running Python is allowed by its exact path only).
* The environment is never inherited. The caller passes the whole mapping, built from an explicit
  list of names with `pick_env`. A `git` or `gh` argv is refused unless the mapping pins the
  configuration those programs read (HOME, GIT_CONFIG_GLOBAL, GIT_CONFIG_NOSYSTEM=1,
  GIT_TERMINAL_PROMPT=0, and for gh GH_CONFIG_DIR too): a product caller pins the real values, so
  private-marketplace credentials still work, and a test pins temporary ones, so the owner's own git
  configuration and credential helper are never read.
* The program leads a session of its own. A timeout, or any exception while waiting, kills the whole
  process group, and the output is capped while it is read, not after.
* An error names the program and the limit, never an argument and never the value of a variable: a
  token handed over by the name of its variable cannot reach an exception text.

The module imports nothing but the standard library.
"""

import contextlib
import os
import selectors
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, NoReturn

PROGRAM_NAMES: Final[frozenset[str]] = frozenset(
    {"git", "gh", "claude", "codex", "opencode", "cursor-agent", "agent", "gemini", "skillspector"}
)
GIT_PROGRAM: Final = "git"
GH_PROGRAM: Final = "gh"
GIT_REQUIRED_NAMES: Final = ("HOME", "GIT_CONFIG_GLOBAL")
GIT_PINNED_VALUES: Final = (("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_TERMINAL_PROMPT", "0"))
GH_REQUIRED_NAMES: Final = ("GH_CONFIG_DIR",)
LOG_MODE: Final = 0o600
READ_CHUNK_BYTES: Final = 65_536
SHOWN_NAME_CHARS: Final = 60

type _Process = subprocess.Popen[bytes]
type ExecFunction = Callable[[str, list[str], dict[str, str]], NoReturn]


# --- errors --------------------------------------------------------------------------------------


class ProcError(Exception):
    """Base class of every error this module raises on purpose."""


class ProcRefused(ProcError):
    """A call refused before any program was started: argv, program, environment or folder."""


class ProgramNotFound(ProcError):
    """The program could not be started (not found, not executable)."""

    def __init__(self, program: str, reason: str) -> None:
        super().__init__(f"{program} could not be started: {reason}")
        self.program = program
        self.reason = reason


class ProcTimeout(ProcError):
    """The program did not finish in time; its process group was ended."""

    def __init__(self, program: str, timeout_s: float) -> None:
        super().__init__(f"{program} timed out after {timeout_s:g} s")
        self.program = program
        self.timeout_s = timeout_s


class OutputTooLarge(ProcError):
    """The program printed more than the cap; its process group was ended."""

    def __init__(self, program: str, limit_bytes: int) -> None:
        super().__init__(f"{program} printed more than {limit_bytes:,} bytes")
        self.program = program
        self.limit_bytes = limit_bytes


class LogUnavailable(ProcError):
    """The log file of a detached program could not be opened or made private."""


@dataclass(frozen=True, slots=True)
class RunResult:
    """What a finished program gave: its exit status and what it printed to each output."""

    returncode: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True, slots=True)
class _Limits:
    program: str
    timeout_s: float
    deadline: float
    max_output_bytes: int


# --- the three entry points ----------------------------------------------------------------------


def pick_env(names: Iterable[str], *, source: Mapping[str, str] | None = None) -> dict[str, str]:
    """A new environment holding the named variables that `source` (the real environment by
    default) has. Nothing else comes along: the environment is never inherited."""
    if isinstance(names, str):
        raise ProcRefused("pick_env takes a list of variable names, not one string")
    available: Mapping[str, str] = os.environ if source is None else source
    picked: dict[str, str] = {}
    for index, name in enumerate(names):
        _require_name(index, name)
        if name in available:
            picked[name] = available[name]
    return picked


def run(
    argv: Sequence[str],
    *,
    cwd: str | os.PathLike[str],
    env: Mapping[str, str],
    timeout_s: float,
    max_output_bytes: int,
    stdin: bytes | None = None,
) -> RunResult:
    """Start `argv`, feed it `stdin` (none by default), wait for it and return what it printed.

    Raises ProcRefused before anything starts, ProgramNotFound when it cannot be started,
    ProcTimeout when it is not done in `timeout_s` seconds and OutputTooLarge when stdout and stderr
    together pass `max_output_bytes`; the last two end the whole process group. ValueError for a
    limit that is not positive. A non-zero exit status is the caller's to judge, not an error.
    """
    program = _vet(argv, env)
    _require_limits(timeout_s, max_output_bytes)
    _require_folder(cwd)
    if stdin is not None and not isinstance(stdin, bytes):
        raise ProcRefused("stdin must be bytes or None")
    limits = _Limits(program, timeout_s, time.monotonic() + timeout_s, max_output_bytes)
    process = _popen(
        argv,
        env,
        cwd,
        program=program,
        stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    with process:
        try:
            stdout, stderr = _Pump(process, stdin, limits).collect()
            returncode = _reap(process, limits)
        except BaseException:
            _end_group(process)
            raise
    return RunResult(returncode, stdout, stderr)


def spawn_detached(
    argv: Sequence[str],
    *,
    cwd: str | os.PathLike[str],
    env: Mapping[str, str],
    log_path: str | os.PathLike[str],
) -> int:
    """Start `argv` in a session of its own and return its pid at once, never waiting for it.

    Standard output and error go to the log file `log_path` (opened here, appended to, mode 0600,
    never through a symbolic link); standard input is the null device; no other descriptor of this
    process is inherited.
    """
    program = _vet(argv, env)
    _require_folder(cwd)
    descriptor = _open_log(log_path, program)
    try:
        process = _popen(
            argv,
            env,
            cwd,
            program=program,
            stdin=subprocess.DEVNULL,
            stdout=descriptor,
            stderr=descriptor,
        )
    finally:
        os.close(descriptor)
    return process.pid


def exec_replace(
    argv: Sequence[str], env: Mapping[str, str], *, execvpe: ExecFunction = os.execvpe
) -> NoReturn:
    """Replace this process with `argv` under `env` (looked up on the PATH of `env`).

    `execvpe` is injectable so that a test never replaces the test run itself.
    """
    program = _vet(argv, env)
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        execvpe(argv[0], list(argv), dict(env))
    except OSError as error:
        raise ProgramNotFound(program, error.strerror or type(error).__name__) from None


# --- the rules -----------------------------------------------------------------------------------


def _shown(text: str) -> str:
    return repr(text[:SHOWN_NAME_CHARS])


def _require_name(index: int, name: object) -> None:
    # the index, never the name: a token put where a name belongs must not reach an error text
    if not isinstance(name, str) or not name or "=" in name or "\0" in name:
        raise ProcRefused(f"environment variable name number {index} is not a valid name")


def _vet(argv: Sequence[str], env: Mapping[str, str]) -> str:
    """Refuse a call that breaks a rule; return the base name of the program."""
    program = _vet_argv(argv)
    _vet_env(env)
    _vet_env_rule(program, env)
    return program


def _vet_argv(argv: Sequence[str]) -> str:
    if not isinstance(argv, list | tuple) or not argv:
        raise ProcRefused("argv must be a non-empty list of strings")
    for index, item in enumerate(argv):
        if not isinstance(item, str) or "\0" in item:
            raise ProcRefused(f"argument number {index} is not a string without a NUL character")
    first: str = argv[0]
    if not first or first.startswith("-"):
        raise ProcRefused("argv[0] must name a program and must not start with a hyphen")
    name = os.path.basename(first)
    if name in PROGRAM_NAMES or first == sys.executable:
        return name
    raise ProcRefused(f"the program {_shown(name)} is not one of PROGRAM_NAMES")


def _vet_env(env: Mapping[str, str]) -> None:
    if not isinstance(env, Mapping):
        raise ProcRefused("env must be a mapping of variable names to values")
    for index, (name, value) in enumerate(env.items()):
        _require_name(index, name)
        if not isinstance(value, str) or "\0" in value:
            raise ProcRefused(f"environment variable number {index} has no valid value")


def _vet_env_rule(program: str, env: Mapping[str, str]) -> None:
    """The git configuration rule: git and gh never read the configuration of the caller's home."""
    if program not in (GIT_PROGRAM, GH_PROGRAM):
        return
    required = GIT_REQUIRED_NAMES + (GH_REQUIRED_NAMES if program == GH_PROGRAM else ())
    absent = [name for name in required if name not in env]
    unpinned = [f"{name}={value}" for name, value in GIT_PINNED_VALUES if env.get(name) != value]
    if absent or unpinned:
        raise ProcRefused(
            f"{program} is refused: env must set {', '.join(absent) or 'nothing more'} "
            f"and pin {', '.join(unpinned) or 'nothing more'}"
        )


def _require_limits(timeout_s: float, max_output_bytes: int) -> None:
    if not 0 < timeout_s < float("inf"):  # also False for nan
        raise ValueError(f"timeout_s must be positive and finite, got {timeout_s}")
    if max_output_bytes < 1:
        raise ValueError(f"max_output_bytes must be positive, got {max_output_bytes}")


def _require_folder(cwd: str | os.PathLike[str]) -> None:
    if not os.path.isdir(cwd):
        raise ProcRefused("cwd is not an existing folder")


# --- starting and ending the program -------------------------------------------------------------


def _popen(
    argv: Sequence[str],
    env: Mapping[str, str],
    cwd: str | os.PathLike[str],
    *,
    program: str,
    stdin: int,
    stdout: int,
    stderr: int,
) -> _Process:
    """The one place of the package that starts a process."""
    try:
        return subprocess.Popen(
            list(argv),
            shell=False,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            env=dict(env),
            cwd=cwd,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as error:
        raise ProgramNotFound(program, error.strerror or type(error).__name__) from None


def _open_log(log_path: str | os.PathLike[str], program: str) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        descriptor = os.open(log_path, flags, LOG_MODE)
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise LogUnavailable(f"the log file of {program} cannot be opened: {reason}") from None
    try:
        os.fchmod(descriptor, LOG_MODE)  # a file that was there already may have been wider
    except OSError as error:
        os.close(descriptor)
        reason = error.strerror or type(error).__name__
        raise LogUnavailable(f"the log file of {program} is not private: {reason}") from None
    return descriptor


def _reap(process: _Process, limits: _Limits) -> int:
    try:
        return process.wait(timeout=max(limits.deadline - time.monotonic(), 0.0))
    except subprocess.TimeoutExpired:
        raise ProcTimeout(limits.program, limits.timeout_s) from None


def _end_group(process: _Process) -> None:
    """Kill the program and everything it started: it leads a session of its own."""
    # a group that is already gone (or whose leader is only a zombie) leaves nothing to end
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)


class _Pump:
    """Feeds standard input and reads both outputs without ever blocking, under the deadline and
    the output cap, so that a program that fills one pipe while we fill another cannot deadlock."""

    def __init__(self, process: _Process, data: bytes | None, limits: _Limits) -> None:
        self._process = process
        self._pending = memoryview(data or b"")
        self._limits = limits
        self._stdout = bytearray()
        self._stderr = bytearray()

    def collect(self) -> tuple[bytes, bytes]:
        out, err = self._process.stdout, self._process.stderr
        if out is None or err is None:
            raise ProcError(f"the output pipes of {self._limits.program} are missing")
        with selectors.DefaultSelector() as selector:
            selector.register(out, selectors.EVENT_READ, self._stdout)
            selector.register(err, selectors.EVENT_READ, self._stderr)
            self._open_input(selector)
            while selector.get_map():
                self._step(selector)
        return bytes(self._stdout), bytes(self._stderr)

    def _open_input(self, selector: selectors.BaseSelector) -> None:
        pipe = self._process.stdin
        if pipe is None:
            return
        if not self._pending:
            pipe.close()
            return
        os.set_blocking(pipe.fileno(), False)
        selector.register(pipe, selectors.EVENT_WRITE)

    def _step(self, selector: selectors.BaseSelector) -> None:
        remaining = self._limits.deadline - time.monotonic()
        if remaining <= 0:
            raise ProcTimeout(self._limits.program, self._limits.timeout_s)
        for key, _events in selector.select(remaining):
            if key.fileobj is self._process.stdin:
                self._feed(selector, key)
            else:
                self._take(selector, key)

    def _feed(self, selector: selectors.BaseSelector, key: selectors.SelectorKey) -> None:
        pipe = self._process.stdin
        if pipe is None:
            return
        try:
            written = os.write(key.fd, self._pending[:READ_CHUNK_BYTES])
        except BlockingIOError:
            return
        except BrokenPipeError:
            written = len(self._pending)  # the program stopped reading: the rest is dropped
        self._pending = self._pending[written:]
        if not self._pending:
            selector.unregister(pipe)
            pipe.close()

    def _take(self, selector: selectors.BaseSelector, key: selectors.SelectorKey) -> None:
        chunk = os.read(key.fd, READ_CHUNK_BYTES)
        if not chunk:
            selector.unregister(key.fileobj)
            return
        target: bytearray = key.data
        target.extend(chunk)
        if len(self._stdout) + len(self._stderr) > self._limits.max_output_bytes:
            raise OutputTooLarge(self._limits.program, self._limits.max_output_bytes)

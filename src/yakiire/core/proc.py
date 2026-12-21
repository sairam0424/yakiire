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

* argv is a list of strings that can be encoded (a lone surrogate is refused by index). There is no
  shell, ever. argv[0] never starts with a hyphen, and its base name is one of PROGRAM_NAMES.
* Where the program comes from (PROC-1). A bare name is looked up by proc itself on the PATH of the
  given environment, and every folder of that PATH must be absolute (an empty or relative folder
  would mean the working folder; the refusal names the number of the first such folder, counted
  from 1, never the folder, and says so when there is no PATH at all): the absolute regular
  executable file found is what starts. A name
  with a separator is started only when it is an absolute path whose folder (links resolved) is one
  of the caller's `trusted_dirs`. The running Python is allowed by its exact path only, and only in
  isolated mode: `-I` as its first flag (PROC-4), so that a `-m` or `-c` never imports a module
  from the working folder.
* The environment is never inherited. The caller passes the whole mapping, built from an explicit
  list of names with `pick_env`. A `git` or `gh` argv is refused unless the mapping pins the
  configuration those programs read (HOME, GIT_CONFIG_GLOBAL, GIT_CONFIG_NOSYSTEM=1,
  GIT_TERMINAL_PROMPT=0, and for gh GH_CONFIG_DIR too), HOME, GIT_CONFIG_GLOBAL and GH_CONFIG_DIR
  are absolute, and GIT_CEILING_DIRECTORIES (the caller's choice) names absolute folders only. A
  product caller pins the real values, so private-marketplace credentials still work, and a test
  pins temporary ones, so the owner's own git configuration is never read.
* `pick_env` refuses, by the index of the name, a variable of core.proc_env (PROC-5: the dynamic
  loader, the shell and interpreter start-up hooks, git's switches for another program or another
  repository), and a cosign argv is refused unless its environment sets HOME (absolute), keeps
  TUF_ROOT absolute when present and holds no COSIGN_* or SIGSTORE_* variable (PROC-10).
* What git and gh run is hardened by proc, not by the caller (PROC-3). Every git and gh child gets
  GIT_CONFIG_COUNT/KEY_n/VALUE_n (core.fsmonitor=false, core.hooksPath=/dev/null,
  protocol.ext.allow=never), which beat the `.git/config` of the working folder, and
  GIT_ALLOW_PROTOCOL=https:ssh (no file, ext or git transport). The working folder of git or gh must
  still never be an untrusted tree: for one, name a repository yakiire created itself with
  `--git-dir=<absolute path>`. This is accident prevention, not a sandbox: only core.fsmonitor,
  core.hooksPath and protocol.ext.allow are neutralised. A `.git/config` in the working folder
  can still set core.sshCommand, core.pager, diff.external, credential.helper, filter.*,
  alias.* and similar keys that name a program, so the control is the rule above (the working
  folder is never an untrusted tree), not the pins. GIT_CEILING_DIRECTORIES is checked when the
  caller supplies it and never set by proc: a forced ceiling would make
  `git rev-parse --show-toplevel` fail from a project subfolder (a known limit of PROC-3).
* The arguments of git and gh are vetted against ARGUMENT_RULES (PROC-2): an allowed subcommand,
  only the options its row lists, a value that does not start with a hyphen, and every positional
  argument after `--` (git also takes `--end-of-options`), where it cannot be read as an option.
  Before the subcommand git accepts `--git-dir=<absolute path>` and nothing else (no -c, -C,
  --exec-path, --work-tree, --namespace, --config-env), gh nothing. The rows cover what the plans of
  S02, S03 and S12 run: reads (show, ls-tree, diff, status, cat-file, rev-list, rev-parse), the
  plumbing of a release tree (hash-object, read-tree, update-index, write-tree, commit-tree, tag),
  a fast-forward push (a refspec that starts with + is a forced one and one that starts with : a
  deletion, so both are refused), `gh api` (a read: --method may only be GET) and `gh pr create`.
  Left out on purpose: the commands
  that write the owner's working tree (switch, mv, add, rm, commit), config, remote, log, merge-base
  and update-ref, and every option that writes a file or starts a program (--output, --exec,
  --receive-pack, --ext-diff, -S, --web, --body-file, --input, --hostname).
* The arguments of `claude` are vetted against the exact shapes of core.proc_rules, not against
  ARGUMENT_RULES: `--version`, `plugin list [--json]`, `plugin install|update|uninstall KEY
  [-s|--scope SCOPE]`, `plugin marketplace add ABS_PATH --scope SCOPE` and `plugin marketplace
  update NAME`, with plain names and one of three scopes. Anything else (an interactive start,
  `mcp`, an extra argument, a name that could read as an option) is refused as
  `claude is refused: argument number N ...`, the program and the index and never the argument.
  `exec_replace` and `spawn_detached` vet through the same rules, so handing the terminal over to an
  interactive `claude` is refused too until a row for it exists. `skillspector` has one shape,
  `scan ABS --no-llm --format json --fail-on-incomplete --output ABS` (the command line of
  supplychain.skillspector.build_argv), and an environment of PATH and HOME only; everything else
  is refused the same way, as `skillspector is refused: argument number N ...` or `... env ...`.
  The other agent programs keep the generic checks only.
* The program leads a session of its own. A timeout, or any exception while waiting, kills the whole
  process group, and the output is capped while it is read, not after. While `run` feeds standard
  input on the main thread, a program that closes its input early cannot end the caller with a
  SIGPIPE, whatever disposition the caller has (the rest of the input is dropped); `exec_replace`
  hands over the default SIGPIPE and SIGXFSZ, which Python starts with ignored.
* An error names the program and the limit, never an argument and never the value of a variable: a
  token handed over by the name of its variable cannot reach an exception text.

Known limits (the design review of wave 2): only `pick_env` filters names (PROC-5): the mapping a
caller builds itself and passes as `env` to `run`, `spawn_detached` or `exec_replace` is taken as
it is, so a caller that puts PYTHONPATH or LD_PRELOAD in it gets them in the child; a program that
leaves its process group or starts a daemon is not followed (PROC-7), the folder of a detached log
is trusted as it is (PROC-8), and cosign has an environment rule and no argument rows (PROC-10:
the generic checks of the argv still apply). Off the main thread Python cannot change a signal
disposition, so a caller whose SIGPIPE is the default (the CLI sets it) and that calls `run` with
`stdin` from a worker thread is ended by the signal when the program closes its input before
reading all of it (the SIGPIPE finding of the verifier, pinned in
tests/core/test_proc_signals.py): a process with such threads keeps SIGPIPE ignored, which is the
state Python starts with.
GIT_ALLOW_PROTOCOL=https:ssh also stops git's `file` transport, so a clone, fetch or push from or
to a local path or a file:// URL fails inside git ("transport 'file' not allowed"): a test that
needs a local bare repository starts git in some other way until the owner decides how the pinned
list may be widened.

The module imports nothing but the standard library, core.proc_env and core.proc_rules, which
import nothing but the standard library either.
"""

import contextlib
import errno
import os
import selectors
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Final, NoReturn

from yakiire.core.proc_env import COSIGN_PROGRAM, cosign_env_violation, is_denied_env_name
from yakiire.core.proc_rules import (
    ARGUMENT_VETTED,
    SKILLSPECTOR_PROGRAM,
    argument_violation,
    skillspector_env_violation,
)

PROGRAM_NAMES: Final[frozenset[str]] = frozenset(
    {
        "git",
        "gh",
        "claude",
        "codex",
        "opencode",
        "cursor-agent",
        "agent",
        "gemini",
        "skillspector",
        COSIGN_PROGRAM,
    }
)
GIT_PROGRAM: Final = "git"
GH_PROGRAM: Final = "gh"
GIT_REQUIRED_NAMES: Final = ("HOME", "GIT_CONFIG_GLOBAL")
GIT_PINNED_VALUES: Final = (("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_TERMINAL_PROMPT", "0"))
GH_REQUIRED_NAMES: Final = ("GH_CONFIG_DIR",)
GIT_PROTOCOL_NAME: Final = "GIT_ALLOW_PROTOCOL"
GIT_PROTOCOL_VALUE: Final = "https:ssh"
GIT_CEILING_NAME: Final = "GIT_CEILING_DIRECTORIES"
GIT_HARDENING: Final = (
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("protocol.ext.allow", "never"),
)
GIT_DIR_OPTION: Final = "--git-dir"
MAX_TIMEOUT_S: Final = 86_400.0
END_OF_OPTIONS: Final = {GIT_PROGRAM: ("--", "--end-of-options"), GH_PROGRAM: ("--",)}
PYTHON_ISOLATED_FLAG: Final = "-I"
HANDED_OVER_SIGNALS: Final = (signal.SIGPIPE, signal.SIGXFSZ)
LOG_MODE: Final = 0o600
READ_CHUNK_BYTES: Final = 65_536
SHOWN_NAME_CHARS: Final = 60

type _Process = subprocess.Popen[bytes]
type ExecFunction = Callable[[str, list[str], dict[str, str]], NoReturn]
type TrustedDirs = Iterable[str | os.PathLike[str]]


@dataclass(frozen=True, slots=True)
class _Verb:
    """One row of ARGUMENT_RULES: the options a subcommand accepts after its name. A switch takes
    no value; a valued option takes one, as `--name value` or `--name=value`."""

    switches: frozenset[str] = frozenset()
    valued: frozenset[str] = frozenset()
    refused_prefixes: tuple[str, ...] = ()  # a positional argument that starts with one is refused
    only_values: tuple[tuple[str, tuple[str, ...]], ...] = ()  # (option, the values it may have)


def _verb(
    switches: str = "",
    valued: str = "",
    refused: tuple[str, ...] = (),
    only: tuple[tuple[str, tuple[str, ...]], ...] = (),
) -> _Verb:
    return _Verb(frozenset(switches.split()), frozenset(valued.split()), refused, only)


# The allow-list of git and gh arguments, one row per subcommand (PROC-2). A row is data: adding a
# subcommand is adding a row here and its tests in tests/core/test_proc_arguments.py.
ARGUMENT_RULES: Final[Mapping[tuple[str, ...], _Verb]] = MappingProxyType(
    {
        ("git", "clone"): _verb("--bare --quiet -q --no-tags --single-branch", "--depth --branch"),
        ("git", "fetch"): _verb("--quiet -q --no-tags", "--depth"),
        ("git", "ls-remote"): _verb("--heads --tags --quiet -q"),
        ("git", "archive"): _verb(valued="--format --prefix"),
        ("git", "rev-parse"): _verb(
            "--show-toplevel --is-inside-work-tree --verify --git-dir", "--git-path"
        ),
        ("git", "init"): _verb("--bare --quiet -q"),
        # reads (S02 GitRunner, CI changed-plugin detection and history walk; S03 exclude block)
        ("git", "show"): _verb(),
        ("git", "ls-tree"): _verb("-r -z -l --long --name-only --full-tree"),
        ("git", "diff"): _verb(
            "--name-only --name-status -z --no-ext-diff --no-textconv --no-renames --quiet"
            " --exit-code",
            "--diff-filter",
        ),
        ("git", "status"): _verb("--porcelain --short -s -z --branch -b --no-renames"),
        ("git", "cat-file"): _verb("-s -t -e -p"),
        ("git", "rev-list"): _verb("--first-parent --reverse --count", "--max-count"),
        # the release tree of S02 R1: a temporary index, two generated blobs, two parents, a tag
        ("git", "hash-object"): _verb("-w --stdin --no-filters"),
        ("git", "read-tree"): _verb("--empty"),
        ("git", "update-index"): _verb("--add --remove --index-info -z", "--cacheinfo"),
        ("git", "write-tree"): _verb(),
        ("git", "commit-tree"): _verb(valued="-p -m"),
        ("git", "tag"): _verb("-a --list -l", "-m"),
        # fast-forward only: no force option, and a refspec that forces (+) or deletes (:) is out
        ("git", "push"): _verb(
            "--porcelain --atomic --no-verify --dry-run -n --quiet -q", refused=("+", ":")
        ),
        ("gh", "attestation", "verify"): _verb(
            "--deny-self-hosted-runners",
            "--repo --owner --signer-workflow --source-ref --format --predicate-type --bundle",
        ),
        ("gh", "api"): _verb(
            "--paginate --silent --slurp --include", "--jq --method", only=(("--method", ("GET",)),)
        ),
        ("gh", "pr", "create"): _verb("--draft", "--title --body --base --head --repo"),
    }
)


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
    """What a finished program gave: its exit status and what it printed to each output (the
    outputs are left out of the repr: they may hold what a program was handed)."""

    returncode: int
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class _Limits:
    program: str
    timeout_s: float
    deadline: float
    max_output_bytes: int


@dataclass(frozen=True, slots=True)
class _Vetted:
    """A call that passed every rule: the base name, the argv with the program as the absolute path
    that will start, and the environment as the child gets it."""

    program: str
    argv: tuple[str, ...]
    env: dict[str, str]


# --- the three entry points ----------------------------------------------------------------------


def pick_env(names: Iterable[str], *, source: Mapping[str, str] | None = None) -> dict[str, str]:
    """A new environment holding the named variables that `source` (the real environment by
    default) has. Nothing else comes along: the environment is never inherited.

    A name on the deny-list of core.proc_env (the variables that make a program load code or run
    another program, PROC-5) is refused by its index, whether or not `source` has it."""
    if isinstance(names, str):
        raise ProcRefused("pick_env takes a list of variable names, not one string")
    available: Mapping[str, str] = os.environ if source is None else source
    picked: dict[str, str] = {}
    for index, name in enumerate(names):
        _require_name(index, name)
        if is_denied_env_name(name):
            raise ProcRefused(f"environment variable name number {index} is not allowed")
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
    trusted_dirs: TrustedDirs = (),
) -> RunResult:
    """Start `argv`, feed it `stdin` (none by default), wait for it and return what it printed.

    `trusted_dirs` lists the absolute folders a program given by absolute path may live in.

    Raises ProcRefused before anything starts, ProgramNotFound when it cannot be started,
    ProcTimeout when it is not done in `timeout_s` seconds and OutputTooLarge when stdout and stderr
    together pass `max_output_bytes`; the last two end the whole process group. ValueError for a
    limit that is not positive, and for a `timeout_s` above MAX_TIMEOUT_S (one day), before
    anything starts. A non-zero exit status is the caller's to judge, not an error.
    """
    vetted = _vet(argv, env, trusted_dirs)
    program, argv, env = vetted.program, vetted.argv, vetted.env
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
            with _sigpipe_ignored():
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
    trusted_dirs: TrustedDirs = (),
) -> int:
    """Start `argv` in a session of its own and return its pid at once, never waiting for it.

    Standard output and error go to the log file `log_path` (opened here, appended to, mode 0600,
    never through a symbolic link); standard input is the null device; no other descriptor of this
    process is inherited.
    """
    vetted = _vet(argv, env, trusted_dirs)
    program, argv, env = vetted.program, vetted.argv, vetted.env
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
    argv: Sequence[str],
    env: Mapping[str, str],
    *,
    trusted_dirs: TrustedDirs = (),
    execvpe: ExecFunction = os.execvpe,
) -> NoReturn:
    """Replace this process with `argv` under `env` (the program is found on the PATH of `env`).

    `execvpe` is injectable so that a test never replaces the test run itself. SIGPIPE and SIGXFSZ
    are handed over as the default, not as Python ignores them; a failed hand-over puts them back.
    """
    vetted = _vet(argv, env, trusted_dirs)
    program, argv, env = vetted.program, vetted.argv, vetted.env
    sys.stdout.flush()
    sys.stderr.flush()
    saved = _default_signals()
    try:
        execvpe(argv[0], list(argv), dict(env))
    except OSError as error:
        _put_back_signals(saved)
        raise ProgramNotFound(program, error.strerror or type(error).__name__) from None
    except BaseException:
        _put_back_signals(saved)
        raise


# --- the rules -----------------------------------------------------------------------------------


def _shown(text: str) -> str:
    return repr(text[:SHOWN_NAME_CHARS])


def _encodable(text: str) -> bool:
    try:
        os.fsencode(text)
    except UnicodeEncodeError:
        return False
    return True


def _require_name(index: int, name: object) -> None:
    # the index, never the name: a token put where a name belongs must not reach an error text
    if not isinstance(name, str) or not name or "=" in name or "\0" in name or not _encodable(name):
        raise ProcRefused(f"environment variable name number {index} is not a valid name")


def _vet(argv: Sequence[str], env: Mapping[str, str], trusted_dirs: TrustedDirs) -> _Vetted:
    """Refuse a call that breaks a rule; return what will start and how."""
    program = _vet_argv(argv)
    _vet_env(env)
    _vet_env_rule(program, env)
    items = (_resolve(program, argv[0], env, _trusted_folders(trusted_dirs)), *argv[1:])
    if argv[0] == sys.executable:
        _vet_python(items)
    elif program in (GIT_PROGRAM, GH_PROGRAM):
        _vet_arguments(program, items)
    elif program in ARGUMENT_VETTED:
        violation = argument_violation(program, items[1:])
        if violation is not None:
            _refuse_argument(program, *violation)
    return _Vetted(program, items, _hardened(program, env))


def _vet_argv(argv: Sequence[str]) -> str:
    if not isinstance(argv, list | tuple) or not argv:
        raise ProcRefused("argv must be a non-empty list of strings")
    for index, item in enumerate(argv):
        if not isinstance(item, str) or "\0" in item or not _encodable(item):
            raise ProcRefused(f"argument number {index} is not an encodable string without NUL")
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
        if not isinstance(value, str) or "\0" in value or not _encodable(value):
            raise ProcRefused(f"environment variable number {index} has no valid value")


_OWN_ENV_RULES: Final[Mapping[str, Callable[[Mapping[str, str]], str | None]]] = MappingProxyType(
    {COSIGN_PROGRAM: cosign_env_violation, SKILLSPECTOR_PROGRAM: skillspector_env_violation}
)


def _vet_env_rule(program: str, env: Mapping[str, str]) -> None:
    """The git configuration rule: git and gh never read the configuration of the caller's home,
    and the places they read it from are absolute (a relative one would be a file in the cwd).
    cosign has a rule of its own (PROC-10): HOME and TUF_ROOT absolute, no COSIGN_ or SIGSTORE_.
    skillspector has one too (D-8): PATH, and HOME when present and absolute, nothing else."""
    if program in _OWN_ENV_RULES:
        violation = _OWN_ENV_RULES[program](env)
        if violation is not None:
            raise ProcRefused(f"{program} is refused: {violation}")
        return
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
    for name in required:
        if not os.path.isabs(env[name]):
            raise ProcRefused(f"{program} is refused: {name} must be an absolute path")
    if env.get(GIT_PROTOCOL_NAME, GIT_PROTOCOL_VALUE) != GIT_PROTOCOL_VALUE:
        raise ProcRefused(f"{program} is refused: {GIT_PROTOCOL_NAME} may only be the pinned list")
    ceiling = env.get(GIT_CEILING_NAME)
    if ceiling is not None and not all(map(os.path.isabs, ceiling.split(os.pathsep))):
        raise ProcRefused(f"{program} is refused: {GIT_CEILING_NAME} must name absolute folders")


def _hardened(program: str, env: Mapping[str, str]) -> dict[str, str]:
    """The environment the child gets: the given one, plus the git hardening for git and gh."""
    hardened = dict(env)
    if program in (GIT_PROGRAM, GH_PROGRAM):
        hardened[GIT_PROTOCOL_NAME] = GIT_PROTOCOL_VALUE
        hardened["GIT_CONFIG_COUNT"] = str(len(GIT_HARDENING))
        for index, (key, value) in enumerate(GIT_HARDENING):
            hardened[f"GIT_CONFIG_KEY_{index}"] = key
            hardened[f"GIT_CONFIG_VALUE_{index}"] = value
    return hardened


def _trusted_folders(trusted_dirs: TrustedDirs) -> frozenset[str]:
    if isinstance(trusted_dirs, str | bytes | os.PathLike):
        raise ProcRefused("trusted_dirs must be a list of absolute folders")
    folders: set[str] = set()
    for index, folder in enumerate(trusted_dirs):
        try:
            text = os.fspath(folder)
        except TypeError:
            text = ""
        if not isinstance(text, str) or not os.path.isabs(text):
            raise ProcRefused(f"trusted folder number {index} is not an absolute path")
        folders.add(os.path.realpath(text))
    return frozenset(folders)


def _resolve(program: str, first: str, env: Mapping[str, str], trusted: frozenset[str]) -> str:
    """The absolute file that will start (PROC-1): the running Python by its exact path, a path in a
    trusted folder, or the first regular executable file of the name on the absolute PATH."""
    if first == sys.executable:
        return first
    if os.sep in first or (os.altsep is not None and os.altsep in first):
        if not os.path.isabs(first) or os.path.realpath(os.path.dirname(first)) not in trusted:
            raise ProcRefused(
                f"{program} is refused: a program given by path must be absolute "
                "and in a trusted folder"
            )
        return _executable(program, first)
    if "PATH" not in env:
        raise ProcRefused(f"{program} is refused: PATH is not set")
    folders = env["PATH"].split(os.pathsep)
    for number, folder in enumerate(folders, 1):
        if not os.path.isabs(folder):
            raise ProcRefused(
                f"{program} is refused: PATH entry number {number} is not an absolute folder"
            )
    for folder in folders:
        candidate = os.path.join(folder, first)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise ProgramNotFound(program, os.strerror(errno.ENOENT))


def _executable(program: str, path: str) -> str:
    if not os.path.isfile(path):
        raise ProgramNotFound(program, os.strerror(errno.ENOENT))
    if not os.access(path, os.X_OK):
        raise ProgramNotFound(program, os.strerror(errno.EACCES))
    return path


def _vet_python(argv: Sequence[str]) -> None:
    """PROC-4: the running Python never puts the working folder on sys.path."""
    if len(argv) < 2 or argv[1] != PYTHON_ISOLATED_FLAG:
        raise ProcRefused(
            f"the running Python is started with {PYTHON_ISOLATED_FLAG} as its first flag"
        )


def _refuse_argument(program: str, index: int, reason: str) -> NoReturn:
    raise ProcRefused(f"{program} is refused: argument number {index} {reason}")


def _vet_arguments(program: str, argv: Sequence[str]) -> None:
    """PROC-2: the arguments of git and gh against ARGUMENT_RULES."""
    position = 1
    if program == GIT_PROGRAM and len(argv) > 1 and argv[1].startswith("-"):
        option, _, value = argv[1].partition("=")
        if option != GIT_DIR_OPTION or not os.path.isabs(value):
            _refuse_argument(program, 1, f"may only be {GIT_DIR_OPTION}=<absolute path> here")
        position = 2
    verb, position = _find_verb(program, argv, position)
    _vet_options(program, argv, verb, position)


def _find_verb(program: str, argv: Sequence[str], position: int) -> tuple[_Verb, int]:
    if position >= len(argv):
        raise ProcRefused(f"{program} is refused: it needs an allowed subcommand")
    for size in (2, 1):
        words = tuple(argv[position : position + size])
        verb = ARGUMENT_RULES.get((program, *words)) if len(words) == size else None
        if verb is not None:
            return verb, position + size
    return _refuse_argument(program, position, "is not an allowed subcommand")


def _vet_options(program: str, argv: Sequence[str], verb: _Verb, start: int) -> None:
    markers = END_OF_OPTIONS[program]
    tokens = enumerate(argv[start:], start)
    for index, token in tokens:
        if token in markers:
            for later, positional in tokens:
                if positional.startswith("-"):
                    _refuse_argument(
                        program, later, "starts with a hyphen after the end of options"
                    )
                if positional.startswith(verb.refused_prefixes):
                    _refuse_argument(program, later, "starts with a character this row refuses")
            return
        if not token.startswith("-"):
            _refuse_argument(program, index, "is a positional argument: put -- before it")
        _vet_option(program, index, token, verb, tokens)


def _vet_option(
    program: str, index: int, token: str, verb: _Verb, tokens: Iterator[tuple[int, str]]
) -> None:
    if token in verb.switches:
        return
    name, equals, value = token.partition("=")
    if name not in verb.valued:
        _refuse_argument(program, index, "is an option that is not allowed here")
    if not equals:
        index, value = next(tokens, (index, ""))
    if not value or value.startswith("-"):
        _refuse_argument(program, index, "needs a plain value that does not start with a hyphen")
    allowed = dict(verb.only_values).get(name)
    if allowed is not None and value not in allowed:
        _refuse_argument(program, index, f"may only be one of {', '.join(allowed)} here")


def _require_limits(timeout_s: float, max_output_bytes: int) -> None:
    if not 0 < timeout_s < float("inf"):  # also False for nan
        raise ValueError(f"timeout_s must be positive and finite, got {timeout_s}")
    if timeout_s > MAX_TIMEOUT_S:
        raise ValueError(f"timeout_s must be at most {MAX_TIMEOUT_S:g} seconds, got {timeout_s}")
    if max_output_bytes < 1:
        raise ValueError(f"max_output_bytes must be positive, got {max_output_bytes}")


def _require_folder(cwd: str | os.PathLike[str]) -> None:
    if not os.path.isdir(cwd):
        raise ProcRefused("cwd is not an existing folder")


# --- signals -------------------------------------------------------------------------------------


def _on_main_thread() -> bool:
    return threading.current_thread() is threading.main_thread()


@contextlib.contextmanager
def _sigpipe_ignored() -> Iterator[None]:
    """While standard input is fed, a closed pipe is a BrokenPipeError, not a signal that ends the
    caller (the CLI sets the default disposition): the caller's own one is put back afterwards."""
    if not _on_main_thread():
        yield
        return
    previous = signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    try:
        yield
    finally:
        signal.signal(signal.SIGPIPE, signal.SIG_DFL if previous is None else previous)


def _default_signals() -> list[tuple[signal.Signals, Any]]:
    """Make the signals Python changes at its start default again for the program that is about to
    replace this process; return what they were."""
    if not _on_main_thread():
        return []
    saved = [(number, signal.getsignal(number)) for number in HANDED_OVER_SIGNALS]
    for number in HANDED_OVER_SIGNALS:
        signal.signal(number, signal.SIG_DFL)
    return saved


def _put_back_signals(saved: list[tuple[signal.Signals, Any]]) -> None:
    for number, handler in saved:
        signal.signal(number, signal.SIG_DFL if handler is None else handler)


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

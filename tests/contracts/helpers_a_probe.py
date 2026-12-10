"""The instruments of the contracts about what a run does to the machine and to itself.

Not a test module. Snapshots of folders (IC-12, IC-16), a child interpreter that records every
write its program makes (IC-12), a fresh interpreter that lists what an import loads (IC-13), a
child interpreter that fixes the clock of the program and moves every other source of time
(IC-17), and the real console script (IC-15). Each is shown to see what it is meant to see in
`test_helpers_a_probe.py`.

A contract derives its expectations from the contract text: nothing here holds an expected value.
"""

import hashlib
import json
import os
import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.support.adversarial import CLI_TIMEOUT_S, CliResult, cli_environment

DIGEST_LIMIT_BYTES: Final = 8 << 20
ROOT_NAME: Final = "."
SCRIPT_NAME: Final = "yakiire"
TEXT_ERRORS: Final = "replace"

# --- snapshots ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Entry:
    """What a snapshot keeps of one path: its kind (`dir`, `file`, `symlink` or `other`), mode,
    size (0 for a folder), time of last change, the sha256 of a file's bytes (empty when the
    snapshot is taken without content, for a file over 8 MiB and for anything but a file) and the
    text of a link."""

    kind: str
    mode: int
    size: int
    mtime_ns: int
    digest: str
    target: str


type Snapshot = Mapping[str, Entry]


def snapshot(root: Path, *, content: bool = True) -> Snapshot:
    """Every path below `root` (and `root` itself, as `.`) by its path relative to `root`.

    A pipe, a socket or a device is listed and never opened. A file is read only with `content`
    and only up to 8 MiB. A folder keeps its time of last change, so a file written in it and
    removed again still shows.
    """
    found: dict[str, Entry] = {}
    pending: list[tuple[str, str]] = [(ROOT_NAME, os.fspath(root))]
    while pending:
        rel, path = pending.pop()
        info = os.lstat(path)
        found[rel] = _entry(path, info, content)
        if stat.S_ISDIR(info.st_mode):
            with os.scandir(path) as scanner:
                pending.extend(
                    (_join(rel, item.name), item.path) for item in sorted(scanner, key=_name)
                )
    return dict(sorted(found.items()))


def differences(before: Snapshot, after: Snapshot) -> tuple[str, ...]:
    """What happened between two snapshots, one line each: `created X`, `removed X`, `changed X`."""
    lines = [f"created {rel}" for rel in after if rel not in before]
    lines.extend(f"removed {rel}" for rel in before if rel not in after)
    lines.extend(f"changed {rel}" for rel in before if rel in after and before[rel] != after[rel])
    return tuple(sorted(lines))


def _name(item: os.DirEntry[str]) -> str:
    return item.name


def _join(rel: str, name: str) -> str:
    return name if rel == ROOT_NAME else f"{rel}/{name}"


def _entry(path: str, info: os.stat_result, content: bool) -> Entry:
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISDIR(info.st_mode):
        return Entry("dir", mode, 0, info.st_mtime_ns, "", "")
    if stat.S_ISLNK(info.st_mode):
        return Entry("symlink", mode, info.st_size, info.st_mtime_ns, "", os.readlink(path))
    if not stat.S_ISREG(info.st_mode):
        return Entry("other", mode, info.st_size, info.st_mtime_ns, "", "")
    digest = ""
    if content and info.st_size <= DIGEST_LIMIT_BYTES:
        with open(path, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
    return Entry("file", mode, info.st_size, info.st_mtime_ns, digest, "")


# --- a child interpreter that records every write ------------------------------------------------

# The hook is installed after the log file is open, and the log is written with `os.write` (which
# raises no audit event), so the instrument leaves no trace in its own record. `open` raises an
# event for a file opened for writing in any way (a mode of the built-in `open`, or the flags of
# `os.open`); the other names are the calls that change a folder, a file or a link without it.
AUDIT_DRIVER: Final = r"""
import json
import os
import sys

log_path, mode, *rest = sys.argv[1:]
log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
writes = []
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
WATCHED = frozenset({
    "os.mkdir", "os.rmdir", "os.remove", "os.rename", "os.symlink", "os.link", "os.chmod",
    "os.chown", "os.truncate", "os.utime", "os.mkfifo", "os.mknod", "os.chflags", "os.setxattr",
    "os.removexattr", "shutil.copyfile", "shutil.copymode", "shutil.copystat",
    "shutil.copytree", "shutil.move", "shutil.rmtree", "shutil.chown", "sqlite3.connect",
    "tempfile.mkstemp", "tempfile.mkdtemp", "subprocess.Popen", "os.system", "os.exec",
    "os.posix_spawn", "os.spawn", "os.fork",
})


def watch(event, args):
    try:
        if event == "open":
            path, open_mode, flags = args
            if isinstance(path, int):
                return
            by_flags = isinstance(flags, int) and bool(flags & WRITE_FLAGS)
            by_mode = isinstance(open_mode, str) and any(c in open_mode for c in "wax+")
            if by_flags or by_mode:
                writes.append([event, str(path)])
        elif event in WATCHED:
            writes.append([event, repr(args)[:300]])
    except Exception as error:
        writes.append(["hook-error", repr(error)])


sys.addaudithook(watch)
code = 0
try:
    if mode == "code":
        exec(compile(rest[0], "<probe>", "exec"), {"__name__": "__main__"})
    else:
        from yakiire.cli import main

        sys.argv = ["yakiire", *rest]
        main()
except SystemExit as stop:
    code = stop.code if isinstance(stop.code, int) else (0 if stop.code is None else 1)
sys.stdout.flush()
sys.stderr.flush()
os.write(log_fd, json.dumps({"writes": writes}).encode("utf-8"))
os.close(log_fd)
os._exit(code)
"""
LOG_NAME: Final = "audit.json"


@dataclass(frozen=True, slots=True)
class Write:
    """One call that changes something: the event of the interpreter and what it was about."""

    event: str
    detail: str


@dataclass(frozen=True, slots=True, eq=False)
class Audited:
    returncode: int
    stdout: str
    stderr: str
    writes: tuple[Write, ...]


def run_audited(
    args: Sequence[str],
    *,
    cwd: Path,
    home: Path,
    state: Path,
    tmp: Path,
    probe: Path,
    stdin: bytes | None = None,
) -> Audited:
    """`yakiire ARGS...` in a child interpreter (`-I -B`, 30 s) that records every write.

    `cwd`, `home` (HOME), `state` (YAKIIRE_HOME) and `tmp` (TMPDIR) are the folders the program
    sees; `probe` holds the record and must be none of them.
    """
    return _run_driver("cli", args, cwd, home, state, tmp, probe, stdin)


def run_audited_code(
    source: str, *, cwd: Path, home: Path, state: Path, tmp: Path, probe: Path
) -> Audited:
    """Python `source` run in the same instrument, to show what it sees."""
    return _run_driver("code", [source], cwd, home, state, tmp, probe, None)


def _run_driver(
    mode: str,
    payload: Sequence[str],
    cwd: Path,
    home: Path,
    state: Path,
    tmp: Path,
    probe: Path,
    stdin: bytes | None,
) -> Audited:
    log = probe / LOG_NAME
    environment = cli_environment({"YAKIIRE_HOME": str(state), "TMPDIR": str(tmp)}, home=home)
    done = subprocess.run(
        [sys.executable, "-I", "-B", "-c", AUDIT_DRIVER, str(log), mode, *payload],
        cwd=cwd,
        env=environment,
        input=stdin if stdin is not None else b"",
        capture_output=True,
        timeout=CLI_TIMEOUT_S,
        check=False,
    )
    recorded = json.loads(log.read_text(encoding="utf-8"))
    return Audited(
        done.returncode,
        done.stdout.decode("utf-8", TEXT_ERRORS),
        done.stderr.decode("utf-8", TEXT_ERRORS),
        tuple(Write(str(event), str(detail)) for event, detail in recorded["writes"]),
    )


# --- what an import loads ---------------------------------------------------------------------


def loaded_modules(statement: str, *, cwd: Path) -> frozenset[str]:
    """The names in `sys.modules` of a fresh interpreter (`-I`: neither `cwd` nor the environment
    reach its import path) after it ran `statement`, which must succeed. The statement may print:
    the names are the last line of the output."""
    code = f"import json, sys\n{statement}\nprint(json.dumps(sorted(sys.modules)))\n"
    done = subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=cwd,
        env=cli_environment(None, home=cwd),
        capture_output=True,
        timeout=CLI_TIMEOUT_S,
        check=False,
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", TEXT_ERRORS)
    return frozenset(json.loads(done.stdout.splitlines()[-1]))


# --- a fixed clock ----------------------------------------------------------------------------

# The clock the program takes its time from (`SystemClock`) is fixed at `fixed_ms`; `time.time`
# and `time.time_ns` are moved by `skew_s`, so a program that reads the time anywhere but through
# its clock gives another output for another skew.
FIXED_CLOCK_DRIVER: Final = r"""
import sys
import time

fixed_ms = int(sys.argv[1])
skew_s = float(sys.argv[2])
argv = sys.argv[3:]

from yakiire.core import clock


def fixed(self):
    return fixed_ms


clock.SystemClock.now_ms = fixed
real_time, real_time_ns = time.time, time.time_ns
time.time = lambda: real_time() + skew_s
time.time_ns = lambda: real_time_ns() + int(skew_s * 1_000_000_000)

from yakiire.cli import main

sys.argv = ["yakiire", *argv]
main()
"""


def run_fixed_clock(
    args: Sequence[str], *, cwd: Path, home: Path, fixed_ms: int, skew_s: float
) -> CliResult:
    """`yakiire ARGS...` in a child interpreter (`-I -B`, 30 s) whose clock reads `fixed_ms`."""
    done = subprocess.run(
        [sys.executable, "-I", "-B", "-c", FIXED_CLOCK_DRIVER, str(fixed_ms), str(skew_s), *args],
        cwd=cwd,
        env=cli_environment(None, home=home),
        capture_output=True,
        timeout=CLI_TIMEOUT_S,
        check=False,
    )
    return CliResult(
        done.returncode,
        done.stdout.decode("utf-8", TEXT_ERRORS),
        done.stderr.decode("utf-8", TEXT_ERRORS),
    )


# --- the real console script -------------------------------------------------------------------


def console_script() -> Path | None:
    """The `yakiire` script next to the interpreter, or None when the project is not installed
    in this environment."""
    candidate = Path(sys.executable).parent / SCRIPT_NAME
    return candidate if candidate.is_file() and os.access(candidate, os.X_OK) else None


def run_script(
    args: Sequence[str], *, cwd: Path, home: Path, extra: Mapping[str, str] | None = None
) -> CliResult:
    """The console script with `args` in `cwd` (30 s): the program as a user starts it, whose
    import path starts at the folder of the script and never at the working folder."""
    script = console_script()
    assert script is not None, "the yakiire console script is not installed in this environment"
    done = subprocess.run(
        [str(script), *args],
        cwd=cwd,
        env=cli_environment(extra, home=home),
        capture_output=True,
        timeout=CLI_TIMEOUT_S,
        check=False,
    )
    return CliResult(
        done.returncode,
        done.stdout.decode("utf-8", TEXT_ERRORS),
        done.stderr.decode("utf-8", TEXT_ERRORS),
    )

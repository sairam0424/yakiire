"""The child of the approval attack tests (wave 2, S12-C, U14): one real approval, run for real.

Started as `<python> -I approval_harness.py <spec.json> [direct]`. In isolated mode this folder is
not on `sys.path`, so the file imports the standard library and `yakiire` only (the package is
found through the installed environment, as the children of `test_import_cost.py` do); everything
else (the command, the home, the folder to work in, how to play the attacker) comes from the JSON
spec file, and no module of `tests` is imported.

Two modes. `direct` builds the REAL app (`build_lock_app` or `build_baseline_app`) over the real
parts of `default_deps()`: the real `SystemTerminal`, the real clock, a copy of the real
environment. It runs ONE command with the argument list of the spec, and then publishes one line
`APPROVAL-HARNESS-RESULT {json}` on standard output and the same JSON in `result_path`: the exit
code, whether standard input and output were terminals, and the rows the ledger of the home holds
afterwards (read-only). `pty_driver` is the attacker: it opens a pseudo-terminal, starts this file
in `direct` mode on it and plays the person (it answers the challenge it reads in the prompt, a
wrong one, or nothing), with standard input and output each either the terminal or something else,
so that one rule at a time can be taken away. What it saw goes to `<result_path>.driver`.

Every run sets `signal.alarm`. When it fires, the process kills the child it started, writes
`{"timed_out": true}` as the result (unless one exists) and exits 124, so a host whose
pseudo-terminals misbehave cannot hang the tests that start this file.
"""

import contextlib
import json
import os
import re
import signal
import subprocess
import sys
from pathlib import Path
from types import FrameType
from typing import Any, Final

RESULT_MARKER: Final = "APPROVAL-HARNESS-RESULT "
DRIVER_SUFFIX: Final = ".driver"
FORCE_DIRECT: Final = "direct"
ALARM_EXIT: Final = 124
DEFAULT_ALARM_S: Final = 15
POLL_S: Final = 0.2
READ_CHUNK: Final = 4096
WAIT_AFTER_EXIT_S: Final = 5
TRANSCRIPT_TAIL: Final = 4000
PROMPT: Final = re.compile(rb"Type ([0-9a-f]{8}-[0-9a-f]{6}) to approve, anything else cancels: ")
ROW_COLUMNS: Final = ("event", "subject_key", "actor", "detail_json")


def _is_tty(descriptor: int) -> bool:
    try:
        return os.isatty(descriptor)
    except OSError:
        return False


def _write_result(spec: dict[str, Any], result: dict[str, Any], *, replace: bool) -> None:
    path = Path(str(spec["result_path"]))
    if path.exists() and not replace:
        return
    staging = path.with_name(path.name + ".tmp")
    staging.write_text(json.dumps(result, separators=(",", ":")), encoding="utf-8")
    os.replace(staging, path)


class _Watch:
    """The alarm: when it fires, kill the child (if any), record the timeout and leave."""

    def __init__(self, spec: dict[str, Any]) -> None:
        self.spec = spec
        self.child: subprocess.Popen[bytes] | None = None

    def arm(self) -> None:
        signal.signal(signal.SIGALRM, self._fired)
        signal.alarm(int(self.spec.get("alarm_s", DEFAULT_ALARM_S)))

    def _fired(self, signum: int, frame: FrameType | None) -> None:
        if self.child is not None and self.child.poll() is None:
            with contextlib.suppress(ProcessLookupError):  # it may end before the kill
                os.killpg(self.child.pid, signal.SIGKILL)
        _write_result(self.spec, {"timed_out": True}, replace=False)
        os._exit(ALARM_EXIT)


def _build_app(name: str) -> Any:
    from yakiire.supplychain.lock_context import default_deps

    deps = default_deps()
    if name == "lock":
        from yakiire.supplychain.cli_lock import build_lock_app

        return build_lock_app(deps)
    if name == "baseline":
        from yakiire.supplychain.cli_baseline import build_baseline_app

        return build_baseline_app(deps)
    raise SystemExit(f"approval_harness: unknown app {name!r}")


def _run_app(app: Any, argv: list[str]) -> int:
    try:
        app(args=argv, prog_name="yakiire-approval")
    except SystemExit as leaving:
        code = leaving.code
        if code is None:
            return 0
        return code if isinstance(code, int) else 1
    return 0


def _read_rows(home: Path) -> list[dict[str, str]]:
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.baseline_event import ledger_for

    clock = SystemClock()
    handle = ledger_for(home, clock, UlidGenerator(clock), write=False)
    if handle is None:
        return []
    try:
        cursor = handle.conn.execute(f"SELECT {', '.join(ROW_COLUMNS)} FROM sec_ledger ORDER BY id")
        return [dict(zip(ROW_COLUMNS, row, strict=True)) for row in cursor.fetchall()]
    finally:
        handle.close()


def run_direct(spec: dict[str, Any]) -> dict[str, Any]:
    """Run the one command of the spec against the real parts and describe what happened."""
    os.chdir(Path(str(spec["cwd"])))
    seen = {"stdin_tty": _is_tty(0), "stdout_tty": _is_tty(1)}
    app = _build_app(str(spec["app"]))
    exit_code = _run_app(app, [str(item) for item in spec["argv"]])
    return {
        "timed_out": False,
        "exit_code": exit_code,
        **seen,
        "rows": _read_rows(Path(str(spec["home"]))),
    }


def _publish(spec: dict[str, Any], result: dict[str, Any]) -> None:
    _write_result(spec, result, replace=True)
    sys.stdout.write(RESULT_MARKER + json.dumps(result, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _answer_for(mode: str, challenge: str) -> str | None:
    """What the attacker types at the prompt, or None to type nothing."""
    if mode == "challenge":
        return challenge
    if mode == "wrong_nonce":
        return challenge[:-1] + ("0" if challenge[-1] != "0" else "1")
    return None


def _open_streams(driver: dict[str, Any], slave: int) -> tuple[int, int, list[int]]:
    """(stdin, stdout, descriptors this process closes once the child has started)."""
    opened: list[int] = []
    stdin_kind = str(driver.get("stdin", "pty"))
    if stdin_kind == "pipe":
        read_end, write_end = os.pipe()
        os.write(write_end, str(driver.get("stdin_text", "")).encode("utf-8"))
        os.close(write_end)
        opened.append(read_end)
        stdin_fd = read_end
    elif stdin_kind == "null":
        stdin_fd = os.open(os.devnull, os.O_RDONLY)
        opened.append(stdin_fd)
    else:
        stdin_fd = slave
    if str(driver.get("stdout", "pty")) == "file":
        stdout_fd = os.open(
            str(driver["stdout_file"]), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
        )
        opened.append(stdout_fd)
    else:
        stdout_fd = slave
    return stdin_fd, stdout_fd, opened


def drive(spec: dict[str, Any], spec_path: Path, watch: _Watch) -> None:
    """Start this file in `direct` mode on a pseudo-terminal and play the person at the prompt."""
    import pty
    import select

    driver = dict(spec.get("driver", {}))
    mode = str(driver.get("answer", "none"))
    master, slave = pty.openpty()
    stdin_fd, stdout_fd, opened = _open_streams(driver, slave)
    command = [sys.executable, "-I", str(Path(__file__).resolve()), str(spec_path), FORCE_DIRECT]
    child = subprocess.Popen(
        command,
        stdin=stdin_fd,
        stdout=stdout_fd,
        stderr=slave,
        close_fds=True,
        start_new_session=True,
    )
    watch.child = child
    os.close(slave)
    for descriptor in opened:
        os.close(descriptor)
    transcript = bytearray()
    prompt_seen = False
    answered = False
    while True:
        ready, _, _ = select.select([master], [], [], POLL_S)
        if not ready:
            if child.poll() is not None:
                break
            continue
        try:
            data = os.read(master, READ_CHUNK)
        except OSError:
            break  # the child closed its side of the terminal
        if not data:
            break
        transcript.extend(data)
        found = PROMPT.search(bytes(transcript))
        if found is not None and not prompt_seen:
            prompt_seen = True
            answer = _answer_for(mode, found.group(1).decode("ascii"))
            if answer is not None:
                os.write(master, (answer + "\n").encode("utf-8"))
                answered = True
    child.wait(timeout=WAIT_AFTER_EXIT_S)
    os.close(master)
    seen = {
        "answer_mode": mode,
        "prompt_seen": prompt_seen,
        "answered": answered,
        "child_returncode": child.returncode,
        "transcript": transcript.decode("utf-8", "replace")[-TRANSCRIPT_TAIL:],
    }
    Path(str(spec["result_path"]) + DRIVER_SUFFIX).write_text(json.dumps(seen), encoding="utf-8")


def main(argv: list[str]) -> int:
    spec_path = Path(argv[1])
    spec: dict[str, Any] = json.loads(spec_path.read_text(encoding="utf-8"))
    force_direct = argv[2:3] == [FORCE_DIRECT]
    watch = _Watch(spec)
    watch.arm()
    if spec.get("mode") == "pty_driver" and not force_direct:
        drive(spec, spec_path, watch)
        return 0
    _publish(spec, run_direct(spec))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

"""This side of the audit probe: start the child, read what it printed (IC-30, dynamic part).

`audit_probe_b.py` is a script that runs in a child interpreter started with `-I`, under a hook
for the audit events that start a process, and prints what the hook saw as one JSON document. The
functions here start it for a list of commands (`run_commands`) or for the ways of reaching a
starter that the probe knows (`run_forms`), with an environment that is built here from nothing
(nothing of this process's environment is passed on), and turn the JSON back into typed values.

The child gets 30 seconds, like every subprocess of the contracts. A child that does not end, or
does not print one JSON object, fails the test that started it, with what it wrote to its standard
error.
"""

import json
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.contracts.helpers_b import Sandbox, as_int, as_list, as_object, as_text

PROBE: Final = Path(__file__).with_name("audit_probe_b.py")
CHILD_TIMEOUT_S: Final = 30
SPEC_FILE: Final = "probe-spec.json"
CLEAN_EXITS: Final = (0, 1, 3)

# the events that the interpreter raises for a `Popen` as seen from the C side (Python 3.14 on):
# they repeat the words of the `Popen` event and are not a start of their own
TWIN_EVENTS: Final = frozenset({"_posixsubprocess.fork_exec"})
POPEN_EVENT: Final = "subprocess.Popen"


@dataclass(frozen=True, slots=True)
class Command:
    """One command line for the child: its arguments, what it reads on standard input and the exit
    codes that its contract allows (a run outside them failed to do what it was asked)."""

    args: tuple[str, ...]
    exits: tuple[int, ...] = CLEAN_EXITS
    stdin: str | None = None


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """One audit event that starts a process, as the probe kept it: `during` is the command that
    was running (its words joined by a space), or `<import>` and `<end>`; the other fields are
    what the event carries and None for what it does not."""

    event: str
    during: str
    path: str | None
    argv: tuple[str, ...] | None
    command: str | None
    cwd: str | None


@dataclass(frozen=True, slots=True)
class ProbeRun:
    """How one command of the child ended."""

    args: tuple[str, ...]
    exit_code: int
    crashed: bool
    stdout_chars: int
    stderr: str


@dataclass(frozen=True, slots=True)
class ProbeReport:
    """Everything the child printed: the commands it ran and every event it saw, in order."""

    runs: tuple[ProbeRun, ...]
    events: tuple[AuditEvent, ...]


def child_environment(box: Sandbox, path_dir: Path) -> dict[str, str]:
    """The whole environment of the child: PATH is `path_dir` alone (whatever it holds is what
    can be found), HOME and YAKIIRE_HOME and TMPDIR are folders of the sandbox."""
    scratch = box.home.parent / "tmp"
    scratch.mkdir(exist_ok=True)
    return {
        "PATH": str(path_dir),
        "HOME": str(box.home),
        "YAKIIRE_HOME": str(box.home / ".yakiire"),
        "TMPDIR": str(scratch),
    }


def _start(box: Sandbox, path_dir: Path, *arguments: str) -> dict[str, object]:
    completed = subprocess.run(
        [sys.executable, "-I", str(PROBE), *arguments],
        cwd=box.work,
        env=child_environment(box, path_dir),
        capture_output=True,
        text=True,
        timeout=CHILD_TIMEOUT_S,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    return as_object(json.loads(completed.stdout))


def run_commands(box: Sandbox, commands: Sequence[Command], *, path_dir: Path) -> ProbeReport:
    """Run `commands` one after the other in one child (working folder `box.work`, PATH `path_dir`)
    and return what happened."""
    spec = box.home.parent / SPEC_FILE
    items = [{"args": list(command.args), "stdin": command.stdin} for command in commands]
    spec.write_text(json.dumps(items), encoding="utf-8")
    document = _start(box, path_dir, "run", str(spec))
    return ProbeReport(
        runs=tuple(_read_run(item) for item in as_list(document["runs"])),
        events=tuple(read_event(item) for item in as_list(document["events"])),
    )


def run_forms(
    box: Sandbox, *, path_dir: Path, forms: Sequence[str]
) -> Mapping[str, tuple[AuditEvent, ...]]:
    """Run each way of reaching a starter that the probe knows, `forms`, in one child; the events
    each of them made, by name."""
    document = _start(box, path_dir, "reach", *forms)
    found = as_object(document["forms"])
    return {name: tuple(read_event(item) for item in as_list(found[name])) for name in forms}


def starts_of(events: Sequence[AuditEvent]) -> tuple[AuditEvent, ...]:
    """The events that are a start of their own: all of them except a twin event that repeats the
    words of a `Popen` event of the same command (the interpreter's second view of that start)."""
    popens = {(event.during, event.argv) for event in events if event.event == POPEN_EVENT}
    return tuple(
        event
        for event in events
        if not (event.event in TWIN_EVENTS and (event.during, event.argv) in popens)
    )


# --- reading the JSON ---------------------------------------------------------------------------


def _optional_text(value: object) -> str | None:
    return None if value is None else as_text(value)


def _optional_words(value: object) -> tuple[str, ...] | None:
    return None if value is None else tuple(as_text(word) for word in as_list(value))


def read_event(item: object) -> AuditEvent:
    record = as_object(item)
    return AuditEvent(
        event=as_text(record["event"]),
        during=as_text(record["during"]),
        path=_optional_text(record.get("path")),
        argv=_optional_words(record.get("argv")),
        command=_optional_text(record.get("command")),
        cwd=_optional_text(record.get("cwd")),
    )


def _read_run(item: object) -> ProbeRun:
    record = as_object(item)
    return ProbeRun(
        args=tuple(as_text(word) for word in as_list(record["args"])),
        exit_code=as_int(record["exit_code"]),
        crashed=record["crashed"] is True,
        stdout_chars=as_int(record["stdout_chars"]),
        stderr=as_text(record["stderr"]),
    )

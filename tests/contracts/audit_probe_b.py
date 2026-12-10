"""The child of the dynamic part of IC-30: the command line under a hook for audit events.

Run as `python -I audit_probe_b.py run SPEC` (the commands of the JSON file SPEC, each as
`{"args": [...], "stdin": text or null}`) or as `python -I audit_probe_b.py reach FORM...` (the ways
of reaching a starter named here, see `REACH_FORMS`). It prints one JSON object on standard output:

* `run`: `{"runs": [...], "events": [...]}`, one run for each command (its arguments, exit code,
  whether it ended with an exception that is no exit, how many characters it printed and what it
  printed on standard error) and every watched event in the order it happened;
* `reach`: `{"forms": {FORM: [events]}}`, the watched events that each form made.

The hook (PEP 578, `sys.addaudithook`) is installed before the package is imported, so a process
that is started while a module is imported is seen too (its events carry `during` `<import>`). It
writes down the audit events that start a process: `os.system`, `os.exec`, `os.posix_spawn`,
`os.spawn`, `os.fork`, `os.forkpty`, `pty.spawn`, `subprocess.Popen` and every event of `ctypes`
and of `_posixsubprocess`. It keeps the program, the words and the folder of a start and nothing
else: never the environment, which can hold anything.

This file stands alone on purpose. It is started with `-I`, so nothing of the test suite is on its
path and a module that it needs is one of the standard library or of the package under test. The
parent imports it only for `is_watched`, `project` and `REACH_FORMS`, which run nothing.
"""

import builtins
import json
import operator
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from types import ModuleType
from typing import Final, Protocol, cast

WATCHED_EVENTS: Final = frozenset(
    {
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.spawn",
        "os.fork",
        "os.forkpty",
        "pty.spawn",
        "subprocess.Popen",
    }
)
WATCHED_PREFIXES: Final = ("ctypes.", "_posixsubprocess.")
# where the program, the words and the folder of a start are among the arguments of its event; no
# other argument is kept
KEPT_ARGUMENTS: Final[Mapping[str, Mapping[str, int]]] = {
    "subprocess.Popen": {"path": 0, "argv": 1, "cwd": 2},
    "_posixsubprocess.fork_exec": {"argv": 1},
    "os.system": {"command": 0},
    "os.exec": {"path": 0, "argv": 1},
    "os.posix_spawn": {"path": 0, "argv": 1},
    "os.spawn": {"path": 1, "argv": 2},
    "pty.spawn": {"argv": 0},
}
IMPORT_LABEL: Final = "<import>"
END_LABEL: Final = "<end>"
TERMINAL_COLUMNS: Final = "200"
HARMLESS_COMMAND: Final = "true"
STARTER_NAME: Final = "system"
HARMLESS_PROGRAM: Final = ("-I", "-c", "pass")


# --- what the hook keeps ------------------------------------------------------------------------


def is_watched(event: str) -> bool:
    """True when the audit event `event` is one that starts a process (or could)."""
    return event in WATCHED_EVENTS or event.startswith(WATCHED_PREFIXES)


def _text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value
    if isinstance(value, os.PathLike):
        return os.fsdecode(value)
    return f"<{type(value).__name__}>"


def _plain(name: str, value: object) -> str | list[str] | None:
    """A kept argument as text, or as a list of texts for the words; None stays None."""
    if value is None:
        return None
    if isinstance(value, list | tuple):
        return [_text(item) for item in value]
    return [_text(value)] if name == "argv" else _text(value)


def project(event: str, args: Sequence[object]) -> dict[str, object]:
    """What is kept of an event: its name, and of its arguments only the ones that name the
    program (`path`, `argv`, `command`, `cwd`). An event with none keeps its name alone."""
    fields = KEPT_ARGUMENTS.get(event, {})
    kept = {name: _plain(name, args[index]) for name, index in fields.items() if index < len(args)}
    return {"event": event, **kept}


class Recorder:
    """The hook: it keeps the watched events with the label of the command that was running."""

    def __init__(self) -> None:
        self.during = IMPORT_LABEL
        self.events: list[dict[str, object]] = []

    def __call__(self, event: str, args: tuple[object, ...]) -> None:
        if is_watched(event):
            self.events.append({**project(event, args), "during": self.during})


class Waitable(Protocol):
    """What a started process gives back: something to wait for."""

    def wait(self) -> int: ...


type Launcher = Callable[[list[str]], Waitable]


# --- the ways to reach a starter ----------------------------------------------------------------
# Each form starts one harmless process by a route. The first is direct; the ones that follow are
# the routes that a scan of the source cannot follow (the docstring of starters_b.py names them);
# the last three are direct as well, for the events that the others do not make. The names are the
# keys of REACH_FORMS and of the tests; the bodies are what the scan of text is tried on.
# The command is the constant `true` (a shell builtin) and the program is this interpreter run with
# `-I -c pass`: nothing from outside reaches a starter here, so the calls of os.system are safe.


def direct() -> object:
    return os.system(HARMLESS_COMMAND)


def sys_modules() -> object:
    return sys.modules["os"].system(HARMLESS_COMMAND)


def module_dict() -> object:
    return os.__dict__["system"](HARMLESS_COMMAND)


def vars_of_module() -> object:
    return vars(os)["system"](HARMLESS_COMMAND)


def methodcaller() -> object:
    return operator.methodcaller("system", HARMLESS_COMMAND)(os)


def builtins_getattr() -> object:
    return builtins.getattr(os, STARTER_NAME)(HARMLESS_COMMAND)


def tuple_unpacking() -> object:
    module, _ = os, 0
    return module.system(HARMLESS_COMMAND)


def loop_variable() -> object:
    result: object = None
    for module in (os,):
        result = module.system(HARMLESS_COMMAND)
    return result


def parameter() -> object:
    def call(module: ModuleType) -> object:
        return module.system(HARMLESS_COMMAND)

    return call(os)


def computed_module_name() -> object:
    import importlib

    return importlib.import_module("o" + "s").system(HARMLESS_COMMAND)


def computed_ctypes_name() -> object:
    import importlib

    loaded = importlib.import_module("ct" + "ypes")
    return loaded.CDLL(None).system(HARMLESS_COMMAND.encode())


def subclass_walk() -> object:
    import importlib

    importlib.import_module("sub" + "process")
    found = next(
        each
        for each in object.__subclasses__()
        if each.__name__ == "Popen" and each.__module__ == "sub" + "process"
    )
    return cast(Launcher, found)([sys.executable, *HARMLESS_PROGRAM]).wait()


def popen_direct() -> object:
    import subprocess

    return subprocess.Popen([sys.executable, *HARMLESS_PROGRAM]).wait()


def posix_spawn_direct() -> object:
    pid = os.posix_spawn(sys.executable, [sys.executable, *HARMLESS_PROGRAM], {})
    return os.waitpid(pid, 0)


def fork_direct() -> object:
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    return os.waitpid(pid, 0)


REACH_FORMS: Final[Mapping[str, Callable[[], object]]] = {
    "direct": direct,
    "sys_modules": sys_modules,
    "module_dict": module_dict,
    "vars_of_module": vars_of_module,
    "methodcaller": methodcaller,
    "builtins_getattr": builtins_getattr,
    "tuple_unpacking": tuple_unpacking,
    "loop_variable": loop_variable,
    "parameter": parameter,
    "computed_module_name": computed_module_name,
    "computed_ctypes_name": computed_ctypes_name,
    "subclass_walk": subclass_walk,
    "popen_direct": popen_direct,
    "posix_spawn_direct": posix_spawn_direct,
    "fork_direct": fork_direct,
}


# --- the two modes ------------------------------------------------------------------------------


def _read_spec(path: str) -> list[tuple[list[str], str | None]]:
    items = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(items, list):
        raise ValueError("the spec is not a list")
    spec: list[tuple[list[str], str | None]] = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("args"), list):
            raise ValueError("a command of the spec has no list of arguments")
        stdin = item.get("stdin")
        if stdin is not None and not isinstance(stdin, str):
            raise ValueError("the standard input of a command is not text")
        spec.append(([str(word) for word in item["args"]], stdin))
    return spec


def run_commands(path: str, recorder: Recorder) -> list[dict[str, object]]:
    """Run the commands of the spec `path` in this process, one after the other, with the real
    command line (`yakiire.cli.app`) and the hook of `recorder` in place."""
    from typer.testing import CliRunner

    from yakiire.cli import app

    runner = CliRunner()
    runs: list[dict[str, object]] = []
    for args, stdin in _read_spec(path):
        recorder.during = " ".join(args)
        result = runner.invoke(app, args, input=stdin, env={"COLUMNS": TERMINAL_COLUMNS})
        crashed = result.exception is not None and not isinstance(result.exception, SystemExit)
        runs.append(
            {
                "args": args,
                "exit_code": result.exit_code,
                "crashed": crashed,
                "stdout_chars": len(result.stdout),
                "stderr": result.stderr,
            }
        )
    return runs


def run_forms(names: Sequence[str], recorder: Recorder) -> dict[str, list[dict[str, object]]]:
    """Run each form of `names` and return the watched events that it made."""
    for name in names:
        recorder.during = name
        REACH_FORMS[name]()
    return {name: [event for event in recorder.events if event["during"] == name] for name in names}


def main(argv: Sequence[str]) -> int:
    recorder = Recorder()
    sys.addaudithook(recorder)
    mode, *rest = argv
    document: dict[str, object]
    if mode == "run":
        runs = run_commands(rest[0], recorder)
        recorder.during = END_LABEL
        document = {"runs": runs, "events": recorder.events}
    elif mode == "reach":
        document = {"forms": run_forms(rest, recorder)}
    else:
        raise SystemExit(f"unknown mode: {mode}")
    sys.stdout.write(json.dumps(document))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

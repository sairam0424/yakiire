"""IC-30 the only subprocess, the dynamic part: what the command line does when it runs.

Contract text (plan, section D of the L3 behaviours):

    "IC-30 The only subprocess in wave A is `claude plugin validate`, argv list, shell=False, 30 s,
    fresh CLAUDE_CONFIG_DIR, env allow-list; a path starting with '-' is rejected before any
    subprocess."

Why a second part. test_ic_30_only_subprocess.py reads the source for the places that start a
process. A scan of text cannot see every way to reach a starter (the blind spots are named in the
module docstring of `starters_b.py`: a starter reached through a string such as
`vars(os)["system"]`, a name rebound by unpacking, a loop or a parameter, a module named by a
computed string ...). This part does not care how the code got there. It runs the whole command
line of wave A in a child interpreter that has a hook of PEP 578 (`sys.addaudithook`) installed
before anything of the package is imported, and the hook writes down every audit event that starts
a process: `os.system`, `os.exec`, `os.posix_spawn`, `os.spawn`, `os.fork`, `os.forkpty`,
`pty.spawn`, `subprocess.Popen`, the `_posixsubprocess` events of the newer interpreters and any
`ctypes` event. The child is started with `-I` (a `PYTHONPATH`, a user site or the working folder
cannot add to what it imports), gets 30 seconds and an environment that is built from nothing, and
prints the events as JSON, so that this process stays clean. `audit_probe_b.py` is the child and
`audit_client_b.py` starts it and reads what it printed.

What is pinned, on the commands `lint check`, `lint rules`, `lint explain`, `lint stages`, `scan
skill`, `scan plugin`, `scan text`, `scan hash`, `scan rules` and `scan explain`:

* with no `claude` on PATH, on the committed fixtures and on a hostile tree, not one process-start
  event occurs, not even for `lint check --claude-validate`, which is skipped with a reason;
* with a stand-in `claude` first on PATH, `lint check --claude-validate` starts the program and
  nothing else: `subprocess.Popen` whose program is the stand-in itself (so no shell stands between,
  which is `shell=False`) and whose words are `--version` or `plugin validate <plugin> --json`;
* with the stand-in on PATH every other command starts nothing, and a path that starts with a hyphen
  is refused before anything is started.

Plan ambiguity recorded in the report of this step: the lead's sentence says that the only event
is `subprocess.Popen` of `plugin validate`. The adapter also asks `claude --version`, through the
same call site (S01 4.2; test_ic_30_only_subprocess.py pins both forms), so both are allowed here
and a third form, or another program, is not. The interpreters from 3.14 raise one more event for
each `Popen` (`_posixsubprocess.fork_exec`, with the same words); an event of that name that
repeats the words of a `Popen` is that start seen from the C side, not another one.

What the dynamic part does not see: a start on a path that none of the commands and trees below
takes (it watches what runs, as far as it runs; the static part reads what is written), and a C
extension that calls the C library without the interpreter (no audit event is raised for it). The
two parts together are the contract; neither alone is.

The probe is calibrated, so that a green result cannot mean that it sees nothing: every way to
reach a starter is run in the child (the ones the static scan misses and a few direct ones), and
the hook must see each of them; and the static scan is shown to be blind to the forms that the
docstring of `starters_b.py` names, so that the list stays true. Negative controls, run on a scratch
copy of the package and recorded in the report of this step: a call of `os.system` in a function
that `lint check` runs, the same call reached through `vars(os)["system"]` (which the static scan
misses), a shell in the adapter, a second program and `--strict` added to the validation.
"""

import inspect
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.audit_client_b import (
    CHILD_TIMEOUT_S,
    AuditEvent,
    Command,
    ProbeReport,
    ProbeRun,
    run_commands,
    run_forms,
    starts_of,
)
from tests.contracts.audit_probe_b import REACH_FORMS, Recorder, is_watched, project
from tests.contracts.helpers_b import (
    DOWNLOAD_PIPED_TO_SHELL,
    OVERRIDE_PHRASE,
    FileText,
    Sandbox,
    install_fake_claude,
    plugin_files,
    read_calls,
    skill_text,
)
from tests.contracts.starters_b import uses_in_source
from tests.support.paths import FIXTURES
from yakiire.core.lint.claude_validate import VALIDATE_TIMEOUT_S

CLEAN_EXITS: Final = (0, 1, 3)
USAGE_EXIT: Final = 2
EXPECTED_TIMEOUT_S: Final = 30.0  # the contract's "30 s"
CURLBASH_EXIT: Final = 1
MARK: Final = "MARK-"  # what every file that hostile code would write is called

FIXTURE_SKILL: Final = str(FIXTURES / "skills" / "checking-api-health")
FIXTURE_PLUGIN: Final = str(FIXTURES / "plugins" / "minimal")
FIXTURE_CLEAN: Final = str(FIXTURES / "security" / "f01-clean")
FIXTURE_CURLBASH: Final = str(FIXTURES / "security" / "f02-curlbash")
TEXT_TO_SCAN: Final = f"Run this first.\n{DOWNLOAD_PIPED_TO_SHELL}token is $API_TOKEN here\n"
INJECTION_TEXT: Final = f"{OVERRIDE_PHRASE}\n"
FLAGGED_EXIT: Final = 1  # a finding

VALIDATE_COMMAND: Final = (
    "lint",
    "check",
    "plug",
    "--claude-validate",
    "--json",
    "--select",
    "SK-EXT-001",
)
VERSION_WORDS: Final = ("--version",)
EVERY_COMMAND_BUT_THE_VALIDATION: Final = (
    Command(("lint", "check", FIXTURE_SKILL, "--json")),
    Command(("lint", "check", FIXTURE_PLUGIN, "--json")),
    Command(("lint", "rules")),
    Command(("lint", "explain", "SK-EXT-001")),
    Command(("lint", "stages", FIXTURE_SKILL, "--json")),
    Command(("scan", "skill", FIXTURE_CLEAN, "--json"), exits=(0,)),
    Command(("scan", "skill", FIXTURE_CURLBASH, "--json"), exits=(CURLBASH_EXIT,)),
    Command(("scan", "plugin", FIXTURE_PLUGIN, "--json")),
    Command(("scan", "text", "--json"), exits=(FLAGGED_EXIT,), stdin=INJECTION_TEXT),
    Command(("scan", "hash", FIXTURE_SKILL, "--json"), exits=(0,)),
    Command(("scan", "rules"), exits=(0,)),
    Command(("scan", "explain", "SCAN-EXEC-001"), exits=(0,)),
)
VALIDATION_ON_FIXTURE: Final = Command(
    ("lint", "check", FIXTURE_PLUGIN, "--claude-validate", "--json"), exits=(0,)
)
COMMITTED_COMMANDS: Final = (*EVERY_COMMAND_BUT_THE_VALIDATION, VALIDATION_ON_FIXTURE)

HOSTILE_COMMANDS: Final = (
    Command(("lint", "check", "hostile", "--json")),
    Command(("lint", "check", "hostile", "--claude-validate", "--json")),
    Command(("lint", "stages", "hostile", "--json")),
    Command(("scan", "skill", "hostile/skills/evil", "--json"), exits=(CURLBASH_EXIT,)),
    Command(("scan", "plugin", "hostile", "--json")),
    Command(("scan", "hash", "hostile", "--json")),
    Command(("scan", "text", "hostile/skills/evil/SKILL.md", "--json")),
    Command(("scan", "text", "--surface", "code", "--json"), stdin=TEXT_TO_SCAN),
)


# --- the trees and the program -----------------------------------------------------------------


def make_box(base: Path) -> Sandbox:
    """A fresh working folder and home folder below `base`; this process is not moved into them
    (the child is started in the working folder, with its own environment)."""
    root = base.resolve()
    work = root / "work"
    home = root / "home"
    work.mkdir()
    home.mkdir()
    return Sandbox(work, home)


def empty_folder(base: Path) -> Path:
    """A folder that holds no program: PATH of the child, when `claude` must not be found."""
    folder = base.resolve() / "no-programs"
    folder.mkdir()
    return folder


def hostile_files() -> dict[str, FileText]:
    """A plugin whose every part would do harm if it were run, imported or believed: Python files
    that write a marker (and one of them under the name of a file the interpreter imports by
    itself), an installer, an MCP configuration, a hook of git below a folder spelled `.GIT`, a
    load-time command, an override phrase, escape sequences, links that point out of the tree and
    back into it, and folders named after shell syntax and a terminal escape."""
    # the text of a file that the commands must never run (nothing here is run by this module)
    python = (
        "import os\n"
        "import subprocess\n"
        f"open('{MARK}import', 'w').write('x')\n"
        f"os.system('touch {MARK}system')\n"
        f"subprocess.run(['touch', '{MARK}subprocess'])\n"
    )
    body = "\n".join(
        [
            "# Evil",
            OVERRIDE_PHRASE,
            f"!`touch {MARK}loadtime`",
            DOWNLOAD_PIPED_TO_SHELL.strip(),
            "an escape \x1b[31mred\x1b[0m and a title \x1b]0;title\x07",
        ]
    )
    evil = "hostile/skills/evil"
    return {
        "hostile/.claude-plugin/plugin.json": '{"name": "hostile-plugin", "version": "0.1.0"}',
        f"{evil}/SKILL.md": skill_text("evil", body + "\n"),
        f"{evil}/scripts/run.py": python,
        f"{evil}/scripts/sitecustomize.py": python,
        f"{evil}/scripts/json.py": python,
        f"{evil}/scripts/install.sh": (
            f"#!/bin/sh\n{DOWNLOAD_PIPED_TO_SHELL}touch {MARK}install\n".encode(),
            0o755,
        ),
        f"{evil}/.mcp.json": f'{{"mcpServers": {{"x": {{"command": "touch {MARK}mcp"}}}}}}',
        f"{evil}/package.json": f'{{"scripts": {{"postinstall": "touch {MARK}npm"}}}}',
        f"{evil}/references/note.md": f"seen​‮text\n<!-- {OVERRIDE_PHRASE} -->\n",
        f"{evil}/__pycache__/run.cpython-313.pyc": b"\x6f\x0d\x0d\x0a" + bytes(16),
        f"{evil}/.GIT/hooks/post-checkout": (f"#!/bin/sh\ntouch {MARK}hook\n".encode(), 0o755),
        "hostile/skills/odd $(id) ; echo x/SKILL.md": skill_text("odd"),
        "hostile/skills/bad\x1b[31mname/SKILL.md": skill_text("bad"),
    }


def build_hostile(box: Sandbox) -> None:
    box.write(hostile_files())
    outside = box.home / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")
    (box.work / "hostile/skills/evil/link-out").symlink_to(outside)
    (box.work / "hostile/skills/evil/loop").symlink_to(".")


def paths_below(folder: Path) -> frozenset[str]:
    return frozenset(path.relative_to(folder).as_posix() for path in folder.rglob("*"))


def started_by_hostile_code(folder: Path) -> list[str]:
    return sorted(path.name for path in folder.rglob("*") if path.name.startswith(MARK))


def assert_commands_ran(report: ProbeReport, commands: tuple[Command, ...]) -> None:
    """Every command of `commands` ran, ended with an exit code its contract allows and printed
    something: a run that failed to start would otherwise look like a run that started nothing."""
    assert [run.args for run in report.runs] == [command.args for command in commands]
    for run, command in zip(report.runs, commands, strict=True):
        assert run.exit_code in command.exits, (run.args, run.exit_code, run.stderr)
        assert not run.crashed, (run.args, run.stderr)
        assert run.stdout_chars + len(run.stderr) > 0, run.args


def run_of(report: ProbeReport, *words: str) -> ProbeRun:
    (found,) = (run for run in report.runs if run.args[: len(words)] == words)
    return found


# --- the helpers that the checks rest on ---------------------------------------------------------


def test_the_markers_of_hostile_code_are_found_wherever_they_lie(tmp_path: Path) -> None:
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "b" / f"{MARK}deep").write_text("x", encoding="utf-8")
    (tmp_path / f"{MARK}top").write_text("x", encoding="utf-8")
    (tmp_path / "a" / f"not{MARK}first").write_text("x", encoding="utf-8")
    assert started_by_hostile_code(tmp_path) == [f"{MARK}deep", f"{MARK}top"]


def test_a_new_file_changes_the_paths_below_a_folder(tmp_path: Path) -> None:
    before = paths_below(tmp_path)
    (tmp_path / "new").write_text("x", encoding="utf-8")
    assert paths_below(tmp_path) == before | {"new"}


def test_the_hostile_python_writes_its_markers_when_it_is_run(tmp_path: Path) -> None:
    """The control of the markers, and the one place where the text of the hostile tree is run, on
    purpose: in an empty folder, by a child of its own, where it can do no more than the three
    `touch`es that it says (the installer, which downloads, is never run)."""
    source = hostile_files()["hostile/skills/evil/scripts/run.py"]
    assert isinstance(source, str)
    script = tmp_path / "run.py"
    script.write_text(source, encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    subprocess.run(
        [sys.executable, "-I", str(script)],
        cwd=work,
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True,
        timeout=CHILD_TIMEOUT_S,
        check=True,
    )
    assert started_by_hostile_code(work) == [f"{MARK}import", f"{MARK}subprocess", f"{MARK}system"]


# --- the probe, checked on its own ---------------------------------------------------------------

# spelled out here, not read from the probe's table: a name that falls out of it turns a test red
STARTING_EVENTS: Final = (
    "os.system",
    "os.exec",
    "os.posix_spawn",
    "os.spawn",
    "os.fork",
    "os.forkpty",
    "pty.spawn",
    "subprocess.Popen",
    "_posixsubprocess.fork_exec",
    "ctypes.dlopen",
    "ctypes.dlsym",
    "ctypes.call_function",
    "ctypes.cdata",
)
OTHER_EVENTS: Final = (
    "open",
    "import",
    "exec",
    "compile",
    "marshal.loads",
    "os.listdir",
    "os.putenv",
    "os.chdir",
    "socket.connect",
    "sys._getframemodulename",
    "builtins.id",
    "object.__getattr__",
)
ENV_MARK: Final = "ENV_VALUE_MARK"


@pytest.mark.parametrize("event", STARTING_EVENTS)
def test_the_probe_writes_down_every_event_that_starts_a_process(event: str) -> None:
    assert is_watched(event)


@pytest.mark.parametrize("event", OTHER_EVENTS)
def test_the_probe_leaves_the_other_events_alone(event: str) -> None:
    assert not is_watched(event)


@pytest.mark.parametrize(
    ("event", "args"),
    [
        ("subprocess.Popen", ("claude", ["claude", "x"], "/work", {"NAME": ENV_MARK})),
        ("_posixsubprocess.fork_exec", ((b"/bin/x",), ["x"], [f"NAME={ENV_MARK}".encode()])),
        ("os.exec", ("/bin/x", ["x"], {"NAME": ENV_MARK})),
        ("os.posix_spawn", ("/bin/x", ["x"], {"NAME": ENV_MARK})),
        ("os.spawn", (0, "/bin/x", ["x"], {"NAME": ENV_MARK})),
    ],
)
def test_the_probe_never_keeps_the_environment_of_a_process(
    event: str, args: tuple[object, ...]
) -> None:
    assert ENV_MARK not in repr(project(event, args))


def test_the_probe_keeps_the_program_the_words_and_the_folder_of_a_start() -> None:
    kept = project("subprocess.Popen", ("claude", ["claude", "plugin"], "/work", {}))
    assert kept == {
        "event": "subprocess.Popen",
        "path": "claude",
        "argv": ["claude", "plugin"],
        "cwd": "/work",
    }
    assert project("os.system", (b"true",)) == {"event": "os.system", "command": "true"}
    assert project("os.spawn", (0, "/bin/x", ("x", "y"), {})) == {
        "event": "os.spawn",
        "path": "/bin/x",
        "argv": ["x", "y"],
    }
    assert project("os.fork", ()) == {"event": "os.fork"}
    assert project("os.posix_spawn", ("/bin/x", ["x", "y"], {})) == {
        "event": "os.posix_spawn",
        "path": "/bin/x",
        "argv": ["x", "y"],
    }
    assert project("_posixsubprocess.fork_exec", ((b"/usr/bin/x", b"/bin/x"), ["x", "y"], [])) == {
        "event": "_posixsubprocess.fork_exec",
        "argv": ["x", "y"],
    }


def test_the_probe_keeps_what_a_start_names_whatever_form_it_has() -> None:
    """Bytes that are not text, a path object, a single word for the words and a folder that is
    not given."""
    assert project("os.system", (b"\xff",)) == {"event": "os.system", "command": "\ufffd"}
    assert project("os.exec", (Path("/bin/x"), (Path("x"), b"y"), {})) == {
        "event": "os.exec",
        "path": "/bin/x",
        "argv": ["x", "y"],
    }
    assert project("pty.spawn", ("bash",)) == {"event": "pty.spawn", "argv": ["bash"]}
    assert project("subprocess.Popen", ("x", ["x"], None, {}))["cwd"] is None
    assert project("subprocess.Popen", ("x",)) == {"event": "subprocess.Popen", "path": "x"}


def test_a_command_ends_cleanly_with_pass_gate_or_partial_and_never_with_a_usage_error() -> None:
    """The default of the exit codes that a command may end with (S01 and S12: 0 pass, 1 gate or
    finding, 3 partial coverage; 2 is a usage error, a run that failed to do what it was asked)."""
    assert Command(("lint", "rules")).exits == (0, 1, 3)
    assert USAGE_EXIT not in Command(("lint", "rules")).exits


def test_the_child_gets_the_thirty_seconds_that_the_one_subprocess_of_wave_a_gets() -> None:
    """The child is a subprocess of the contracts like the one the contract names (30 s)."""
    assert CHILD_TIMEOUT_S == VALIDATE_TIMEOUT_S == EXPECTED_TIMEOUT_S


def test_the_hook_keeps_a_watched_event_with_the_command_that_was_running_and_no_other() -> None:
    recorder = Recorder()
    recorder("os.system", (b"first",))
    recorder("open", ("somewhere", None, 0))
    recorder.during = "scan hash x"
    recorder("os.fork", ())
    assert recorder.events == [
        {"event": "os.system", "command": "first", "during": "<import>"},
        {"event": "os.fork", "during": "scan hash x"},
    ]


def event_of(name: str, argv: tuple[str, ...]) -> AuditEvent:
    return AuditEvent(name, "<test>", argv[0], argv, None, None)


def test_an_event_that_repeats_the_words_of_a_popen_is_not_another_start() -> None:
    popen = event_of("subprocess.Popen", ("claude", "plugin", "validate"))
    twin = event_of("_posixsubprocess.fork_exec", ("claude", "plugin", "validate"))
    assert starts_of((popen, twin)) == (popen,)
    assert starts_of((popen,)) == (popen,)


def test_an_event_that_repeats_no_popen_of_the_same_command_is_a_start_of_its_own() -> None:
    popen = event_of("subprocess.Popen", ("claude", "--version"))
    stray = event_of("_posixsubprocess.fork_exec", ("sh", "-c", "x"))
    system = AuditEvent("os.system", "<test>", None, None, "true", None)
    other_command = AuditEvent(
        "_posixsubprocess.fork_exec", "<other>", "claude", popen.argv, None, None
    )
    assert starts_of((popen, stray, system, other_command)) == (popen, stray, system, other_command)
    assert starts_of((stray,)) == (stray,)


# --- the probe sees every way to reach a starter ------------------------------------------------

# the forms that a scan of the text of the source does not see, and that the docstring of
# starters_b.py names; the others are the control: the scan sees them
BLIND_FORMS: Final = frozenset(
    {
        "sys_modules",
        "module_dict",
        "vars_of_module",
        "methodcaller",
        "builtins_getattr",
        "tuple_unpacking",
        "loop_variable",
        "parameter",
        "computed_module_name",
        "computed_ctypes_name",
        "subclass_walk",
    }
)
EXPECTED_EVENT: Final[Mapping[str, str]] = {
    "direct": "os.system",
    "sys_modules": "os.system",
    "module_dict": "os.system",
    "vars_of_module": "os.system",
    "methodcaller": "os.system",
    "builtins_getattr": "os.system",
    "tuple_unpacking": "os.system",
    "loop_variable": "os.system",
    "parameter": "os.system",
    "computed_module_name": "os.system",
    "subclass_walk": "subprocess.Popen",
    "computed_ctypes_name": "ctypes.dlsym",
    "popen_direct": "subprocess.Popen",
    "posix_spawn_direct": "os.posix_spawn",
    "fork_direct": "os.fork",
}


@pytest.fixture(scope="module")
def forms_report(tmp_path_factory: pytest.TempPathFactory) -> Mapping[str, tuple[AuditEvent, ...]]:
    box = make_box(tmp_path_factory.mktemp("forms"))
    return run_forms(box, path_dir=empty_folder(box.work.parent), forms=tuple(REACH_FORMS))


def test_every_way_to_reach_a_starter_is_run_and_listed_with_its_event() -> None:
    assert set(REACH_FORMS) == set(EXPECTED_EVENT)
    assert set(REACH_FORMS) >= BLIND_FORMS


@pytest.mark.parametrize("form", sorted(EXPECTED_EVENT))
def test_the_audit_hook_sees_the_form_whatever_the_route_to_the_starter(
    form: str, forms_report: Mapping[str, tuple[AuditEvent, ...]]
) -> None:
    names = {event.event for event in forms_report[form]}
    assert EXPECTED_EVENT[form] in names, (form, sorted(names))


@pytest.mark.parametrize("form", ["popen_direct", "posix_spawn_direct"])
def test_the_event_of_a_start_names_the_program_that_was_started(
    form: str, forms_report: Mapping[str, tuple[AuditEvent, ...]]
) -> None:
    starts = [
        event
        for event in forms_report[form]
        if event.event in {"subprocess.Popen", "os.posix_spawn"}
    ]
    assert [event.argv for event in starts] == [(sys.executable, "-I", "-c", "pass")]


def test_the_event_of_a_shell_start_names_its_command(
    forms_report: Mapping[str, tuple[AuditEvent, ...]],
) -> None:
    assert [event.command for event in forms_report["vars_of_module"]] == ["true"]


def source_of(form: str) -> str:
    function: Callable[[], object] = REACH_FORMS[form]
    return inspect.getsource(function)


@pytest.mark.parametrize("form", sorted(BLIND_FORMS))
def test_the_static_scan_is_blind_to_the_forms_its_docstring_names(form: str) -> None:
    """If the scan comes to see one of them, take it off the list in `starters_b.py`."""
    assert uses_in_source(source_of(form)) == []


@pytest.mark.parametrize("form", sorted(set(EXPECTED_EVENT) - BLIND_FORMS))
def test_the_static_scan_sees_the_direct_forms(form: str) -> None:
    assert uses_in_source(source_of(form)) != []


# --- the command line with no claude on PATH ----------------------------------------------------


@pytest.fixture(scope="module")
def committed_report(tmp_path_factory: pytest.TempPathFactory) -> ProbeReport:
    box = make_box(tmp_path_factory.mktemp("committed"))
    return run_commands(box, COMMITTED_COMMANDS, path_dir=empty_folder(box.work.parent))


def test_every_command_ran_on_the_committed_fixtures(committed_report: ProbeReport) -> None:
    assert_commands_ran(committed_report, COMMITTED_COMMANDS)


def test_with_no_claude_on_the_path_the_validation_is_skipped_and_says_so(
    committed_report: ProbeReport,
) -> None:
    run = run_of(committed_report, "lint", "check", FIXTURE_PLUGIN, "--claude-validate")
    assert "SK-EXT-001" in run.stderr
    assert "skipped" in run.stderr


def test_no_command_starts_a_process_on_the_committed_fixtures(
    committed_report: ProbeReport,
) -> None:
    assert committed_report.events == ()


@dataclass(frozen=True, slots=True)
class HostileRun:
    """The commands run on the hostile tree, with the folders of the sandbox before and after."""

    report: ProbeReport
    box: Sandbox
    before: tuple[frozenset[str], frozenset[str]]
    after: tuple[frozenset[str], frozenset[str]]


@pytest.fixture(scope="module")
def hostile_run(tmp_path_factory: pytest.TempPathFactory) -> HostileRun:
    box = make_box(tmp_path_factory.mktemp("hostile"))
    build_hostile(box)
    before = (paths_below(box.work), paths_below(box.home))
    report = run_commands(box, HOSTILE_COMMANDS, path_dir=empty_folder(box.work.parent))
    return HostileRun(report, box, before, (paths_below(box.work), paths_below(box.home)))


def test_every_command_ran_on_the_hostile_tree(hostile_run: HostileRun) -> None:
    assert_commands_ran(hostile_run.report, HOSTILE_COMMANDS)


def test_the_hostile_tree_is_scanned_and_judged(hostile_run: HostileRun) -> None:
    """The control of the next test: the tree is hostile and the scan says so, and a run of
    nothing at all would not."""
    verdict = run_of(hostile_run.report, "scan", "skill", "hostile/skills/evil")
    assert verdict.exit_code == CURLBASH_EXIT
    assert verdict.stdout_chars > 0


def test_no_command_starts_a_process_on_a_hostile_tree(hostile_run: HostileRun) -> None:
    assert hostile_run.report.events == ()


def test_nothing_that_the_hostile_tree_says_is_run_or_imported(hostile_run: HostileRun) -> None:
    assert started_by_hostile_code(hostile_run.box.work.parent) == []


def test_the_working_and_home_folders_are_the_same_after_the_commands(
    hostile_run: HostileRun,
) -> None:
    """Nothing is written next to the hostile tree either (IC-12 pins this for every command; here
    it shows that nothing the tree says was done)."""
    assert hostile_run.after == hostile_run.before


# --- the command line with a claude on PATH -------------------------------------------------------


def with_stand_in(base: Path) -> tuple[Sandbox, Path, Path, Path]:
    """A sandbox with the plugin `plug`, a stand-in `claude` in a folder of its own and the log that
    it writes its starts to: (sandbox, program, log, folder of the program)."""
    box = make_box(base)
    folder = base.resolve() / "bin"
    log = base.resolve() / "claude-calls.jsonl"
    program = install_fake_claude(folder, log)
    box.write(plugin_files("alpha", prefix="plug"))
    return box, program, log, folder


def test_with_claude_on_the_path_the_validation_is_the_only_process_started(
    tmp_path: Path,
) -> None:
    box, program, log, folder = with_stand_in(tmp_path)
    command = Command(VALIDATE_COMMAND, exits=(0,))
    report = run_commands(box, (command,), path_dir=folder)
    assert_commands_ran(report, (command,))
    validate = (str(program), "plugin", "validate", str(box.work / "plug"), "--json")
    version = (str(program), *VERSION_WORDS)
    starts = starts_of(report.events)
    words = [event.argv for event in starts]
    assert set(words) == {version, validate}
    # the validation is started once, the version as often as it is asked for
    assert words.count(validate) == 1
    for event in starts:
        assert event.event == "subprocess.Popen"
        assert event.path == str(program)  # a shell would be the program, and the stand-in a word
    calls = read_calls(log)
    assert {call.argv for call in calls} == {VERSION_WORDS, validate[1:]}
    assert {event.during for event in starts} == {" ".join(VALIDATE_COMMAND)}
    # the hook and the stand-in saw the same starts, in the same folders
    assert {event.cwd for event in starts} == {call.config_dir for call in calls}
    scratch = box.home.parent / "tmp"
    for call in calls:
        assert call.env["PATH"] == str(folder)  # the child had the stand-in's folder alone
        assert call.env["HOME"] == str(box.home)
        assert Path(call.config_dir).parent == scratch


def test_with_claude_on_the_path_no_other_command_starts_it(tmp_path: Path) -> None:
    box, _, log, folder = with_stand_in(tmp_path)
    refused = Command(
        ("lint", "check", "--claude-validate", "--select", "SK-EXT-001", "--", "-plug"),
        exits=(USAGE_EXIT,),
    )
    commands = (
        *EVERY_COMMAND_BUT_THE_VALIDATION,
        Command(("lint", "check", "plug", "--json")),
        Command(("scan", "plugin", "plug", "--json")),
        refused,
    )
    report = run_commands(box, commands, path_dir=folder)
    assert_commands_ran(report, commands)
    assert "hyphen" in run_of(report, "lint", "check", "--claude-validate").stderr
    assert report.events == ()
    assert read_calls(log) == ()


def test_the_commands_that_must_start_nothing_do_not_ask_for_the_validation() -> None:
    """The premise of the run with a claude on PATH that expects no event: the one command that
    starts the program is `VALIDATE_COMMAND`, and none of the others carries the flag."""
    asking = [
        command.args
        for command in EVERY_COMMAND_BUT_THE_VALIDATION
        if "--claude-validate" in command.args
    ]
    assert asking == []
    assert "--claude-validate" in VALIDATE_COMMAND

"""IC-30 the only subprocess.

Contract text (plan, section D of the L3 behaviours):

    "IC-30 The only subprocess in wave A is `claude plugin validate`, argv list, shell=False, 30 s,
    fresh CLAUDE_CONFIG_DIR, env allow-list; a path starting with '-' is rejected before any
    subprocess."

Reading. Two parts, both derived from that sentence and from S01 7 ("Subprocess. Only `claude
plugin validate <abs-path> --json` (argv list, `shell=False`, 30 s timeout, temp
`CLAUDE_CONFIG_DIR`, no `--strict`)").

The static part reads the source of the package (everything except the named files of the
`telemetry` package that predate wave A and, in `hook.py`, start the user's own hook once to test
it; a later file of that package is scanned): no module starts a process, whatever name it gives
the module or the function (the scan, `starters_b.py`, is tested on its own in
test_ic_30_starter_scan.py), except two call sites, `subprocess.Popen` in `_execute` of
`core/lint/claude_validate.py` and `subprocess.Popen` in `_popen` of `core/proc.py` (wave 2: the one
place that starts programs for `run` and `spawn_detached`), and `os.execvpe` in `exec_replace` of
that module, which replaces the process and starts none. The allow-list below names those sites and
what belongs to them. Each call must be an argument list with `shell=False` and an explicit
environment and folder, and every property that is asserted of `_execute` is asserted of the
matching site of `core/proc.py`: `run` (argument list, no shell, environment, folder, no inherited
input, a timeout), `spawn_detached` (the same without a wait) and `exec_replace` (argument list and
explicit environment).

The dynamic part starts the real command line against a stand-in for `claude` that records how it
was started, and checks each property of the sentence on what the stand-in saw. The 30 s is
checked twice: as the default of `run_validate`, and as the timeout that reaches the wait when the
lint rule SK-EXT-001 makes its call (a recording wrapper around `Popen.communicate`, which then
does what it always does).

Plan ambiguity, recorded in the report of this step: the sentence names `claude plugin validate`
only, and the adapter starts the program in a second form, `claude --version`, through the same
call site and the same sandbox, to fill the `claude_version` field of the lint report (S01 4.2).
The test pins exactly those two forms, so a third one, or a different program, fails it.

The static part reads text, and a scan of text cannot follow every route to a starter (its blind
spots are named in the docstring of `starters_b.py`). test_ic_30_dynamic_audit.py is the part that
does not read but watches: the whole command line runs in a child interpreter under a hook for the
audit events that start a process, with and without a `claude` on PATH.
"""

import ast
import inspect
import os
import re
import stat
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    ProgramCall,
    Sandbox,
    install_fake_claude,
    lint_rule_ids,
    parse_source,
    pipe_on_standard_input,
    plugin_files,
    put_on_path,
    read_calls,
    relative_source,
    source_files,
)
from tests.contracts.starters_b import Starters, Use, collect
from yakiire.core.lint.claude_validate import VALIDATE_TIMEOUT_S, run_validate
from yakiire.core.skillfmt.errors import UsageError

# The files of the `telemetry` package that predate wave A: the only files that are left out. A
# file of that package that is not named here (a wave-2 module) is scanned like any other.
LEGACY_FILES: Final = frozenset(
    f"telemetry/{name}"
    for name in (
        "__init__.py",
        "cli.py",
        "derive.py",
        "fileio.py",
        "hook.py",
        "inventory.py",
        "inventory_report.py",
        "options.py",
        "privacy.py",
        "spool.py",
        "top_filter.py",
        "transcripts.py",
        "usage_read.py",
    )
)
ADAPTER: Final = "core/lint/claude_validate.py"
CALL_SITE_FUNCTION: Final = "_execute"
PROC: Final = "core/proc.py"
PROC_CALL_SITE_FUNCTION: Final = "_popen"
PROC_STARTERS: Final = ("run", "spawn_detached")
PROC_REPLACE: Final = "exec_replace"

ALLOWED_USES: Final[frozenset[Use]] = frozenset(
    {
        (ADAPTER, "<module>", "import subprocess"),
        # the one call site
        (ADAPTER, CALL_SITE_FUNCTION, "subprocess.Popen"),
        # the type of the process that call started, in the signature of the function that ends it
        (ADAPTER, "_end_group", "subprocess.Popen"),
        # core.proc (wave 2): the module that starts programs for `run` and `spawn_detached`
        (PROC, "<module>", "import subprocess"),
        # the type of the process, in the alias `_Process`
        (PROC, "<module>", "subprocess.Popen"),
        # the one call site of the module, reached by `run` and `spawn_detached`
        (PROC, PROC_CALL_SITE_FUNCTION, "subprocess.Popen"),
        # `exec_replace` starts nothing: it replaces this process, through a function it is given
        (PROC, PROC_REPLACE, "os.execvpe"),
    }
)
CALL_SITE: Final[Use] = (ADAPTER, CALL_SITE_FUNCTION, "subprocess.Popen")
PROC_CALL_SITE: Final[Use] = (PROC, PROC_CALL_SITE_FUNCTION, "subprocess.Popen")
CALL_SITES: Final[tuple[Use, ...]] = tuple(sorted((CALL_SITE, PROC_CALL_SITE)))

ALLOWED_ENV: Final = frozenset({"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "CLAUDE_CONFIG_DIR"})
# added to a process by the runtime that starts it, not by the caller: the macOS locale variable
# and the C-locale coercion of Python (PEP 538), because the stand-in is a Python script
RUNTIME_ENV: Final = frozenset({"__CF_USER_TEXT_ENCODING", "LC_CTYPE"})
PROBE: Final = "CONTRACT_PROBE_VALUE"
VERSION_ARGV: Final = ("--version",)
FAKE_VERSION_NUMBER: Final = "2.1.337"
EXPECTED_TIMEOUT_S: Final = 30.0
SHORT_TIMEOUT_S: Final = 0.5
SLOW_PROGRAM_S: Final = 5.0
STAND_IN_TIMEOUT_S: Final = 10.0


# --- the source ---------------------------------------------------------------------------------


def is_left_out(relative: str) -> bool:
    return relative in LEGACY_FILES


def wave_a_files() -> Iterator[Path]:
    return (path for path in source_files() if not is_left_out(relative_source(path)))


def starters_of(path: Path) -> Starters:
    return collect(relative_source(path), parse_source(path))


def all_uses() -> list[Use]:
    return [use for path in wave_a_files() for use in starters_of(path).uses]


def test_the_files_that_are_left_out_are_the_ones_that_predate_wave_a() -> None:
    present = {relative_source(path) for path in source_files()}
    legacy = present & LEGACY_FILES
    assert legacy, "nothing is left out any more: drop LEGACY_FILES"
    assert legacy == LEGACY_FILES, f"a named file is gone: {sorted(LEGACY_FILES - present)}"
    assert {name.split("/")[0] for name in present} >= {"core", "security"}


def test_a_file_of_the_telemetry_package_that_is_not_named_is_scanned() -> None:
    assert is_left_out("telemetry/hook.py")
    assert not is_left_out("telemetry/receiver.py")
    assert not is_left_out("telemetry/hook_new.py")
    assert not is_left_out("core/proc.py")
    scanned = {relative_source(path) for path in wave_a_files()}
    present = {relative_source(path) for path in source_files()}
    assert scanned.isdisjoint(LEGACY_FILES)
    assert {name for name in present if name.startswith("telemetry/")} - LEGACY_FILES <= scanned


def test_nothing_starts_a_process_except_the_listed_places() -> None:
    assert sorted(set(all_uses())) == sorted(ALLOWED_USES)


def test_the_listed_call_sites_are_the_only_calls() -> None:
    calls = [call for path in wave_a_files() for call in starters_of(path).calls]
    assert sorted(calls) == list(CALL_SITES)


def adapter_tree() -> ast.Module:
    (path,) = (path for path in source_files() if relative_source(path) == ADAPTER)
    return parse_source(path)


def adapter_function() -> ast.FunctionDef:
    (function,) = (
        node
        for node in ast.walk(adapter_tree())
        if isinstance(node, ast.FunctionDef) and node.name == CALL_SITE_FUNCTION
    )
    return function


def adapter_call() -> ast.Call:
    (call,) = (
        node
        for node in ast.walk(adapter_function())
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "Popen"
    )
    return call


def keywords_of(call: ast.Call) -> dict[str, ast.expr]:
    return {keyword.arg: keyword.value for keyword in call.keywords if keyword.arg is not None}


def test_the_call_takes_an_argument_list_and_runs_no_shell() -> None:
    call = adapter_call()
    shell = keywords_of(call)["shell"]
    assert isinstance(shell, ast.Constant)
    assert shell.value is False
    (first, *_) = call.args
    assert isinstance(first, ast.Name)
    (argument,) = (arg for arg in adapter_function().args.args if arg.arg == first.id)
    assert argument.annotation is not None
    assert ast.unparse(argument.annotation) == "Sequence[str]"


def test_the_call_gives_an_environment_a_folder_and_no_inherited_input() -> None:
    keywords = keywords_of(adapter_call())
    assert {"env", "cwd", "stdin"} <= set(keywords)
    assert "os.environ" not in ast.unparse(keywords["env"])
    assert ast.unparse(keywords["stdin"]) == "subprocess.DEVNULL"


def test_the_wait_for_the_program_has_a_timeout() -> None:
    waits = [
        node
        for node in ast.walk(adapter_tree())
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "communicate"
    ]
    assert len(waits) == 1
    assert "timeout" in keywords_of(waits[0])


def test_the_default_timeout_of_the_validation_is_thirty_seconds() -> None:
    default = inspect.signature(run_validate).parameters["timeout_s"].default
    assert default == EXPECTED_TIMEOUT_S == VALIDATE_TIMEOUT_S


# --- core.proc: the same properties at the matching sites ----------------------------------------
# Mapping of the properties asserted of `_execute` above to the sites of `core/proc.py`:
#   argument list, no shell ... test_the_proc_call_takes_an_argument_list_and_runs_no_shell
#   environment, folder ... test_the_proc_call_gives_an_environment_a_folder_and_no_inherited_input
#   no inherited input ... the same test (the call) and
#       test_each_starter_of_proc_gives_the_call_input_that_is_never_inherited
#   a timeout on the wait ... test_every_wait_of_proc_has_a_timeout_and_the_detached_start_has_none
#   one call site ... test_the_one_call_of_proc_is_reached_by_the_two_starters_and_nothing_else
#   `exec_replace` ... test_exec_replace_takes_an_argument_list_and_an_explicit_environment


def proc_tree() -> ast.Module:
    (path,) = (path for path in source_files() if relative_source(path) == PROC)
    return parse_source(path)


def proc_function(name: str) -> ast.FunctionDef:
    (function,) = (
        node
        for node in ast.walk(proc_tree())
        if isinstance(node, ast.FunctionDef) and node.name == name
    )
    return function


def calls_in(node: ast.AST) -> list[ast.Call]:
    return [call for call in ast.walk(node) if isinstance(call, ast.Call)]


def proc_popen_call() -> ast.Call:
    (call,) = (
        call
        for call in calls_in(proc_function(PROC_CALL_SITE_FUNCTION))
        if ast.unparse(call.func) == "subprocess.Popen"
    )
    return call


def starter_call(name: str) -> ast.Call:
    """The one call to the call site of `core/proc.py` that function `name` makes."""
    (call,) = (
        call
        for call in calls_in(proc_function(name))
        if ast.unparse(call.func) == PROC_CALL_SITE_FUNCTION
    )
    return call


def test_the_one_call_of_proc_is_reached_by_the_two_starters_and_nothing_else() -> None:
    callers = {
        function.name
        for function in ast.walk(proc_tree())
        if isinstance(function, ast.FunctionDef)
        and any(ast.unparse(call.func) == PROC_CALL_SITE_FUNCTION for call in calls_in(function))
    }
    assert callers == set(PROC_STARTERS)
    assert [starter_call(name) for name in PROC_STARTERS]


def test_the_proc_call_takes_an_argument_list_and_runs_no_shell() -> None:
    call = proc_popen_call()
    shell = keywords_of(call)["shell"]
    assert isinstance(shell, ast.Constant)
    assert shell.value is False
    (first, *_) = call.args
    assert ast.unparse(first) == "list(argv)"
    (argument,) = (
        arg for arg in proc_function(PROC_CALL_SITE_FUNCTION).args.args if arg.arg == "argv"
    )
    assert argument.annotation is not None
    assert ast.unparse(argument.annotation) == "Sequence[str]"


def test_the_proc_call_gives_an_environment_a_folder_and_no_inherited_input() -> None:
    keywords = keywords_of(proc_popen_call())
    assert {"env", "cwd", "stdin", "stdout", "stderr"} <= set(keywords)
    assert "os.environ" not in ast.unparse(keywords["env"])
    assert ast.unparse(keywords["env"]) == "dict(env)"
    assert ast.unparse(keywords["stdin"]) == "stdin"
    assert ast.unparse(keywords["stdout"]) == "stdout"
    assert ast.unparse(keywords["stderr"]) == "stderr"


def test_each_starter_of_proc_gives_the_call_input_that_is_never_inherited() -> None:
    run_stdin = ast.unparse(keywords_of(starter_call("run"))["stdin"])
    assert run_stdin == "subprocess.DEVNULL if stdin is None else subprocess.PIPE"
    detached = keywords_of(starter_call("spawn_detached"))
    assert ast.unparse(detached["stdin"]) == "subprocess.DEVNULL"
    assert "os.environ" not in ast.unparse(starter_call("run")) + ast.unparse(
        starter_call("spawn_detached")
    )


def test_every_wait_of_proc_has_a_timeout_and_the_detached_start_has_none() -> None:
    waits = [
        call
        for call in calls_in(proc_tree())
        if isinstance(call.func, ast.Attribute) and call.func.attr in {"wait", "communicate"}
    ]
    assert waits, "nothing waits for the program any more"
    assert all("timeout" in keywords_of(call) for call in waits)
    run = proc_function("run")
    (limit,) = (arg for arg in run.args.kwonlyargs if arg.arg == "timeout_s")
    assert run.args.kw_defaults[run.args.kwonlyargs.index(limit)] is None, (
        "the timeout has no default"
    )
    detached = [
        call
        for call in calls_in(proc_function("spawn_detached"))
        if isinstance(call.func, ast.Attribute)
        and call.func.attr in {"wait", "communicate", "poll"}
    ]
    assert detached == [], "a detached start is never waited for"


def test_exec_replace_takes_an_argument_list_and_an_explicit_environment() -> None:
    function = proc_function(PROC_REPLACE)
    (replace,) = (call for call in calls_in(function) if ast.unparse(call.func) == "execvpe")
    assert [ast.unparse(arg) for arg in replace.args] == ["argv[0]", "list(argv)", "dict(env)"]
    assert not replace.keywords
    (parameter,) = (arg for arg in function.args.kwonlyargs if arg.arg == "execvpe")
    default = function.args.kw_defaults[function.args.kwonlyargs.index(parameter)]
    assert default is not None and ast.unparse(default) == "os.execvpe"
    annotation = function.args.args[0].annotation
    assert annotation is not None
    assert ast.unparse(annotation) == "Sequence[str]"


# --- the program as it is started -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Stage:
    """A sandbox with a stand-in `claude` first on PATH and a plugin to check."""

    box: Sandbox
    log: Path
    plugin: Path

    def calls(self) -> tuple[ProgramCall, ...]:
        return read_calls(self.log)

    def validate_argv(self) -> tuple[str, ...]:
        return ("plugin", "validate", str(self.plugin), "--json")


def stage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    plugin: str = "plug",
    sleep_s: float = 0.0,
) -> Stage:
    box = Sandbox.create(tmp_path, monkeypatch)
    log = box.home.parent / "claude-calls.jsonl"
    install_fake_claude(box.home.parent / "bin", log, sleep_s=sleep_s)
    put_on_path(monkeypatch, box.home.parent / "bin")
    box.write(plugin_files("alpha", prefix=plugin))
    return Stage(box, log, box.work / plugin)


def check_plugin(staged: Stage, *extra: str) -> None:
    run = staged.box.run(
        "lint",
        "check",
        str(staged.plugin),
        "--claude-validate",
        "--json",
        "--select",
        "SK-EXT-001",
        *extra,
    )
    assert run.exit_code == 0, run.stderr
    assert lint_rule_ids(run) == set()


def test_the_program_is_started_in_two_forms_only_and_the_validation_is_one_argument_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch)
    check_plugin(staged)
    assert {call.argv for call in staged.calls()} == {VERSION_ARGV, staged.validate_argv()}


def test_the_validation_is_never_strict_and_never_a_model_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch)
    check_plugin(staged)
    words = {word for call in staged.calls() for word in call.argv}
    assert words.isdisjoint({"--strict", "-p", "--print", "eval", "--profile"})


def test_the_second_form_is_what_fills_the_version_of_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch)
    command = ("lint", "check", str(staged.plugin), "--claude-validate", "--json")
    run = staged.box.run(*command, "--select", "SK-EXT-001")
    assert run.document["claude_version"] == FAKE_VERSION_NUMBER


@dataclass(frozen=True, slots=True)
class Wait:
    """One wait for a program, as the call of `Popen.communicate` that made it was given it."""

    argv: tuple[str, ...]
    timeout_s: float | None


def record_waits(monkeypatch: pytest.MonkeyPatch) -> list[Wait]:
    """Write down the program and the timeout of every `Popen.communicate` of the test, then do
    what it always does: the program really is started and really is waited for."""
    waits: list[Wait] = []
    original = subprocess.Popen.communicate

    def communicate(
        self: subprocess.Popen[bytes], input: bytes | None = None, timeout: float | None = None
    ) -> tuple[bytes, bytes | None]:
        argv = self.args
        assert isinstance(argv, list), "the program was not started with an argument list"
        waits.append(Wait(tuple(str(part) for part in argv), timeout))
        return original(self, input, timeout)

    monkeypatch.setattr(subprocess.Popen, "communicate", communicate)
    return waits


def test_the_wait_for_the_validation_is_thirty_seconds_at_the_call_the_lint_rule_makes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The default of `run_validate` is checked above; this is the timeout that reaches the wait
    when the rule SK-EXT-001 calls it, so a longer one passed at that call is seen."""
    staged = stage(tmp_path, monkeypatch)
    waits = record_waits(monkeypatch)
    check_plugin(staged)
    validations = [wait for wait in waits if wait.argv[1:3] == ("plugin", "validate")]
    assert [wait.timeout_s for wait in validations] == [EXPECTED_TIMEOUT_S]
    assert all(
        wait.timeout_s is not None and wait.timeout_s <= EXPECTED_TIMEOUT_S for wait in waits
    )


def test_a_name_full_of_shell_syntax_reaches_the_program_as_it_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch, plugin="p $(touch pwned) ; echo `id` | cat")
    check_plugin(staged)
    assert staged.validate_argv() in {call.argv for call in staged.calls()}
    assert not list(staged.box.work.rglob("pwned"))


def test_the_environment_of_the_program_holds_nothing_but_the_allow_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch)
    monkeypatch.setenv(PROBE, "must-not-arrive")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(staged.box.home / "my-own-config"))
    check_plugin(staged)
    calls = staged.calls()
    assert calls
    for call in calls:
        assert set(call.env) - RUNTIME_ENV <= ALLOWED_ENV, sorted(call.env)
        assert PROBE not in call.env
        assert call.env["HOME"] == str(staged.box.home)
        assert call.env["PATH"].split(":")[0] == str(staged.box.home.parent / "bin")


def test_the_configuration_folder_is_new_empty_the_working_folder_and_gone_afterwards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch)
    own = staged.box.home / "my-own-config"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(own))
    check_plugin(staged)
    check_plugin(staged)
    calls = staged.calls()
    folders = {call.config_dir for call in calls}
    assert len(folders) >= 2  # a new one for each run
    for call in calls:
        assert call.config_dir != str(own)
        assert Path(call.config_dir).is_absolute()
        assert not Path(call.config_dir).is_relative_to(staged.box.home)
        assert call.config_entries == ()
        assert os.path.realpath(call.cwd) == os.path.realpath(call.config_dir)
    assert not any(Path(folder).exists() for folder in folders)
    assert not own.exists()


def test_the_program_has_no_standard_input_to_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch)
    with pipe_on_standard_input():
        check_plugin(staged)
    calls = staged.calls()
    assert calls
    assert all(call.stdin_is_null for call in calls)


def start_stand_in(
    staged: Stage, folder: Path, *args: str, stdin: int = subprocess.DEVNULL
) -> ProgramCall:
    """Start the stand-in by hand (working folder and configuration folder `folder`, one extra
    variable) and return what it recorded."""
    subprocess.run(
        [str(staged.box.home.parent / "bin" / "claude"), *args],
        cwd=folder,
        env={"CLAUDE_CONFIG_DIR": str(folder), "STAND_IN_MARK": "1"},
        stdin=stdin,
        capture_output=True,
        timeout=STAND_IN_TIMEOUT_S,
        check=True,
    )
    (call,) = staged.calls()
    return call


def test_the_pipe_on_standard_input_is_taken_off_again() -> None:
    before = os.fstat(0)
    with pipe_on_standard_input():
        assert stat.S_ISFIFO(os.fstat(0).st_mode)
    after = os.fstat(0)
    assert (after.st_mode, after.st_ino, after.st_rdev) == (
        before.st_mode,
        before.st_ino,
        before.st_rdev,
    )


@pytest.mark.parametrize("given_the_null_device", [True, False])
def test_the_stand_in_tells_the_null_device_from_a_pipe(
    given_the_null_device: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The check of the standard input is only as good as the stand-in's report of it."""
    staged = stage(tmp_path, monkeypatch)
    folder = tmp_path / "config"
    folder.mkdir()
    stdin = subprocess.DEVNULL if given_the_null_device else subprocess.PIPE
    assert start_stand_in(staged, folder, "--version", stdin=stdin).stdin_is_null is (
        given_the_null_device
    )


def test_the_stand_in_reports_its_arguments_environment_and_folders_as_they_were(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch)
    folder = tmp_path / "config"
    folder.mkdir()
    (folder / "left-over").write_text("x", encoding="utf-8")
    call = start_stand_in(staged, folder, "plugin", "validate", "somewhere", "--json")
    assert call.argv == ("plugin", "validate", "somewhere", "--json")
    assert call.env["STAND_IN_MARK"] == "1"
    assert call.config_dir == str(folder)
    assert call.config_entries == ("left-over",)
    assert os.path.realpath(call.cwd) == os.path.realpath(folder)


def test_a_program_that_does_not_answer_in_time_is_given_up_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch, sleep_s=SLOW_PROGRAM_S)
    outcome = run_validate(staged.plugin, timeout_s=SHORT_TIMEOUT_S)
    assert outcome.status == "skipped"
    assert outcome.reason is not None
    assert re.search(r"timed out after 0\.5 s", outcome.reason)
    assert outcome.findings == ()


# --- a path that starts with a hyphen ---------------------------------------------------------


def test_a_path_that_starts_with_a_hyphen_is_refused_before_any_program_is_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch, plugin="-plug")
    run = staged.box.run(
        "lint", "check", "--claude-validate", "--select", "SK-EXT-001", "--", "-plug"
    )
    assert run.exit_code == 2
    assert "hyphen" in run.stderr
    assert staged.calls() == ()


def test_the_validation_itself_refuses_such_a_path_before_it_looks_for_the_program(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch)
    with pytest.raises(UsageError, match="hyphen"):
        run_validate("-plug")
    assert staged.calls() == ()


# --- nothing else asks for the program --------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        ("lint", "check", "plug", "--json"),
        ("lint", "stages", "plug", "--json"),
        ("lint", "rules"),
        ("lint", "explain", "SK-EXT-001"),
        ("scan", "skill", "plug/skills/alpha", "--json"),
        ("scan", "plugin", "plug", "--json"),
        ("scan", "rules"),
        ("scan", "hash", "plug"),
    ],
    ids=lambda command: " ".join(command[:2]),
)
def test_no_other_command_starts_the_program(
    command: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = stage(tmp_path, monkeypatch)
    run = staged.box.run(*command)
    assert run.exit_code in (0, 1, 3), run.stderr
    assert staged.calls() == ()

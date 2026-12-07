"""IC-30 the only subprocess.

Contract text (plan, section D of the L3 behaviours):

    "IC-30 The only subprocess in wave A is `claude plugin validate`, argv list, shell=False, 30 s,
    fresh CLAUDE_CONFIG_DIR, env allow-list; a path starting with '-' is rejected before any
    subprocess."

Reading. Two parts, both derived from that sentence and from S01 7 ("Subprocess. Only `claude
plugin validate <abs-path> --json` (argv list, `shell=False`, 30 s timeout, temp
`CLAUDE_CONFIG_DIR`, no `--strict`)").

The static part reads the source of the package (everything except the `telemetry` package, which
predates wave A and starts the user's own hook once to test it): no module starts a process, by
any of the usual ways, except one call site, `subprocess.Popen` in `_execute` of
`core/lint/claude_validate.py`. The allow-list below names that site and what belongs to it, and
that call must be an argument list with `shell=False` and an explicit environment and folder.

The dynamic part starts the real command line against a stand-in for `claude` that records how it
was started, and checks each property of the sentence on what the stand-in saw.

Plan ambiguity, recorded in the report of this step: the sentence names `claude plugin validate`
only, and the adapter starts the program in a second form, `claude --version`, through the same
call site and the same sandbox, to fill the `claude_version` field of the lint report (S01 4.2).
The test pins exactly those two forms, so a third one, or a different program, fails it.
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
from yakiire.core.lint.claude_validate import VALIDATE_TIMEOUT_S, run_validate
from yakiire.core.skillfmt.errors import UsageError

LEGACY_PACKAGE: Final = "telemetry/"
ADAPTER: Final = "core/lint/claude_validate.py"
CALL_SITE_FUNCTION: Final = "_execute"
PROCESS_MODULES: Final = frozenset({"subprocess", "pty", "multiprocessing", "_posixsubprocess"})
SUBPROCESS_STARTERS: Final = frozenset(
    {"Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
)
OS_STARTERS: Final = frozenset({"system", "popen", "fork", "forkpty"})
OS_STARTER_PREFIXES: Final = ("exec", "spawn", "posix_spawn")
LOOP_STARTERS: Final = frozenset(
    {"create_subprocess_exec", "create_subprocess_shell", "subprocess_exec", "subprocess_shell"}
)

type Use = tuple[str, str, str]  # file, enclosing function, what

ALLOWED_USES: Final[frozenset[Use]] = frozenset(
    {
        (ADAPTER, "<module>", "import subprocess"),
        # the one call site
        (ADAPTER, CALL_SITE_FUNCTION, "subprocess.Popen"),
        # the type of the process that call started, in the signature of the function that ends it
        (ADAPTER, "_end_group", "subprocess.Popen"),
    }
)
CALL_SITE: Final[Use] = (ADAPTER, CALL_SITE_FUNCTION, "subprocess.Popen")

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


class _Starters(ast.NodeVisitor):
    """Every place a module starts a process, or could be made to: imports of the modules that do,
    the calls of the operating system and of the event loop, and a string that names one of the
    modules (what `importlib.import_module("subprocess")` would take)."""

    def __init__(self, file: str) -> None:
        self.file = file
        self.stack: list[str] = []
        self.uses: list[Use] = []
        self.calls: list[Use] = []

    def _record(self, what: str) -> None:
        self.uses.append((self.file, self.stack[-1] if self.stack else "<module>", what))

    def _enter(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
        self.stack.append(node.name)
        self.generic_visit(node)
        self.stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._enter(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._enter(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._enter(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name.split(".")[0] in PROCESS_MODULES:
                suffix = f" as {alias.asname}" if alias.asname else ""
                self._record(f"import {alias.name}{suffix}")

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level == 0 and node.module and node.module.split(".")[0] in PROCESS_MODULES:
            self._record(f"from {node.module} import {', '.join(a.name for a in node.names)}")

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.value, ast.Name):
            owner, attr = node.value.id, node.attr
            if owner == "subprocess" and attr in SUBPROCESS_STARTERS:
                self._record(f"subprocess.{attr}")
            if owner == "os" and (attr in OS_STARTERS or attr.startswith(OS_STARTER_PREFIXES)):
                self._record(f"os.{attr}")
        if node.attr in LOOP_STARTERS:
            self._record(node.attr)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "subprocess"
            and func.attr in SUBPROCESS_STARTERS
        ):
            where = self.stack[-1] if self.stack else "<module>"
            self.calls.append((self.file, where, f"subprocess.{func.attr}"))
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and node.value in PROCESS_MODULES:
            self._record(f"the string {node.value!r}")


def wave_a_files() -> Iterator[Path]:
    return (path for path in source_files() if not relative_source(path).startswith(LEGACY_PACKAGE))


def starters_of(path: Path) -> _Starters:
    collector = _Starters(relative_source(path))
    collector.visit(parse_source(path))
    return collector


def all_uses() -> list[Use]:
    return [use for path in wave_a_files() for use in starters_of(path).uses]


def test_the_package_that_is_left_out_is_the_one_that_predates_wave_a() -> None:
    legacy = [path for path in source_files() if relative_source(path).startswith(LEGACY_PACKAGE)]
    assert legacy, "nothing is left out any more: drop LEGACY_PACKAGE"
    assert {relative_source(path).split("/")[0] for path in source_files()} >= {"core", "security"}


def test_nothing_starts_a_process_except_the_listed_places() -> None:
    assert sorted(set(all_uses())) == sorted(ALLOWED_USES)


def test_the_listed_call_site_is_the_only_call() -> None:
    calls = [call for path in wave_a_files() for call in starters_of(path).calls]
    assert calls == [CALL_SITE]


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
    )  # noqa: E501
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

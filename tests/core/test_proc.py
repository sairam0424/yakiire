"""core.proc: the one audited place that starts a program (IC-30, owner decision OD-W2-3 A).

Every test starts a REAL child process: the running Python as `python3 -c CODE`, or a small script
that has the base name of an allowed program. None touches the network, the real home or the owner's
git configuration (each call gets a temporary HOME and temporary pins), and the parent's environment
is seeded with canaries to show that none of it reaches a child.
"""

import ast
import inspect
import os
import stat
import sys
import time
import traceback
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any, NoReturn

import pytest

from tests.support.paths import SRC
from yakiire.core import proc
from yakiire.core.proc import (
    LogUnavailable,
    OutputTooLarge,
    ProcError,
    ProcRefused,
    ProcTimeout,
    ProgramNotFound,
    RunResult,
)

PYTHON = sys.executable
HELD_NAME = "GH_TOKEN"
LEAK = "yk-leak-7c1e9d3b"
CANARY = "YK_CANARY_FROM_THE_PARENT"
# added to a process by the runtime that starts it, not by the caller
RUNTIME_ENV = frozenset({"__CF_USER_TEXT_ENCODING", "LC_CTYPE", "__PYVENV_LAUNCHER__"})
SYSTEM_PATH = "/usr/bin:/bin"
TIMEOUT_S = 30.0
SHORT_TIMEOUT_S = 0.5
CAP = 1_048_576
WAIT_S = 15.0
PROC_SOURCE = SRC / "yakiire" / "core" / "proc.py"

GIT_NAMES = ["HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT"]
GH_NAMES = [*GIT_NAMES, "GH_CONFIG_DIR"]

type Entry = Callable[[Any, Any, Path], object]

# --- the programs the tests start ----------------------------------------------------------------

TREE = """
import os, subprocess, sys, time
grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
with open(sys.argv[1], "w") as pids:
    pids.write(f"{os.getpid()} {grandchild.pid}")
time.sleep(120)
"""
FLOOD = """
import os, sys
with open(sys.argv[1], "w") as handle:
    handle.write(str(os.getpid()))
while True:
    sys.stdout.buffer.write(b"x" * 65536)
"""
ECHO = """
import sys
while chunk := sys.stdin.buffer.read(65536):
    sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
"""
HOLD = """
import os, sys, time
release = sys.argv[1]
deadline = time.monotonic() + 30
while not os.path.exists(release) and time.monotonic() < deadline:
    time.sleep(0.05)
print("session-leader", os.getsid(0) == os.getpid())
print("stdin", repr(sys.stdin.read()))
print("to-stderr", file=sys.stderr)
print("environment", sorted(os.environ))
"""
FD_PROBE = """
import os, sys
try:
    os.fstat(int(sys.argv[1]))
except OSError:
    print("closed")
else:
    print("leaked")
"""
REPLACED = f"import os; print(os.getpid(), {CANARY!r} in os.environ)"
EXEC_PROBE = f"""
import os, sys
sys.path.insert(0, {str(SRC)!r})
from yakiire.core import proc
print(os.getpid(), end=" ")
proc.exec_replace([sys.executable, "-I", "-c", {REPLACED!r}], {{"PATH": "/usr/bin:/bin"}})
"""


# --- helpers -------------------------------------------------------------------------------------


def base_env(home: Path, **more: str) -> dict[str, str]:
    return {"PATH": SYSTEM_PATH, "HOME": str(home), **more}


def pinned_env(home: Path) -> dict[str, str]:
    """What a git call must carry: temporary values, never the owner's own."""
    return {
        **base_env(home),
        "GIT_CONFIG_GLOBAL": str(home / "gitconfig"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }


def gh_env(home: Path) -> dict[str, str]:
    return {**pinned_env(home), "GH_CONFIG_DIR": str(home / "gh")}


def without(env: Mapping[str, str], name: str) -> dict[str, str]:
    return {key: value for key, value in env.items() if key != name}


def fake_program(folder: Path, name: str, body: str) -> str:
    """A script called `name` that is run by the running Python; returns its path."""
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(f"#!{PYTHON}\n{body}\n", encoding="utf-8")
    path.chmod(0o755)
    return str(path)


def marker_program(folder: Path, name: str, marker: Path) -> str:
    """A program that writes `marker` when it is started, so a refusal can be shown to have
    started nothing."""
    body = f"import pathlib\npathlib.Path({str(marker)!r}).write_text('started')\nprint('ran')"
    return fake_program(folder, name, body)


def run_py(
    home: Path,
    code: str,
    *args: str,
    env: Mapping[str, str] | None = None,
    timeout_s: float = TIMEOUT_S,
    cap: int = CAP,
    stdin: bytes | None = None,
) -> RunResult:
    return proc.run(
        [PYTHON, "-I", "-c", code, *args],
        cwd=home,
        env=base_env(home) if env is None else env,
        timeout_s=timeout_s,
        max_output_bytes=cap,
        stdin=stdin,
    )


def is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def wait_until(condition: Callable[[], bool], what: str, limit_s: float = WAIT_S) -> None:
    deadline = time.monotonic() + limit_s
    while not condition():
        if time.monotonic() > deadline:
            pytest.fail(f"timed out waiting for {what}")
        time.sleep(0.05)


def open_descriptors() -> int:
    return len(os.listdir("/dev/fd"))


@contextmanager
def umask(value: int) -> Iterator[None]:
    old = os.umask(value)
    try:
        yield
    finally:
        os.umask(old)


def never_exec(file: str, args: list[str], env: dict[str, str]) -> NoReturn:
    raise AssertionError("the program was about to be started")


def own_folder(argv: Any) -> list[str]:
    """The folder of a program given by absolute path. The tests that plant a program here trust
    its folder; the rule that a folder must be trusted is tested in test_proc_resolve.py."""
    first = argv[0] if isinstance(argv, list | tuple) and argv else None
    return [os.path.dirname(first)] if isinstance(first, str) and os.path.isabs(first) else []


def call_run(argv: Any, env: Any, home: Path) -> object:
    return proc.run(
        argv,
        cwd=home,
        env=env,
        timeout_s=5.0,
        max_output_bytes=CAP,
        trusted_dirs=own_folder(argv),
    )


def call_spawn(argv: Any, env: Any, home: Path) -> object:
    return proc.spawn_detached(
        argv,
        cwd=home,
        env=env,
        log_path=home / "detached.log",
        trusted_dirs=own_folder(argv),
    )


def call_exec(argv: Any, env: Any, home: Path) -> object:
    return proc.exec_replace(argv, env, execvpe=never_exec, trusted_dirs=own_folder(argv))


ENTRY_POINTS = [
    pytest.param(call_run, id="run"),
    pytest.param(call_spawn, id="spawn_detached"),
    pytest.param(call_exec, id="exec_replace"),
]


# --- pick_env: the environment is picked by name, never inherited --------------------------------


def test_pick_env_takes_the_named_variables_that_exist_and_nothing_else() -> None:
    source = {"A": "1", "B": "2", "C": "3"}
    assert proc.pick_env(["C", "A", "MISSING"], source=source) == {"C": "3", "A": "1"}


def test_pick_env_reads_the_real_environment_only_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(CANARY, "from-the-parent")
    monkeypatch.setenv(HELD_NAME, LEAK)
    assert proc.pick_env([HELD_NAME]) == {HELD_NAME: LEAK}


def test_pick_env_with_no_names_is_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(CANARY, "from-the-parent")
    assert proc.pick_env([]) == {}
    assert proc.pick_env(iter(())) == {}


def test_pick_env_returns_a_new_mapping_each_time() -> None:
    source = {"A": "1"}
    first = proc.pick_env(["A"], source=source)
    first["A"] = "changed"
    assert source == {"A": "1"}
    assert proc.pick_env(["A"], source=source) == {"A": "1"}


def test_pick_env_refuses_one_string_for_a_list_of_names() -> None:
    with pytest.raises(ProcRefused, match="not one string"):
        proc.pick_env("PATH")


@pytest.mark.parametrize(
    "name",
    ["", "A=B", "A\0B", f"{HELD_NAME}={LEAK}"],
    ids=["empty", "equals-sign", "nul", "value-in-place-of-a-name"],
)
def test_pick_env_refuses_a_bad_name_and_never_shows_it(name: str) -> None:
    with pytest.raises(ProcRefused) as caught:
        proc.pick_env(["OK", name])
    assert "number 1" in str(caught.value)
    assert LEAK not in str(caught.value)


def test_pick_env_refuses_a_name_that_is_not_a_string() -> None:
    names: Any = [3]
    with pytest.raises(ProcRefused, match="number 0"):
        proc.pick_env(names)


# --- the argument list: a list, no shell, no leading dash, an allowed program --------------------

BAD_ARGV = [
    pytest.param([], id="empty-list"),
    pytest.param("git status", id="one-string"),
    pytest.param(b"git", id="bytes"),
    pytest.param(None, id="none"),
    pytest.param([PYTHON, 7], id="non-string-item"),
    pytest.param([PYTHON, "-I", "-c", "a\0b"], id="nul-in-an-argument"),
    pytest.param([""], id="empty-program"),
    pytest.param(["-git"], id="dash-before-an-allowed-name"),
    pytest.param(["--version"], id="double-dash"),
    pytest.param(["-x/git", "status"], id="dash-path-with-an-allowed-base-name"),
    pytest.param(["--/claude"], id="double-dash-path-with-an-allowed-base-name"),
    pytest.param(["rm", "-r", "somewhere"], id="unknown-program"),
    pytest.param(["/bin/ls"], id="unknown-program-by-path"),
    pytest.param(["python3", "-c", "pass"], id="python-by-bare-name"),
    pytest.param([PYTHON + "x"], id="lookalike-of-the-running-python"),
    pytest.param(["sh", "-c", "git status"], id="shell"),
    pytest.param(["git status"], id="command-line-in-argv0"),
]


@pytest.mark.parametrize("entry", ENTRY_POINTS)
@pytest.mark.parametrize("argv", BAD_ARGV)
def test_a_bad_argument_list_is_refused_by_every_entry_point(
    entry: Entry, argv: Any, tmp_path: Path
) -> None:
    with pytest.raises(ProcRefused):
        entry(argv, base_env(tmp_path), tmp_path)
    assert not (tmp_path / "detached.log").exists()


@pytest.mark.parametrize("entry", ENTRY_POINTS)
def test_an_unknown_program_is_refused_and_never_started(entry: Entry, tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    tool = marker_program(tmp_path / "bin", "tool", marker)
    with pytest.raises(ProcRefused, match="PROGRAM_NAMES"):
        entry([tool], base_env(tmp_path), tmp_path)
    assert not marker.exists()


@pytest.mark.parametrize("entry", ENTRY_POINTS)
def test_a_path_that_starts_with_a_dash_is_never_started(entry: Entry, tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    marker_program(tmp_path / "-x", "git", marker)
    with pytest.raises(ProcRefused, match="hyphen"):
        entry(["-x/git"], pinned_env(tmp_path), tmp_path)
    assert not marker.exists()


def test_a_tuple_is_an_argument_list_too(tmp_path: Path) -> None:
    result = proc.run(
        (PYTHON, "-I", "-c", "print('t')"),
        cwd=tmp_path,
        env=base_env(tmp_path),
        timeout_s=TIMEOUT_S,
        max_output_bytes=CAP,
    )
    assert result.stdout == b"t\n"


def test_an_allowed_name_is_found_on_the_path_of_the_given_environment(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    marker_program(tmp_path / "bin", "claude", marker)
    result = proc.run(
        ["claude", "--version"],
        cwd=tmp_path,
        env=base_env(tmp_path, PATH=str(tmp_path / "bin")),
        timeout_s=TIMEOUT_S,
        max_output_bytes=CAP,
    )
    assert result.stdout == b"ran\n"
    assert marker.exists()


def test_the_running_python_is_allowed_by_its_exact_path_only() -> None:
    assert os.path.basename(PYTHON) not in proc.PROGRAM_NAMES
    assert PYTHON not in proc.PROGRAM_NAMES


def test_the_allowed_programs_of_wave_two() -> None:
    expected = {
        "git",
        "gh",
        "claude",
        "codex",
        "opencode",
        "cursor-agent",
        "agent",
        "gemini",
        "skillspector",
        "cosign",
    }
    assert frozenset(expected) == proc.PROGRAM_NAMES
    assert isinstance(proc.PROGRAM_NAMES, frozenset)


def test_a_shell_never_sees_an_argument(tmp_path: Path) -> None:
    hostile = "p $(touch pwned) ; echo `id` | cat > pwned2"
    result = run_py(tmp_path, "import sys; print(sys.argv[1])", hostile)
    assert result.stdout.decode() == hostile + "\n"
    assert not (tmp_path / "pwned").exists()
    assert not (tmp_path / "pwned2").exists()


# --- the environment: never inherited, git and gh pinned -----------------------------------------

BAD_ENV = [
    pytest.param({"A": "x\0y"}, id="nul-in-a-value"),
    pytest.param({"A": 5}, id="value-not-a-string"),
    pytest.param({"": "x"}, id="empty-name"),
    pytest.param({"A=B": "x"}, id="equals-sign-in-a-name"),
    pytest.param({"A\0": "x"}, id="nul-in-a-name"),
    pytest.param({7: "x"}, id="name-not-a-string"),
    pytest.param("PATH=/usr/bin", id="a-string"),
    pytest.param(["A"], id="a-list"),
]


@pytest.mark.parametrize("entry", ENTRY_POINTS)
@pytest.mark.parametrize("env", BAD_ENV)
def test_an_environment_that_is_not_a_mapping_of_strings_is_refused(
    entry: Entry, env: Any, tmp_path: Path
) -> None:
    with pytest.raises(ProcRefused):
        entry([PYTHON, "-I", "-c", "pass"], env, tmp_path)


def test_the_child_gets_exactly_the_given_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY, "from-the-parent")
    monkeypatch.setenv(HELD_NAME, LEAK)
    given = {"PATH": SYSTEM_PATH, "YK_ONE": "1"}
    result = run_py(tmp_path, "import os; print(sorted(os.environ))", env=given)
    names = set(ast.literal_eval(result.stdout.decode()))
    assert names - RUNTIME_ENV == set(given)
    assert CANARY not in result.stdout.decode()
    assert LEAK not in result.stdout.decode()


def test_an_empty_environment_is_an_empty_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY, "from-the-parent")
    result = run_py(tmp_path, "import os; print(sorted(os.environ))", env={})
    assert set(ast.literal_eval(result.stdout.decode())) - RUNTIME_ENV == set()


@pytest.mark.parametrize("entry", ENTRY_POINTS)
@pytest.mark.parametrize("missing", GIT_NAMES)
def test_git_is_refused_when_a_pinned_variable_is_missing(
    entry: Entry, missing: str, tmp_path: Path
) -> None:
    marker = tmp_path / "marker"
    git = marker_program(tmp_path / "bin", "git", marker)
    with pytest.raises(ProcRefused, match=missing):
        entry([git, "status"], without(pinned_env(tmp_path), missing), tmp_path)
    assert not marker.exists()


@pytest.mark.parametrize("entry", ENTRY_POINTS)
@pytest.mark.parametrize(
    ("name", "value", "pin"),
    [
        ("GIT_CONFIG_NOSYSTEM", "0", "GIT_CONFIG_NOSYSTEM=1"),
        ("GIT_CONFIG_NOSYSTEM", "", "GIT_CONFIG_NOSYSTEM=1"),
        ("GIT_TERMINAL_PROMPT", "1", "GIT_TERMINAL_PROMPT=0"),
        ("GIT_TERMINAL_PROMPT", "true", "GIT_TERMINAL_PROMPT=0"),
    ],
)
def test_git_is_refused_when_a_pinned_value_is_wrong(
    entry: Entry, name: str, value: str, pin: str, tmp_path: Path
) -> None:
    marker = tmp_path / "marker"
    git = marker_program(tmp_path / "bin", "git", marker)
    with pytest.raises(ProcRefused, match=pin):
        entry([git], {**pinned_env(tmp_path), name: value}, tmp_path)
    assert not marker.exists()


def test_git_with_all_four_variables_pinned_is_started(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    git = marker_program(tmp_path / "bin", "git", marker)
    result = proc.run(
        [git, "rev-parse", "--show-toplevel"],
        cwd=tmp_path,
        env=pinned_env(tmp_path),
        timeout_s=TIMEOUT_S,
        max_output_bytes=CAP,
        trusted_dirs=[tmp_path / "bin"],
    )
    assert result.stdout == b"ran\n"
    assert marker.exists()


@pytest.mark.parametrize("entry", ENTRY_POINTS)
@pytest.mark.parametrize("missing", GH_NAMES)
def test_gh_is_refused_when_a_pinned_variable_is_missing(
    entry: Entry, missing: str, tmp_path: Path
) -> None:
    marker = tmp_path / "marker"
    gh = marker_program(tmp_path / "bin", "gh", marker)
    with pytest.raises(ProcRefused, match=missing):
        entry([gh, "api", "user"], without(gh_env(tmp_path), missing), tmp_path)
    assert not marker.exists()


def test_gh_with_everything_pinned_is_started_and_git_needs_no_gh_directory(
    tmp_path: Path,
) -> None:
    gh = marker_program(tmp_path / "bin", "gh", tmp_path / "gh-marker")
    git = marker_program(tmp_path / "bin", "git", tmp_path / "git-marker")
    started = (
        ([gh, "api", "--", "user"], gh_env(tmp_path)),
        ([git, "rev-parse", "--show-toplevel"], pinned_env(tmp_path)),
    )
    for argv, env in started:
        result = proc.run(
            argv,
            cwd=tmp_path,
            env=env,
            timeout_s=TIMEOUT_S,
            max_output_bytes=CAP,
            trusted_dirs=[tmp_path / "bin"],
        )
        assert result.returncode == 0
    assert (tmp_path / "gh-marker").exists()
    assert (tmp_path / "git-marker").exists()


def test_the_rule_for_git_reads_the_base_name_not_the_whole_path(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    git = marker_program(tmp_path / "deep" / "er" / "bin", "git", marker)
    with pytest.raises(ProcRefused, match="git is refused"):
        call_run([git], base_env(tmp_path), tmp_path)
    assert not marker.exists()


def test_a_program_that_is_not_git_needs_no_pins(tmp_path: Path) -> None:
    assert run_py(tmp_path, "print('free')", env={"PATH": SYSTEM_PATH}).stdout == b"free\n"


# --- run: the folder, the outputs, the input -----------------------------------------------------


def test_run_returns_the_exit_status_and_both_outputs(tmp_path: Path) -> None:
    code = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"
    assert run_py(tmp_path, code) == RunResult(3, b"out\n", b"err\n")


def test_a_program_that_prints_nothing_gives_empty_outputs(tmp_path: Path) -> None:
    assert run_py(tmp_path, "pass") == RunResult(0, b"", b"")


def test_the_child_runs_in_the_folder_it_was_given(tmp_path: Path) -> None:
    folder = tmp_path / "work"
    folder.mkdir()
    result = proc.run(
        [PYTHON, "-I", "-c", "import os; print(os.getcwd())"],
        cwd=folder,
        env=base_env(tmp_path),
        timeout_s=TIMEOUT_S,
        max_output_bytes=CAP,
    )
    assert os.path.realpath(result.stdout.decode().strip()) == os.path.realpath(folder)


@pytest.mark.parametrize("entry", ENTRY_POINTS[:2])
def test_a_folder_that_does_not_exist_is_refused(entry: Entry, tmp_path: Path) -> None:
    with pytest.raises(ProcRefused, match="cwd"):
        entry([PYTHON, "-I", "-c", "pass"], base_env(tmp_path), tmp_path / "nowhere")


def test_the_child_leads_a_session_and_a_group_of_its_own(tmp_path: Path) -> None:
    code = "import os; print(os.getsid(0) == os.getpid(), os.getpgrp() == os.getpid())"
    assert run_py(tmp_path, code).stdout == b"True True\n"


def test_no_standard_input_means_the_null_device(tmp_path: Path) -> None:
    assert run_py(tmp_path, "import sys; print(repr(sys.stdin.read()))").stdout == b"''\n"


def test_the_given_input_reaches_the_program(tmp_path: Path) -> None:
    code = "import sys; print(sys.stdin.read().upper())"
    assert run_py(tmp_path, code, stdin=b"hello").stdout == b"HELLO\n"


def test_empty_input_is_an_end_of_file_at_once(tmp_path: Path) -> None:
    code = "import sys; print(repr(sys.stdin.read()))"
    assert run_py(tmp_path, code, stdin=b"").stdout == b"''\n"


def test_two_megabytes_in_and_out_at_once_do_not_deadlock(tmp_path: Path) -> None:
    data = bytes(range(256)) * 8192
    result = run_py(tmp_path, ECHO, stdin=data, cap=4 * len(data))
    assert result.stdout == data


def test_a_program_that_stops_reading_does_not_break_the_caller(tmp_path: Path) -> None:
    code = "import os; os.close(0); print('bye')"
    result = run_py(tmp_path, code, stdin=b"x" * 2_000_000)
    assert result == RunResult(0, b"bye\n", b"")


def test_input_that_is_not_bytes_is_refused(tmp_path: Path) -> None:
    text: Any = "text"
    with pytest.raises(ProcRefused, match="stdin"):
        run_py(tmp_path, "pass", stdin=text)


# --- run: time, output, missing program, limits --------------------------------------------------


def test_a_program_that_is_too_slow_is_given_up_on_at_the_timeout(tmp_path: Path) -> None:
    started = time.monotonic()
    with pytest.raises(ProcTimeout, match=r"timed out after 0\.5 s") as caught:
        run_py(tmp_path, "import time; time.sleep(60)", timeout_s=SHORT_TIMEOUT_S)
    assert time.monotonic() - started < WAIT_S
    assert caught.value.timeout_s == SHORT_TIMEOUT_S


def test_a_timeout_ends_the_whole_process_group(tmp_path: Path) -> None:
    pids = tmp_path / "pids"
    with pytest.raises(ProcTimeout):
        run_py(tmp_path, TREE, str(pids), timeout_s=3.0)
    child, grandchild = (int(part) for part in pids.read_text(encoding="utf-8").split())
    wait_until(lambda: not is_alive(child) and not is_alive(grandchild), "the group to end")


def test_a_program_that_closed_its_outputs_but_keeps_running_is_still_timed_out(
    tmp_path: Path,
) -> None:
    code = "import os, time; os.close(1); os.close(2); time.sleep(60)"
    started = time.monotonic()
    with pytest.raises(ProcTimeout):
        run_py(tmp_path, code, timeout_s=SHORT_TIMEOUT_S)
    assert time.monotonic() - started < WAIT_S


def test_output_exactly_at_the_cap_is_returned(tmp_path: Path) -> None:
    result = run_py(tmp_path, "import sys; sys.stdout.buffer.write(b'x' * 1000)", cap=1000)
    assert len(result.stdout) == 1000


def test_one_byte_over_the_cap_is_too_much(tmp_path: Path) -> None:
    with pytest.raises(OutputTooLarge, match="more than 999 bytes") as caught:
        run_py(tmp_path, "import sys; sys.stdout.buffer.write(b'x' * 1000)", cap=999)
    assert caught.value.limit_bytes == 999


def test_standard_error_counts_towards_the_cap(tmp_path: Path) -> None:
    code = "import sys; sys.stdout.buffer.write(b'x' * 60); sys.stderr.buffer.write(b'y' * 60)"
    assert len(run_py(tmp_path, code, cap=120).stdout) == 60
    with pytest.raises(OutputTooLarge):
        run_py(tmp_path, code, cap=119)


def test_a_flood_is_cut_off_and_the_program_ended(tmp_path: Path) -> None:
    pidfile = tmp_path / "pid"
    with pytest.raises(OutputTooLarge):
        run_py(tmp_path, FLOOD, str(pidfile), cap=100_000)
    pid = int(pidfile.read_text(encoding="utf-8"))
    wait_until(lambda: not is_alive(pid), "the flooding program to end")


def test_a_program_that_is_not_found_is_a_typed_error(tmp_path: Path) -> None:
    with pytest.raises(ProgramNotFound) as caught:
        proc.run(
            ["skillspector", "scan"],
            cwd=tmp_path,
            env=base_env(tmp_path, PATH=str(tmp_path / "empty")),
            timeout_s=TIMEOUT_S,
            max_output_bytes=CAP,
        )
    assert caught.value.program == "skillspector"
    assert str(caught.value).startswith("skillspector could not be started")


def test_a_file_that_cannot_be_executed_is_a_typed_error_too(tmp_path: Path) -> None:
    path = tmp_path / "bin" / "codex"
    path.parent.mkdir()
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    path.chmod(0o644)
    with pytest.raises(ProgramNotFound):
        call_run([str(path)], base_env(tmp_path), tmp_path)


@pytest.mark.parametrize("timeout_s", [0, 0.0, -1, float("nan"), float("inf")])
def test_a_timeout_that_is_not_positive_and_finite_is_refused(
    timeout_s: float, tmp_path: Path
) -> None:
    with pytest.raises(ValueError, match="timeout_s"):
        run_py(tmp_path, "pass", timeout_s=timeout_s)


@pytest.mark.parametrize("cap", [0, -5])
def test_a_cap_that_is_not_positive_is_refused(cap: int, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="max_output_bytes"):
        run_py(tmp_path, "pass", cap=cap)


def test_no_descriptor_is_left_open_after_a_failure(tmp_path: Path) -> None:
    before = open_descriptors()
    with pytest.raises(ProcTimeout):
        run_py(tmp_path, "import time; time.sleep(60)", timeout_s=SHORT_TIMEOUT_S)
    with pytest.raises(OutputTooLarge):
        run_py(tmp_path, "print('x' * 5000)", cap=100)
    with pytest.raises(ProgramNotFound):
        call_run(["gemini"], base_env(tmp_path, PATH=str(tmp_path / "empty")), tmp_path)
    assert open_descriptors() == before


def test_a_descriptor_of_the_caller_is_not_inherited(tmp_path: Path) -> None:
    descriptor = os.open(tmp_path / "held", os.O_RDWR | os.O_CREAT)
    os.set_inheritable(descriptor, True)
    try:
        result = run_py(tmp_path, FD_PROBE, str(descriptor))
    finally:
        os.close(descriptor)
    assert result.stdout == b"closed\n"


# --- no value passed by variable name reaches an error text --------------------------------------


def fail_not_found(home: Path, env: dict[str, str]) -> object:
    return call_run(["skillspector"], {**env, "PATH": str(home / "empty")}, home)


def fail_timeout(home: Path, env: dict[str, str]) -> object:
    return run_py(home, "import time; time.sleep(60)", env=env, timeout_s=SHORT_TIMEOUT_S)


def fail_timeout_with_the_value_in_an_argument(home: Path, env: dict[str, str]) -> object:
    code = "import time; time.sleep(60)"
    return run_py(home, code, f"--with-value={LEAK}", env=env, timeout_s=SHORT_TIMEOUT_S)


def fail_output(home: Path, env: dict[str, str]) -> object:
    return run_py(home, "print('x' * 5000)", env=env, cap=100)


def fail_unknown_program(home: Path, env: dict[str, str]) -> object:
    return call_run(["rm", "-r", LEAK], env, home)


def fail_git_rule(home: Path, env: dict[str, str]) -> object:
    return call_run(["git", "clone", f"https://example.invalid/{LEAK}.git"], env, home)


def fail_value(home: Path, env: dict[str, str]) -> object:
    return call_run([PYTHON], {**env, "BAD": "x\0y"}, home)


def fail_value_in_place_of_a_name(home: Path, env: dict[str, str]) -> object:
    return call_run([PYTHON], {**env, f"{HELD_NAME}={LEAK}": "1"}, home)


def fail_spawn_not_found(home: Path, env: dict[str, str]) -> object:
    return call_spawn(["gemini"], {**env, "PATH": str(home / "empty")}, home)


def fail_spawn_log(home: Path, env: dict[str, str]) -> object:
    return proc.spawn_detached(
        [PYTHON, "-I", "-c", "pass"], cwd=home, env=env, log_path=home / "no-folder" / "log"
    )


def fail_exec_not_found(home: Path, env: dict[str, str]) -> object:
    def missing(file: str, args: list[str], environment: dict[str, str]) -> NoReturn:
        raise FileNotFoundError(2, "No such file or directory", f"{file} {environment}")

    return proc.exec_replace(["gemini"], env, execvpe=missing)


FAILURES = [
    fail_not_found,
    fail_timeout,
    fail_timeout_with_the_value_in_an_argument,
    fail_output,
    fail_unknown_program,
    fail_git_rule,
    fail_value,
    fail_value_in_place_of_a_name,
    fail_spawn_not_found,
    fail_spawn_log,
    fail_exec_not_found,
]


@pytest.mark.parametrize("failure", FAILURES, ids=lambda function: function.__name__)
def test_a_value_passed_by_variable_name_never_appears_in_an_exception(
    failure: Callable[[Path, dict[str, str]], object],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(HELD_NAME, LEAK)
    env = {**base_env(tmp_path), **proc.pick_env([HELD_NAME])}
    assert env[HELD_NAME] == LEAK
    with pytest.raises(ProcError) as caught:
        failure(tmp_path, env)
    error = caught.value
    everything = [str(error), repr(error), *map(str, error.args)]
    everything.append("".join(traceback.format_exception(error)))
    assert [text for text in everything if LEAK in text] == []


# --- spawn_detached ------------------------------------------------------------------------------


def spawn_hold(home: Path, log: Path, release: Path, env: Mapping[str, str] | None = None) -> int:
    return proc.spawn_detached(
        [PYTHON, "-I", "-c", HOLD, str(release)],
        cwd=home,
        env=base_env(home) if env is None else env,
        log_path=log,
    )


def finish(pid: int, release: Path, log: Path) -> str:
    """Let the held program go, reap it and return what it logged."""
    release.write_text("go", encoding="utf-8")
    _, status = os.waitpid(pid, 0)
    assert status == 0
    return log.read_text(encoding="utf-8")


def test_spawn_detached_returns_the_pid_at_once_and_never_waits(tmp_path: Path) -> None:
    log, release = tmp_path / "log", tmp_path / "release"
    started = time.monotonic()
    pid = spawn_hold(tmp_path, log, release)
    assert time.monotonic() - started < WAIT_S
    assert pid > 0
    assert is_alive(pid)
    assert not release.exists()
    finish(pid, release, log)


def test_the_detached_program_logs_both_outputs_in_a_session_of_its_own(tmp_path: Path) -> None:
    log, release = tmp_path / "log", tmp_path / "release"
    text = finish(spawn_hold(tmp_path, log, release), release, log)
    assert "session-leader True" in text
    assert "to-stderr" in text
    assert "stdin ''" in text


def test_the_detached_program_gets_exactly_the_given_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY, "from-the-parent")
    log, release = tmp_path / "log", tmp_path / "release"
    given = {"PATH": SYSTEM_PATH, "YK_ONE": "1"}
    text = finish(spawn_hold(tmp_path, log, release, given), release, log)
    line = next(row for row in text.splitlines() if row.startswith("environment "))
    names = set(ast.literal_eval(line.removeprefix("environment ")))
    assert names - RUNTIME_ENV == set(given)


def test_the_log_is_private_even_under_a_wide_umask(tmp_path: Path) -> None:
    log, release = tmp_path / "log", tmp_path / "release"
    with umask(0):
        pid = spawn_hold(tmp_path, log, release)
    finish(pid, release, log)
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


def test_a_log_that_is_there_already_is_appended_to_and_made_private(tmp_path: Path) -> None:
    log, release = tmp_path / "log", tmp_path / "release"
    log.write_text("old line\n", encoding="utf-8")
    log.chmod(0o644)
    text = finish(spawn_hold(tmp_path, log, release), release, log)
    assert text.startswith("old line\n")
    assert "session-leader True" in text
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


def test_a_log_that_is_a_symbolic_link_is_refused_and_nothing_is_started(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_text("untouched", encoding="utf-8")
    link = tmp_path / "log"
    link.symlink_to(target)
    marker = tmp_path / "marker"
    gemini = marker_program(tmp_path / "bin", "gemini", marker)
    with pytest.raises(LogUnavailable):
        proc.spawn_detached(
            [gemini],
            cwd=tmp_path,
            env=base_env(tmp_path),
            log_path=link,
            trusted_dirs=[tmp_path / "bin"],
        )
    assert target.read_text(encoding="utf-8") == "untouched"
    assert not marker.exists()


def test_a_log_in_a_folder_that_does_not_exist_is_refused(tmp_path: Path) -> None:
    with pytest.raises(LogUnavailable, match="cannot be opened"):
        proc.spawn_detached(
            [PYTHON, "-I", "-c", "pass"],
            cwd=tmp_path,
            env=base_env(tmp_path),
            log_path=tmp_path / "nowhere" / "log",
        )


def test_no_descriptor_is_left_open_when_the_detached_program_is_not_found(tmp_path: Path) -> None:
    before = open_descriptors()
    with pytest.raises(ProgramNotFound):
        proc.spawn_detached(
            ["gemini"],
            cwd=tmp_path,
            env=base_env(tmp_path, PATH=str(tmp_path / "empty")),
            log_path=tmp_path / "log",
        )
    assert open_descriptors() == before


def test_a_descriptor_of_the_caller_is_not_inherited_by_the_detached_program(
    tmp_path: Path,
) -> None:
    log = tmp_path / "log"
    descriptor = os.open(tmp_path / "held", os.O_RDWR | os.O_CREAT)
    os.set_inheritable(descriptor, True)
    try:
        pid = proc.spawn_detached(
            [PYTHON, "-I", "-c", FD_PROBE, str(descriptor)],
            cwd=tmp_path,
            env=base_env(tmp_path),
            log_path=log,
        )
        os.waitpid(pid, 0)
    finally:
        os.close(descriptor)
    assert log.read_text(encoding="utf-8") == "closed\n"


# --- exec_replace --------------------------------------------------------------------------------


class Replaced(Exception):
    """What the injected exec function raises: the arguments the process would be replaced with."""

    def __init__(self, file: str, argv: list[str], env: dict[str, str]) -> None:
        super().__init__(file)
        self.file = file
        self.argv = argv
        self.env = env


def replacing(file: str, args: list[str], env: dict[str, str]) -> NoReturn:
    raise Replaced(file, args, env)


def test_exec_replace_hands_the_program_and_a_copy_of_the_environment_to_the_exec_function(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(CANARY, "from-the-parent")
    given = base_env(tmp_path)
    with pytest.raises(Replaced) as caught:
        proc.exec_replace((PYTHON, "-I", "-c", "pass"), given, execvpe=replacing)
    assert caught.value.file == PYTHON
    assert caught.value.argv == [PYTHON, "-I", "-c", "pass"]
    assert caught.value.env == given
    assert caught.value.env is not given
    assert CANARY not in caught.value.env


def test_exec_replace_turns_a_failed_exec_into_a_typed_error() -> None:
    def missing(file: str, args: list[str], env: dict[str, str]) -> NoReturn:
        raise FileNotFoundError(2, "No such file or directory")

    with pytest.raises(ProgramNotFound, match="No such file or directory") as caught:
        proc.exec_replace(["gemini"], {"PATH": SYSTEM_PATH}, execvpe=missing)
    assert caught.value.program == "gemini"


def test_exec_replace_uses_the_real_exec_unless_told_otherwise() -> None:
    default = inspect.signature(proc.exec_replace).parameters["execvpe"].default
    assert default is os.execvpe


def test_exec_replace_really_replaces_the_process_and_flushes_first(tmp_path: Path) -> None:
    env = {**base_env(tmp_path, PYTHONPATH=str(SRC)), CANARY: "from-the-parent"}
    result = run_py(tmp_path, EXEC_PROBE, env=env)
    before, after, canary_seen = result.stdout.decode().split()
    assert before == after  # the same process, a new program
    assert canary_seen == "False"
    assert result.returncode == 0


# --- the module itself ---------------------------------------------------------------------------


def parsed() -> ast.Module:
    return ast.parse(PROC_SOURCE.read_text(encoding="utf-8"), filename=str(PROC_SOURCE))


# The module may import exactly these two sibling modules of its own folder, and each of them
# imports only the standard library, so the module still has no dependency outside it. They hold
# the denied environment names and the argument rules of the outside programs (wave 5).
SIBLING_MODULES = frozenset({"yakiire.core.proc_env", "yakiire.core.proc_rules"})


def imported_modules(tree: ast.Module) -> set[str]:
    """Every module a file imports, as a dotted name; a relative import is refused."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module
            names.add(node.module)
    return names


def test_the_module_imports_only_the_standard_library() -> None:
    names = imported_modules(parsed())
    outside = {name for name in names if name.partition(".")[0] not in sys.stdlib_module_names}
    assert outside <= SIBLING_MODULES
    for module in sorted(SIBLING_MODULES):
        path = PROC_SOURCE.with_name(module.rpartition(".")[2] + ".py")
        if path.exists():
            sibling = imported_modules(
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            )
            assert {name.partition(".")[0] for name in sibling} <= set(sys.stdlib_module_names)


def test_the_module_starts_a_process_in_one_place_and_never_through_a_shell() -> None:
    calls = [
        node
        for node in ast.walk(parsed())
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "subprocess.Popen"
    ]
    assert len(calls) == 1
    keywords = {keyword.arg: ast.unparse(keyword.value) for keyword in calls[0].keywords}
    assert keywords["shell"] == "False"
    assert keywords["start_new_session"] == "True"
    assert keywords["env"] == "dict(env)"


def test_only_pick_env_reads_the_real_environment() -> None:
    readers = [
        node.name
        for node in ast.walk(parsed())
        if isinstance(node, ast.FunctionDef) and "os.environ" in ast.unparse(node)
    ]
    assert readers == ["pick_env"]

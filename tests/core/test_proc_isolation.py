"""core.proc, review finding PROC-4 and the cheap LOW findings (PROC-6, PROC-9, SIGPIPE).

PROC-4: the running Python is allowed by its exact path, but `-m` and `-c` put the working folder
first on sys.path, so a planted `calendar.py` or `json.py` would run. It is started in isolated
mode (`-I` as its first flag) only.
PROC-6: a lone surrogate in an argument or a variable is refused by index, never echoed.
PROC-9: exec_replace hands over the default SIGPIPE, not the ignored one Python starts with.
SIGPIPE: run() does not depend on the caller's SIGPIPE disposition while it feeds standard input.
"""

import os
import shutil
import signal
import traceback
from pathlib import Path
from typing import Any

import pytest

from tests.core.test_proc import PYTHON, base_env, run_py
from tests.core.test_proc_resolve import ENTRIES, start_run, start_spawn
from tests.support.paths import SRC
from yakiire.core import proc
from yakiire.core.proc import ProcRefused, RunResult

PLANTED = "import pathlib\npathlib.Path({marker!r}).write_text('planted module ran')\n"
NEEDLE = "VALUE-NEEDLE-7c1e"
PERL = shutil.which("perl")


def plant(tmp_path: Path, module: str) -> tuple[Path, Path]:
    work, marker = tmp_path / "work", tmp_path / "marker"
    work.mkdir()
    (work / f"{module}.py").write_text(PLANTED.format(marker=str(marker)), encoding="utf-8")
    return work, marker


# --- PROC-4 -------------------------------------------------------------------------------------


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize(
    ("flags", "module"),
    [
        (["-m", "calendar"], "calendar"),
        (["-c", "import json"], "json"),
        (["-P", "-m", "calendar"], "calendar"),
        (["-E", "-c", "import json"], "json"),
        (["--version"], "json"),
        ([], "json"),
    ],
    ids=["dash-m", "dash-c", "safe-path-flag", "ignore-env-flag", "version", "no-flag"],
)
def test_the_running_python_without_isolated_mode_is_refused(
    entry: Any, flags: list[str], module: str, tmp_path: Path
) -> None:
    work, marker = plant(tmp_path, module)
    with pytest.raises(ProcRefused, match="-I"):
        entry([PYTHON, *flags], base_env(tmp_path), work)
    assert not marker.exists()


def test_isolated_mode_runs_the_real_module_and_not_the_planted_one(tmp_path: Path) -> None:
    work, marker = plant(tmp_path, "calendar")
    result = start_run([PYTHON, "-I", "-m", "calendar"], base_env(tmp_path), work)
    assert result.returncode == 0
    assert b"Mo Tu We Th Fr Sa Su" in result.stdout
    assert not marker.exists()


def test_isolated_mode_keeps_the_planted_package_out_of_the_standard_library(
    tmp_path: Path,
) -> None:
    work, marker = plant(tmp_path, "json")
    code = "import json; print(json.__file__)"
    result = start_run([PYTHON, "-I", "-c", code], base_env(tmp_path), work)
    assert str(work) not in result.stdout.decode()
    assert not marker.exists()


def test_a_detached_python_in_isolated_mode_runs_the_real_module(tmp_path: Path) -> None:
    work, marker = plant(tmp_path, "calendar")
    pid = start_spawn([PYTHON, "-I", "-m", "calendar"], base_env(tmp_path), work)
    os.waitpid(pid, 0)
    assert "Mo Tu We Th Fr Sa Su" in (work / "detached.log").read_text(encoding="utf-8")
    assert not marker.exists()


# --- PROC-6 -------------------------------------------------------------------------------------


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("where", ["argument", "env-value", "env-name"])
def test_a_lone_surrogate_is_refused_and_its_value_is_nowhere_in_the_error(
    entry: Any, where: str, tmp_path: Path
) -> None:
    bad = f"{NEEDLE}\ud800"
    argv = [PYTHON, "-I", "-c", bad if where == "argument" else "pass"]
    env = base_env(tmp_path)
    if where == "env-value":
        env["YK_ONE"] = bad
    if where == "env-name":
        env[bad] = "x"
    with pytest.raises(ProcRefused) as caught:
        entry(argv, env, tmp_path)
    error = caught.value
    texts = [str(error), repr(error), *map(str, error.args), repr(error.__context__)]
    texts.append("".join(traceback.format_exception(error)))
    assert [text for text in texts if NEEDLE in text] == []


def test_pick_env_refuses_a_name_with_a_lone_surrogate_by_index() -> None:
    with pytest.raises(ProcRefused, match="number 1") as caught:
        proc.pick_env(["OK", f"{NEEDLE}\ud800"])
    assert NEEDLE not in repr(caught.value)


def test_the_result_does_not_echo_what_the_program_printed() -> None:
    assert "printed-needle" not in repr(RunResult(0, b"printed-needle", b"also printed-needle"))


# --- PROC-9 -------------------------------------------------------------------------------------


@pytest.mark.skipif(PERL is None, reason="a program that shows its inherited signals is needed")
def test_exec_replace_hands_over_a_default_sigpipe(tmp_path: Path) -> None:
    folder = tmp_path / "bin"
    folder.mkdir()
    stub = folder / "gemini"
    stub.write_text(
        f"#!{PERL}\nprint defined $SIG{{PIPE}} ? $SIG{{PIPE}} : 'default', \"\\n\";\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    code = (
        f"import sys; sys.path.insert(0, {str(SRC)!r}); from yakiire.core import proc; "
        f"proc.exec_replace(['gemini'], {{'PATH': {str(folder)!r}}})"
    )
    assert run_py(tmp_path, code).stdout == b"default\n"


def test_a_failed_exec_puts_the_signal_dispositions_back() -> None:
    before = signal.getsignal(signal.SIGPIPE)

    def failing(file: str, args: list[str], env: dict[str, str]) -> Any:
        raise FileNotFoundError(2, "No such file or directory")

    with pytest.raises(proc.ProgramNotFound):
        proc.exec_replace([PYTHON, "-I", "-c", "pass"], {"PATH": "/usr/bin"}, execvpe=failing)
    assert signal.getsignal(signal.SIGPIPE) == before


# --- SIGPIPE while feeding standard input ---------------------------------------------------------

DEAD_READER = f"""
import signal, sys
sys.path.insert(0, {str(SRC)!r})
from yakiire.core import proc
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
result = proc.run(
    [sys.executable, "-I", "-c", "pass"],
    cwd="/",
    env={{"PATH": "/usr/bin:/bin"}},
    timeout_s=20.0,
    max_output_bytes=1000,
    stdin=b"x" * 16_000_000,
)
print("survived", result.returncode)
"""


def test_run_survives_a_caller_whose_sigpipe_is_the_default(tmp_path: Path) -> None:
    result = run_py(tmp_path, DEAD_READER)
    assert result.returncode == 0
    assert result.stdout == b"survived 0\n"


def test_run_leaves_the_caller_sigpipe_as_it_found_it(tmp_path: Path) -> None:
    before = signal.getsignal(signal.SIGPIPE)
    assert run_py(tmp_path, "pass", stdin=b"data").returncode == 0
    assert signal.getsignal(signal.SIGPIPE) == before

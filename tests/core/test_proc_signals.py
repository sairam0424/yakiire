"""core.proc, fix round: PROC-9 for both signals, and the SIGPIPE limit off the main thread.

PROC-9: `exec_replace` hands the default SIGPIPE and the default SIGXFSZ to the program. Python
starts with both ignored, and an ignored signal survives an exec. The older test of
test_proc_isolation.py looks at SIGPIPE only, so a hand-over cut down to SIGPIPE passed it. Here
both signals are looked at, in the program that is started and in what the caller gets back after
a failed exec.

SIGPIPE: while `run` feeds standard input it ignores SIGPIPE, but only on the main thread, because
Python changes a disposition from the main thread only. A caller whose SIGPIPE is the default and
that calls `run` with `stdin` from a worker thread is ended by the signal when the program closes
its input unread. That is a documented limit of proc.py (see "Known limits"), pinned here: if it is
ever fixed, the first thread test turns red and the limit is to be struck from the docstring.
"""

import shutil
import signal
import threading
from pathlib import Path
from types import FrameType
from typing import Any

import pytest

from tests.core.test_proc import PYTHON, run_py
from tests.support.paths import SRC
from yakiire.core import proc

PERL = shutil.which("perl")
SHOW_SIGNALS = (
    "print join(' ', map { defined $SIG{$_} ? $SIG{$_} : 'default' } qw(PIPE XFSZ)), \"\\n\";\n"
)
HANDED_OVER = (signal.SIGPIPE, signal.SIGXFSZ)
SETTLE_S = 1.0  # how long the child waits for a signal that is on its way to another thread
needs_perl = pytest.mark.skipif(PERL is None, reason="a program that shows its signals is needed")


def show_signals_program(folder: Path, name: str) -> Path:
    """A program that prints the inherited disposition of SIGPIPE and SIGXFSZ."""
    folder.mkdir()
    stub = folder / name
    stub.write_text(f"#!{PERL}\n{SHOW_SIGNALS}", encoding="utf-8")
    stub.chmod(0o755)
    return stub


# --- PROC-9: the program that is started ------------------------------------------------------


@needs_perl
def test_the_stub_shows_an_ignored_signal_as_ignored(tmp_path: Path) -> None:
    """The control of the next test: the stub can tell an ignored signal from a default one."""
    stub = show_signals_program(tmp_path / "bin", "gemini")
    code = (
        "import os, signal; "
        "signal.signal(signal.SIGPIPE, signal.SIG_IGN); "
        "signal.signal(signal.SIGXFSZ, signal.SIG_IGN); "
        f"os.execv({str(stub)!r}, [{str(stub)!r}])"
    )
    assert run_py(tmp_path, code).stdout == b"IGNORE IGNORE\n"


@needs_perl
def test_exec_replace_hands_over_a_default_sigpipe_and_a_default_sigxfsz(tmp_path: Path) -> None:
    folder = tmp_path / "bin"
    show_signals_program(folder, "gemini")
    code = (
        "import signal, sys; "
        "signal.signal(signal.SIGPIPE, signal.SIG_IGN); "
        "signal.signal(signal.SIGXFSZ, signal.SIG_IGN); "
        f"sys.path.insert(0, {str(SRC)!r}); from yakiire.core import proc; "
        f"proc.exec_replace(['gemini'], {{'PATH': {str(folder)!r}}})"
    )
    assert run_py(tmp_path, code).stdout == b"default default\n"


# --- PROC-9: what the caller gets back after a failed exec ----------------------------------------


def handler_a(number: int, frame: FrameType | None) -> None:
    return None


def handler_b(number: int, frame: FrameType | None) -> None:
    return None


CALLER_HANDLERS = [
    pytest.param(signal.SIG_IGN, signal.SIG_IGN, id="both-ignored"),
    pytest.param(handler_a, handler_b, id="two-python-handlers"),
    pytest.param(signal.SIG_DFL, signal.SIG_IGN, id="default-and-ignored"),
]
FAILURES = [
    pytest.param(
        FileNotFoundError, (2, "No such file or directory"), proc.ProgramNotFound, id="oserror"
    ),
    pytest.param(RuntimeError, ("boom",), RuntimeError, id="other-error"),
]


@pytest.mark.parametrize(("pipe_handler", "xfsz_handler"), CALLER_HANDLERS)
@pytest.mark.parametrize(("failure", "arguments", "expected"), FAILURES)
def test_a_failed_exec_has_seen_both_defaults_and_gives_the_caller_its_handlers_back(
    pipe_handler: Any,
    xfsz_handler: Any,
    failure: type[BaseException],
    arguments: tuple[Any, ...],
    expected: type[BaseException],
) -> None:
    if threading.current_thread() is not threading.main_thread():
        pytest.skip("a signal disposition is read and set on the main thread only")
    original = {number: signal.getsignal(number) for number in HANDED_OVER}
    seen: dict[signal.Signals, Any] = {}

    def failing(file: str, args: list[str], env: dict[str, str]) -> Any:
        seen.update({number: signal.getsignal(number) for number in HANDED_OVER})
        raise failure(*arguments)

    try:
        signal.signal(signal.SIGPIPE, pipe_handler)
        signal.signal(signal.SIGXFSZ, xfsz_handler)
        with pytest.raises(expected):
            proc.exec_replace([PYTHON, "-I", "-c", "pass"], {"PATH": "/usr/bin"}, execvpe=failing)
        after = {number: signal.getsignal(number) for number in HANDED_OVER}
    finally:
        for number, handler in original.items():
            signal.signal(number, signal.SIG_DFL if handler is None else handler)
    assert seen == {signal.SIGPIPE: signal.SIG_DFL, signal.SIGXFSZ: signal.SIG_DFL}
    assert after == {signal.SIGPIPE: pipe_handler, signal.SIGXFSZ: xfsz_handler}


# --- SIGPIPE off the main thread ---------------------------------------------------------------


def worker_thread_caller(disposition: str) -> str:
    """A child interpreter whose SIGPIPE is `disposition` and whose worker thread feeds 16 MB to a
    program that exits without reading a byte. After the join the child waits SETTLE_S seconds, so
    that a signal on its way to another thread still arrives before the child ends."""
    return f"""
import signal, sys, threading, time
sys.path.insert(0, {str(SRC)!r})
from yakiire.core import proc
signal.signal(signal.SIGPIPE, {disposition})


def work():
    result = proc.run(
        [sys.executable, "-I", "-c", "pass"],
        cwd="/",
        env={{"PATH": "/usr/bin:/bin"}},
        timeout_s=20.0,
        max_output_bytes=1000,
        stdin=b"x" * 16_000_000,
    )
    print("survived", result.returncode, flush=True)


thread = threading.Thread(target=work)
thread.start()
thread.join()
time.sleep({SETTLE_S})
print("joined", flush=True)
"""


def test_off_the_main_thread_a_default_sigpipe_still_ends_the_caller(tmp_path: Path) -> None:
    """The known limit: a default SIGPIPE cannot be put aside from a worker thread, so the
    process dies of the signal. The system may hand the signal to another thread, and the worker
    can still print its result first: only the death, before the child ends on its own, is
    asserted."""
    result = run_py(tmp_path, worker_thread_caller("signal.SIG_DFL"))
    assert result.returncode == -signal.SIGPIPE
    assert b"joined" not in result.stdout


def test_off_the_main_thread_a_caller_that_keeps_sigpipe_ignored_survives(tmp_path: Path) -> None:
    """The way around the limit, which the docstring names: SIGPIPE stays ignored (Python's own
    start-up state) in a process whose worker threads call `run` with `stdin`."""
    result = run_py(tmp_path, worker_thread_caller("signal.SIG_IGN"))
    assert result.returncode == 0
    assert result.stdout == b"survived 0\njoined\n"

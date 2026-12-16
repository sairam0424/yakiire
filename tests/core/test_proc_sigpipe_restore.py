"""core.proc, fix round: `run` gives the caller back the SIGPIPE disposition it had.

While `run` feeds standard input it ignores SIGPIPE (`_sigpipe_ignored`), so that a program that
closes its input early costs a dropped write and not the caller. The CLI sets the default
disposition, so the promise of the docstring, that the caller's own one is put back afterwards, is
what keeps the CLI ending quietly of a closed output pipe after its first `run`. Nothing pinned it:
a restore replaced by `pass` left the caller ignoring SIGPIPE for good and every older test stayed
green, because pytest itself runs with SIGPIPE ignored (the state Python starts with, and the very
state that mutant leaves behind).

So each test here sets SIGPIPE to something that is not "ignored" (the default, a Python handler),
calls `run` and reads the disposition back. The run ends in five ways, because the put-back has to
hold on every one of them: a program that reads its input, one that gets no input, one that closes
its input unread, a timeout and an output over the cap (the last two raise). The last test does not
read the disposition but uses it: after a `run`, a caller with the default SIGPIPE still dies of a
SIGPIPE sent to it.

A disposition is read and set on the main thread only, so these tests skip anywhere else.
"""

import signal
import threading
from pathlib import Path
from types import FrameType
from typing import Any

import pytest

from tests.core.test_proc import SHORT_TIMEOUT_S, run_py
from tests.support.paths import SRC
from yakiire.core import proc

UNREAD_BYTES = (
    16_000_000  # far more than a pipe holds: the write is still going when the program ends
)
FLOOD = "import sys; sys.stdout.buffer.write(b'x' * 100_000)"
SLEEP = "import time; time.sleep(60)"


def python_handler(number: int, frame: FrameType | None) -> None:
    return None


DISPOSITIONS = [
    pytest.param(signal.SIG_DFL, id="default"),
    pytest.param(python_handler, id="python-handler"),
    pytest.param(signal.SIG_IGN, id="ignored"),
]
ENDINGS = [
    pytest.param("pass", {"stdin": b"x"}, None, id="fed"),
    pytest.param("pass", {}, None, id="no-input"),
    pytest.param("pass", {"stdin": b"x" * UNREAD_BYTES}, None, id="input-closed-unread"),
    pytest.param(
        SLEEP, {"stdin": b"x", "timeout_s": SHORT_TIMEOUT_S}, proc.ProcTimeout, id="timeout"
    ),
    pytest.param(FLOOD, {"stdin": b"x", "cap": 100}, proc.OutputTooLarge, id="output-too-large"),
]


def sigpipe_after_a_run(
    disposition: Any,
    home: Path,
    code: str,
    options: dict[str, Any],
    expected: type[Exception] | None,
) -> Any:
    """Set SIGPIPE to `disposition`, run `code` the way `options` say and return what SIGPIPE is
    then. The disposition of the test process is put back in a finally block, whatever happens."""
    if threading.current_thread() is not threading.main_thread():
        pytest.skip("a signal disposition is read and set on the main thread only")
    original = signal.getsignal(signal.SIGPIPE)
    try:
        signal.signal(signal.SIGPIPE, disposition)
        if expected is None:
            run_py(home, code, **options)
        else:
            with pytest.raises(expected):
                run_py(home, code, **options)
        return signal.getsignal(signal.SIGPIPE)
    finally:
        signal.signal(signal.SIGPIPE, signal.SIG_DFL if original is None else original)


@pytest.mark.parametrize("disposition", DISPOSITIONS)
@pytest.mark.parametrize(("code", "options", "expected"), ENDINGS)
def test_run_puts_back_the_sigpipe_disposition_of_the_caller(
    disposition: Any,
    code: str,
    options: dict[str, Any],
    expected: type[Exception] | None,
    tmp_path: Path,
) -> None:
    after = sigpipe_after_a_run(disposition, tmp_path, code, options, expected)
    assert after == disposition


CLI_LIKE_CALLER = f"""
import os, signal, sys
sys.path.insert(0, {str(SRC)!r})
from yakiire.core import proc
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
proc.run(
    [sys.executable, "-I", "-c", "pass"],
    cwd="/",
    env={{"PATH": "/usr/bin:/bin"}},
    timeout_s=20.0,
    max_output_bytes=1000,
    stdin=b"x",
)
print("default again", signal.getsignal(signal.SIGPIPE) == signal.SIG_DFL, flush=True)
os.kill(os.getpid(), signal.SIGPIPE)
print("survived", flush=True)
"""


def test_a_caller_with_the_default_sigpipe_still_dies_of_a_sigpipe_after_a_run(
    tmp_path: Path,
) -> None:
    result = run_py(tmp_path, CLI_LIKE_CALLER)
    assert result.stdout == b"default again True\n"
    assert result.returncode == -signal.SIGPIPE

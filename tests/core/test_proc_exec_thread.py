"""core.proc, fix round: `exec_replace` called from a worker thread.

Python changes a signal disposition from the main thread only: `signal.signal` raises ValueError
anywhere else. `exec_replace` hands SIGPIPE and SIGXFSZ over as the default, so off the main
thread it has to skip that hand-over (a documented limit of proc.py: the program then starts with
what the caller's process has) and still reach the exec. Nothing runs `exec_replace` off the main
thread today; this test pins the behaviour so that dropping the guard of `_default_signals` is
caught: the call would end with a ValueError from the signal module before the exec is tried.
"""

import threading
from typing import Any

import pytest

from tests.core.test_proc import PYTHON
from yakiire.core import proc

JOIN_TIMEOUT_S = 30.0
ARGV = [PYTHON, "-I", "-c", "pass"]
ENV = {"PATH": "/usr/bin"}
FAILURES = [
    pytest.param(
        FileNotFoundError, (2, "No such file or directory"), proc.ProgramNotFound, id="oserror"
    ),
    pytest.param(RuntimeError, ("boom",), RuntimeError, id="other-error"),
]


def call_from_a_worker_thread(
    failure: type[BaseException], arguments: tuple[Any, ...]
) -> tuple[list[str], list[BaseException]]:
    """Run `exec_replace` in a thread with an injected exec that fails; return the exec calls it
    made (the program names) and what the call raised."""
    reached: list[str] = []
    raised: list[BaseException] = []

    def failing(file: str, args: list[str], env: dict[str, str]) -> Any:
        reached.append(file)
        raise failure(*arguments)

    def work() -> None:
        try:
            proc.exec_replace(ARGV, ENV, execvpe=failing)
        except BaseException as error:  # the thread hands the outcome to the test
            raised.append(error)

    thread = threading.Thread(target=work)
    thread.start()
    thread.join(JOIN_TIMEOUT_S)
    assert not thread.is_alive(), "exec_replace did not return in a worker thread"
    return reached, raised


@pytest.mark.parametrize(("failure", "arguments", "expected"), FAILURES)
def test_exec_replace_off_the_main_thread_reaches_the_exec_and_never_raises_value_error(
    failure: type[BaseException], arguments: tuple[Any, ...], expected: type[BaseException]
) -> None:
    reached, raised = call_from_a_worker_thread(failure, arguments)
    assert reached == [PYTHON]
    assert len(raised) == 1
    assert type(raised[0]) is expected
    assert not isinstance(raised[0], ValueError)

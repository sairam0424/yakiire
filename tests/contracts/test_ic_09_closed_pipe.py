"""IC-09, a closed pipe is not an internal error (priority High).

The contract text (PLAN.json, `rules_or_behaviours`, part D):

    IC-09 Exit-code matrix; an exception that is not a YakiireError leaves the CLI as exit 2 with
    'error: internal error' and no traceback (High).

`main()` gives SIGPIPE its default action first, so `yakiire ... | head` ends the program quietly,
as it ends any Unix tool. Python itself ignores SIGPIPE and raises `BrokenPipeError`, which is an
`Exception`: since `main()` maps every plain exception to exit 2 and one line, a program that kept
Python's own handling would answer a closed pipe with `error: internal error (BrokenPipeError)`
and exit 2, that is, the matrix would call a reader that left early a bug of the tool.

The child process runs the real `main()` for `--help`. It first waits for one byte on its standard
input, which the test sends only after it has closed its own end of the standard output pipe, so
the first write of the child is a write to a closed pipe on every run, not a race. The child must
die of the signal itself (return code minus SIGPIPE) and must say nothing on standard error.
"""

import signal
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest

from tests.support.adversarial import CLI_TIMEOUT_S, cli_environment

INTERNAL_ERROR: Final = b"internal error"
TRACEBACK: Final = b"Traceback"
RELEASE_BYTE: Final = b"g"

DRIVER: Final = """
import os
import sys

os.read(0, 1)
sys.argv = ["yakiire", "--help"]

from yakiire.cli import main

main()
"""


@pytest.mark.skipif(not hasattr(signal, "SIGPIPE"), reason="this system has no SIGPIPE")
def test_a_closed_pipe_ends_the_program_by_the_signal_and_not_as_an_internal_error(
    tmp_path: Path,
) -> None:
    child = subprocess.Popen(
        [sys.executable, "-I", "-c", DRIVER],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=tmp_path,
        env=cli_environment(None, home=tmp_path),
    )
    assert child.stdin is not None
    assert child.stdout is not None
    assert child.stderr is not None
    try:
        child.stdout.close()
        child.stdin.write(RELEASE_BYTE)
        child.stdin.close()
        returncode = child.wait(timeout=CLI_TIMEOUT_S)
        said = child.stderr.read()
    finally:
        child.kill()
        child.wait()
        child.stderr.close()
    assert INTERNAL_ERROR not in said
    assert TRACEBACK not in said
    assert said == b""
    assert returncode == -signal.SIGPIPE

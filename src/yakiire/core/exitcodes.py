"""The exit codes the check commands (`lint`, `scan`) share, and which one wins.

0 passed, 1 the gate failed, 2 the command line or an internal tool error, 3 the check was only
partial (a limit was hit, a rule failed to run). 1 beats 3: a failed gate is the more useful news.
The usage code is raised by the command line layer, never computed from a result. Standard
library only.
"""

from enum import IntEnum


class ExitCode(IntEnum):
    OK = 0
    NEGATIVE = 1
    USAGE = 2
    PARTIAL = 3


def group_exit_code(*, negative: bool, partial: bool) -> ExitCode:
    """The exit code of a finished check: NEGATIVE if the gate failed, else PARTIAL if coverage
    was incomplete, else OK. Never USAGE."""
    if negative:
        return ExitCode.NEGATIVE
    if partial:
        return ExitCode.PARTIAL
    return ExitCode.OK

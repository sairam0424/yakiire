"""The errors the skill format and lint code raises on purpose.

All of them are `YakiireError`, so `main()` prints `error: <message>` and exits with the error's
own code, and the lint command turns them into `typer.Exit` itself where the test runner would
bypass `main()`. A message is plain text with no terminal control code in what an attacker can
choose (a path, a reason): those pass through `core.terminal.printable` first. Standard library
only.
"""

import os
from pathlib import Path
from typing import ClassVar

from yakiire.core.errors import YakiireError
from yakiire.core.exitcodes import ExitCode
from yakiire.core.terminal import printable


class YakiireLintError(YakiireError):
    """Base of every error of the skill format and lint code."""


class UsageError(YakiireLintError):
    """The command line asked for something that cannot be done (exit 2)."""

    exit_code: ClassVar[int] = int(ExitCode.USAGE)


class SkillIOError(YakiireLintError):
    """The operating system refused to read a skill file (exit 2).

    `path` and `reason` are already escaped: print them as they are. The path is whatever
    spelling the caller passed, which is usually the one the report shows.
    """

    exit_code: ClassVar[int] = int(ExitCode.USAGE)

    def __init__(self, path: Path | str, reason: str) -> None:
        self.path = printable(os.fspath(path))
        self.reason = printable(reason)
        super().__init__(f"cannot read {self.path}: {self.reason}")

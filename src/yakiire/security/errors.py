"""The scanner's typed errors.

All of them are YakiireErrors with exit code 2: the command line turns each into `error: ...` on
stderr and that code. A rule that raises is wrapped in `ScanInternalError` and chained to the
original (`raise ... from`), never swallowed and never turned into a clean result. A name that
comes from the scanned tree can hold terminal escape sequences, so every message passes through
`printable` here, once, where the message is built.
"""

from typing import ClassVar

from yakiire.core.errors import YakiireError
from yakiire.core.terminal import printable


class SecurityError(YakiireError):
    """Base class of the scanner's errors."""

    exit_code: ClassVar[int] = 2

    def __init__(self, message: str) -> None:
        super().__init__(printable(message))


class ScanInputError(SecurityError):
    """The thing to scan is unusable: not a directory, not readable, a bad option value."""


class ScanInternalError(SecurityError):
    """A rule failed on a file. The scan result must not be used."""

    def __init__(self, rule_id: str, file: str, detail: str = "") -> None:
        self.rule_id = rule_id
        self.file = file
        suffix = f": {detail}" if detail else ""
        super().__init__(f"internal error in {rule_id} on {file}{suffix}")

"""The command line of the optional outside scanner SkillSpector, built in one place (D-8 stage 1).

`build_argv` is the ONE fixed builder: it returns exactly

    ("skillspector", "scan", <target>, "--no-llm", "--format", "json",
     "--fail-on-incomplete", "--output", <output>)

and nothing else, so a test can pin the whole list. The first element is the bare program name:
`core.proc` looks it up on the absolute folders of PATH (it takes no `trusted_dirs` here). Both
paths must be absolute, which is also what keeps any value from starting with a dash and being read
as an option; a path that is empty, holds a NUL byte or is not absolute is refused with a typed
exit-2 `SkillSpectorArgError` before anything is started. Whatever else a name holds (spaces, a
newline, `$(...)`, a semicolon, a star, any length) it stays ONE element of the list, which is
handed to the program as it is and reaches no shell. There is no `--` marker: the target is always
absolute, so it cannot be taken for a flag. The refusal names the reason and the length of the
value, never the value.

`is_enabled` reads the settings of the yakiire HOME (the caller loads them with `load_settings`,
never from a project file) and is true only when `scanner.skillspector.enabled` and
`scanner.skillspector.osv_ack` are both true: the scanner may send the names of the dependencies to
api.osv.dev, so both the switch and the acknowledgement are needed.

This module starts no process. The run (`run_skillspector`) is added later and goes through
`core.proc.run`, the one place that starts programs (IC-30).
Standard library plus `core.settings` and the errors of this package.
"""

import os
from typing import ClassVar, Final

from yakiire.core.settings import Settings
from yakiire.supplychain.errors import SupplychainError

__all__ = [
    "ARG_REASONS",
    "PROGRAM",
    "SkillSpectorArgError",
    "build_argv",
    "is_enabled",
]

PROGRAM: Final = "skillspector"
_SUBCOMMAND: Final = "scan"
_FIXED_FLAGS: Final = ("--no-llm", "--format", "json", "--fail-on-incomplete", "--output")

_EMPTY: Final = "skillspector_arg_empty"
_NUL: Final = "skillspector_arg_nul"
_NOT_ABSOLUTE: Final = "skillspector_arg_not_absolute"

ARG_REASONS: Final = (_EMPTY, _NUL, _NOT_ABSOLUTE)


class SkillSpectorArgError(SupplychainError):
    """A path for the SkillSpector command line is not usable: `reason` is one of `ARG_REASONS`.

    Exit code 2. The reason differs from one instance to the next, so it is kept in the instance
    (the base class declares it as a class variable with one value for the whole class).
    """

    summary: ClassVar[str] = "a SkillSpector argument is not usable"

    def __init__(self, reason: str, which: str, value: str) -> None:
        super().__init__(reason, f"the {which} path is not usable", offending=value)
        vars(self)["reason"] = reason


def build_argv(target: str, output: str) -> tuple[str, ...]:
    """The whole SkillSpector argument list for `target`, writing its report to `output`."""
    return (
        PROGRAM,
        _SUBCOMMAND,
        _checked("target", target),
        *_FIXED_FLAGS,
        _checked("output", output),
    )


def is_enabled(settings: Settings) -> bool:
    """True only when both `scanner.skillspector.enabled` and `.osv_ack` are true."""
    skillspector = settings.scanner.skillspector
    return skillspector.enabled and skillspector.osv_ack


def _checked(which: str, value: str) -> str:
    if not value:
        raise SkillSpectorArgError(_EMPTY, which, value)
    if "\0" in value:
        raise SkillSpectorArgError(_NUL, which, value)
    if not os.path.isabs(value):
        raise SkillSpectorArgError(_NOT_ABSOLUTE, which, value)
    return value

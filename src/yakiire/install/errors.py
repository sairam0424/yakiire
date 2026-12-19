"""Typed installer errors (spec 4.4): `InstallError(code, message, details)` and its exit classes.

`cli.main()` reads the class variable `exit_code` of a `YakiireError` (src/yakiire/cli.py), and a
strict type checker rejects an instance override, so the exit status is carried by five
subclasses, one per exit class. `install_error()` picks the class from the one pinned table in
`exitmap`; building a class by hand with a code of another status is refused (ValueError).
`str(error)` is `CODE: message`, which `main()` prints as the one `error:` line.

`main()` prints that line raw, and a message is built from text an attacker controls: a skill file
or folder name, frontmatter, the stderr of an agent command, a plugin install path. So the
constructor shows every terminal-driving character (the unsafe categories of `core.terminal`) of
the message and of every string of the details as a visible escape, once, here, for every error
that is built from any of those. A backslash is left alone: text that went through `printable`
already carries its doubled backslashes, and doubling them again would change what the tests and
the reader see. The one cost: a real escape character and the four characters of its visible form
(a backslash, `x`, `1`, `b`) read alike in the output, so two keys of the details that differ only
in that way collapse into one. That is only a loss of precision for a human reader; neither form
drives a terminal.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import ClassVar, Final

from yakiire.core.errors import YakiireError
from yakiire.core.terminal import printable
from yakiire.install import exitmap


def scrub_text(text: str) -> str:
    """`text` with each character that could drive a terminal shown as a visible escape.

    It is `printable` without the doubling of a backslash, so it is safe to apply to text that
    `printable` has already escaped: that text holds no such character and comes back unchanged.
    """
    if text.isprintable():
        return text
    return "\\".join(printable(part) for part in text.split("\\"))


def scrub_value(value: object) -> object:
    """`value` with `scrub_text` applied to every string in it: keys, items and nested values.

    Mappings, lists, tuples, sets and frozensets are rebuilt, never changed in place; every other
    object (a number, a boolean, None) is returned as it is.
    """
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, Mapping):
        return {scrub_value(key): scrub_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [scrub_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(scrub_value(item) for item in value)
    if isinstance(value, frozenset):
        return frozenset(scrub_value(item) for item in value)
    if isinstance(value, set):
        return {scrub_value(item) for item in value}
    return value


def _scrub_details(details: Mapping[str, object] | None) -> dict[str, object]:
    return {scrub_text(key): scrub_value(item) for key, item in (details or {}).items()}


class InstallError(YakiireError):
    """Base of every installer error; the code names the failure, details carry the facts."""

    exit_code: ClassVar[int] = exitmap.EXIT_FAILURE

    def __init__(
        self, code: str, message: str, details: Mapping[str, object] | None = None
    ) -> None:
        status = exitmap.exit_status(code)
        if status != self.exit_code:
            raise ValueError(
                f"{code} exits with status {status}, not {self.exit_code}: use install_error()"
            )
        shown = scrub_text(message)
        super().__init__(f"{code}: {shown}")
        self.code: Final = code
        self.message: Final = shown
        self.details: Final[Mapping[str, object]] = MappingProxyType(_scrub_details(details))


class InstallFailure(InstallError):
    """Exit status 1: the command failed."""

    exit_code: ClassVar[int] = exitmap.EXIT_FAILURE


class InstallUsageError(InstallError):
    """Exit status 2: a usage error or an invalid configuration."""

    exit_code: ClassVar[int] = exitmap.EXIT_USAGE


class InstallPolicyRefusal(InstallError):
    """Exit status 3: a policy, strict or security refusal."""

    exit_code: ClassVar[int] = exitmap.EXIT_POLICY


class InstallPartialFailure(InstallError):
    """Exit status 4: partial (some agents failed, or the gateway was unreachable)."""

    exit_code: ClassVar[int] = exitmap.EXIT_PARTIAL


class InstallDriftError(InstallError):
    """Exit status 5: drift or a frozen mismatch."""

    exit_code: ClassVar[int] = exitmap.EXIT_DRIFT


STATUS_CLASSES: Final[Mapping[int, type[InstallError]]] = MappingProxyType(
    {
        exitmap.EXIT_FAILURE: InstallFailure,
        exitmap.EXIT_USAGE: InstallUsageError,
        exitmap.EXIT_POLICY: InstallPolicyRefusal,
        exitmap.EXIT_PARTIAL: InstallPartialFailure,
        exitmap.EXIT_DRIFT: InstallDriftError,
    }
)


def install_error(
    code: str, message: str, details: Mapping[str, object] | None = None
) -> InstallError:
    """The error of `code`, as an instance of the class that carries its exit status."""
    return STATUS_CLASSES[exitmap.exit_status(code)](code, message, details)

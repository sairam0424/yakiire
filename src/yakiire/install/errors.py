"""Typed installer errors (spec 4.4): `InstallError(code, message, details)` and its exit classes.

`cli.main()` reads the class variable `exit_code` of a `YakiireError` (src/yakiire/cli.py), and a
strict type checker rejects an instance override, so the exit status is carried by five
subclasses, one per exit class. `install_error()` picks the class from the one pinned table in
`exitmap`; building a class by hand with a code of another status is refused (ValueError).
`str(error)` is `CODE: message`, which `main()` prints as the one `error:` line.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import ClassVar, Final

from yakiire.core.errors import YakiireError
from yakiire.install import exitmap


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
        super().__init__(f"{code}: {message}")
        self.code: Final = code
        self.message: Final = message
        self.details: Final[Mapping[str, object]] = MappingProxyType(dict(details or {}))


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

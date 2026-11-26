"""Typed errors shared by every module.

Exit codes follow D-X-5: 2 is the universal usage or configuration error everywhere. The base
class defaults to 1 ("the command failed"); modules refine it where their section says so.
"""

from typing import ClassVar


class YakiireError(Exception):
    """Base class for every error this package raises on purpose."""

    exit_code: ClassVar[int] = 1


class ConfigError(YakiireError):
    """The environment or a configuration value is unusable."""

    exit_code: ClassVar[int] = 2

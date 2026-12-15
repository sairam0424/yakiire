"""Injected roots: every installer path is derived from a `Roots`, so tests use temp dirs.

`default_roots()` is the ONE function of this package that reads the real home. Everything else
receives a `Roots`. Scope keys and containment checks go through `os.path.realpath`, so a root
reached through a symlinked parent (macOS `/var` -> `/private/var`) gives the same answers.
"""

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from yakiire.core.errors import ConfigError

Scope = Literal["user", "project"]
SCOPE_KEY_LENGTH: Final = 12


def real(path: Path | str) -> Path:
    """The path with every symlink resolved (a missing tail is kept as written)."""
    return Path(os.path.realpath(path))


def scope_key(scope_root: Path) -> str:
    """`sha256(realpath(scope_root))[:12]`: the stable, privacy-light identity of a scope root."""
    digest = hashlib.sha256(os.fsencode(real(scope_root))).hexdigest()
    return digest[:SCOPE_KEY_LENGTH]


def is_within(root: Path, path: Path) -> bool:
    """True when `path`, after resolving symlinks and `..`, is `root` or lies below it."""
    return real(path).is_relative_to(real(root))


@dataclass(frozen=True, slots=True)
class Roots:
    """The user home and the project root (None outside a project), both absolute."""

    home: Path
    project: Path | None = None

    def __post_init__(self) -> None:
        if not self.home.is_absolute():
            raise ConfigError(f"Roots.home must be an absolute path, got {str(self.home)!r}")
        if self.project is not None and not self.project.is_absolute():
            raise ConfigError(f"Roots.project must be an absolute path, got {str(self.project)!r}")

    def scope_root(self, scope: Scope) -> Path:
        """`user` is the home; `project` is the project root and needs one."""
        if scope == "user":
            return self.home
        if self.project is None:
            raise ConfigError("project scope needs a project root and none was found")
        return self.project


def default_roots(project: Path | None = None) -> Roots:
    """The roots of a real run: the one place of the installer that reads the real home."""
    return Roots(home=Path.home(), project=project)

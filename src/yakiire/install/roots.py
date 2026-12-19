"""Injected roots: every installer path is derived from a `Roots`, so tests use temp dirs.

`default_roots()` is the ONE function of this package that reads the real home. Everything else
receives a `Roots`. Scope keys and containment checks go through `os.path.realpath`, so a root
reached through a symlinked parent (macOS `/var` -> `/private/var`) gives the same answers.
"""

import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from yakiire.core.config import home_dir
from yakiire.core.errors import ConfigError

Scope = Literal["user", "project"]
SCOPE_KEY_LENGTH: Final = 12
# The variables that move an agent config dir; `default_roots` is the one reader of them.
AGENT_DIR_VARIABLES: Final = (
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_CLI_HOME",
    "CURSOR_CONFIG_DIR",
    "XDG_CONFIG_HOME",
)
AGENT_DIR_DEFAULTS: Final = {
    "CLAUDE_CONFIG_DIR": ".claude",
    "CODEX_HOME": ".codex",
    "GEMINI_CLI_HOME": ".gemini",
    "CURSOR_CONFIG_DIR": ".cursor",
    "XDG_CONFIG_HOME": ".config",
}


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
    """Every real-process input of an install run, injected: the home, the project root (None
    outside a project), the state dir, the cwd, the temp dir and the agent config dirs.

    Only `default_roots` fills the optional fields; library code reads them from here and never
    from the process, so a test that builds a `Roots` by hand sees nothing else.
    """

    home: Path
    project: Path | None = None
    state_home: Path | None = None
    cwd: Path | None = None
    tmp: Path | None = None
    agent_dirs: tuple[tuple[str, Path], ...] = ()

    def __post_init__(self) -> None:
        if not self.home.is_absolute():
            raise ConfigError(f"Roots.home must be an absolute path, got {str(self.home)!r}")
        if self.project is not None and not self.project.is_absolute():
            raise ConfigError(f"Roots.project must be an absolute path, got {str(self.project)!r}")
        optional = (("state_home", self.state_home), ("cwd", self.cwd), ("tmp", self.tmp))
        for field_name, value in optional:
            if value is not None and not value.is_absolute():
                raise ConfigError(
                    f"Roots.{field_name} must be an absolute path, got {str(value)!r}"
                )
        for variable, directory in self.agent_dirs:
            if not directory.is_absolute():
                raise ConfigError(f"{variable} must be an absolute path, got {str(directory)!r}")

    def agent_dir(self, variable: str) -> Path | None:
        """The config dir an agent variable stands for (None when it was not injected)."""
        return next((path for name, path in self.agent_dirs if name == variable), None)

    def scope_root(self, scope: Scope) -> Path:
        """`user` is the home; `project` is the project root and needs one."""
        if scope == "user":
            return self.home
        if self.project is None:
            raise ConfigError("project scope needs a project root and none was found")
        return self.project


def default_roots(project: Path | None = None) -> Roots:
    """The roots of a real run: the one place of the installer that reads the real process state
    (home, cwd, temp dir, `YAKIIRE_HOME` and the agent config variables)."""
    home = Path.home()
    agent_dirs = tuple(
        (name, Path(value) if value else home / AGENT_DIR_DEFAULTS[name])
        for name in AGENT_DIR_VARIABLES
        for value in (os.environ.get(name),)
    )
    return Roots(
        home=home,
        project=project,
        state_home=home_dir(),
        cwd=Path.cwd(),
        tmp=Path(tempfile.gettempdir()),
        agent_dirs=agent_dirs,
    )

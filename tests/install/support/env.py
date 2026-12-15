"""The temp-root harness: every installer test runs in a world built from `tmp_path`.

`apply_world` points HOME, the XDG dirs and every agent config dir into the temp tree, resets
PATH to a tmp bin of stubs plus the system dirs git needs, and silences git's global config.
`verify_world` then ASSERTS that the home and every config dir resolve inside the tree, so a
variable that is missing or wrong fails the test instead of letting it touch the real home.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

ISOLATED_VARIABLES: Final = (
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "YAKIIRE_HOME",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_CLI_HOME",
    "CURSOR_CONFIG_DIR",
)
GIT_VARIABLES: Final = ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT")
SYSTEM_PATH_DIRS: Final = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")


@dataclass(frozen=True, slots=True)
class TempWorld:
    """The temp tree of one test and the environment that points into it."""

    root: Path
    home: Path
    yakiire_home: Path
    bin_dir: Path
    gitconfig: Path
    env: Mapping[str, str]


def build_world(base: Path) -> TempWorld:
    """Create the tree under `base` (resolved first: macOS /var is a link to /private/var)."""
    root = base.resolve() / "world"
    home = root / "home"
    yakiire_home = root / "yakiire-home"
    bin_dir = root / "bin"
    gitconfig = root / "gitconfig"
    directories = {
        "XDG_CONFIG_HOME": home / ".config",
        "XDG_DATA_HOME": home / ".local" / "share",
        "XDG_STATE_HOME": home / ".local" / "state",
        "XDG_CACHE_HOME": home / ".cache",
        "CLAUDE_CONFIG_DIR": home / ".claude",
        "CODEX_HOME": home / ".codex",
        "GEMINI_CLI_HOME": home / "gemini-home",
        "CURSOR_CONFIG_DIR": home / ".cursor",
    }
    for directory in (home, yakiire_home, bin_dir, *directories.values()):
        directory.mkdir(parents=True, exist_ok=True)
    gitconfig.write_text("")
    env = {name: str(path) for name, path in directories.items()}
    env["HOME"] = str(home)
    env["YAKIIRE_HOME"] = str(yakiire_home)
    env["PATH"] = os.pathsep.join((str(bin_dir), *SYSTEM_PATH_DIRS))
    env["GIT_CONFIG_GLOBAL"] = str(gitconfig)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return TempWorld(root, home, yakiire_home, bin_dir, gitconfig, env)


def apply_world(monkeypatch: pytest.MonkeyPatch, world: TempWorld) -> None:
    """Set every variable of the world for the current test (undone by the monkeypatch)."""
    for name, value in world.env.items():
        monkeypatch.setenv(name, value)


def assert_inside(path: str | Path, root: Path) -> None:
    """Fail unless `path`, with symlinks resolved, is `root` or lies below it."""
    resolved = Path(os.path.realpath(path))
    if not resolved.is_relative_to(root):
        raise AssertionError(f"{path} resolves to {resolved}, outside the temp tree {root}")


def verify_world(world: TempWorld) -> None:
    """Assert that the process now sees only the temp tree (run after `apply_world`)."""
    assert_inside(Path.home(), world.root)
    assert_inside(os.path.expanduser("~"), world.root)
    for name in ISOLATED_VARIABLES:
        value = os.environ.get(name)
        if not value:
            raise AssertionError(f"{name} is not set: the test would see the real value")
        assert_inside(value, world.root)
    first_path_entry = os.environ.get("PATH", "").split(os.pathsep)[0]
    if first_path_entry != str(world.bin_dir):
        raise AssertionError(f"PATH starts with {first_path_entry!r}, not the tmp bin")
    assert_inside(os.environ.get("GIT_CONFIG_GLOBAL", "/nonexistent"), world.root)
    for name, expected in (("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_TERMINAL_PROMPT", "0")):
        if os.environ.get(name) != expected:
            raise AssertionError(f"{name} must be {expected!r}")

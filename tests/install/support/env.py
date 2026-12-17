"""The temp-root harness: every installer test runs in a world built from `tmp_path`.

`apply_world` points HOME, the XDG dirs and every agent config dir into the temp tree, resets
PATH to a tmp bin of stubs plus the system dirs git needs, and silences git's global config.
`verify_world` then ASSERTS that the home and every config dir resolve inside the tree, so a
variable that is missing or wrong fails the test instead of letting it touch the real home.
"""

import os
import tempfile
from collections.abc import Collection, Mapping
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
# Ambient variables the world removes unless it sets them itself (LENS-7): they redirect git,
# switch yakiire features, carry agent state or hold credentials.
SCRUBBED_PREFIXES: Final = (
    "GIT_",
    "YAKIIRE_",
    "CLAUDE",
    "CODEX",
    "OPENCODE",
    "GEMINI",
    "CURSOR",
    "SSH_",
)
SCRUBBED_FRAGMENTS: Final = ("TOKEN", "KEY")
PINNED_VARIABLES: Final = (("GIT_ALLOW_PROTOCOL", "file"), ("GIT_SSH_COMMAND", "false"))


@dataclass(frozen=True, slots=True)
class TempWorld:
    """The temp tree of one test and the environment that points into it."""

    root: Path
    home: Path
    yakiire_home: Path
    bin_dir: Path
    gitconfig: Path
    env: Mapping[str, str]
    cwd: Path
    tmp: Path


def build_world(base: Path) -> TempWorld:
    """Create the tree under `base` (resolved first: macOS /var is a link to /private/var)."""
    root = base.resolve() / "world"
    home = root / "home"
    yakiire_home = root / "yakiire-home"
    bin_dir = root / "bin"
    gitconfig = root / "gitconfig"
    cwd = root / "cwd"
    tmp = root / "tmp"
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
    for directory in (home, yakiire_home, bin_dir, cwd, tmp, *directories.values()):
        directory.mkdir(parents=True, exist_ok=True)
    gitconfig.write_text("")
    env = {name: str(path) for name, path in directories.items()}
    env["HOME"] = str(home)
    env["YAKIIRE_HOME"] = str(yakiire_home)
    env["PATH"] = os.pathsep.join((str(bin_dir), *SYSTEM_PATH_DIRS))
    env["GIT_CONFIG_GLOBAL"] = str(gitconfig)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["TMPDIR"] = str(tmp)
    env.update(PINNED_VARIABLES)
    return TempWorld(root, home, yakiire_home, bin_dir, gitconfig, env, cwd, tmp)


def is_ambient(name: str) -> bool:
    """A variable the world must not leak: git redirects, yakiire flags, agent state, secrets."""
    upper = name.upper()
    return upper.startswith(SCRUBBED_PREFIXES) or any(part in upper for part in SCRUBBED_FRAGMENTS)


def ambient_names(environ: Mapping[str, str], harness: Collection[str]) -> list[str]:
    """The ambient variables present that the harness does not set itself (names, never values)."""
    return sorted(name for name in environ if name not in harness and is_ambient(name))


def apply_world(monkeypatch: pytest.MonkeyPatch, world: TempWorld) -> None:
    """Clear the ambient variables, set every variable of the world, and move into the world."""
    for name in ambient_names(os.environ, world.env):
        monkeypatch.delenv(name)
    for name, value in world.env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(tempfile, "tempdir", None)  # gettempdir() caches: read TMPDIR again
    monkeypatch.chdir(world.cwd)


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
    leftover = ambient_names(os.environ, world.env)
    if leftover:
        raise AssertionError(f"ambient variables are present (names only): {leftover}")
    for name, expected in PINNED_VARIABLES:
        if os.environ.get(name) != expected:
            raise AssertionError(f"{name} must be {expected!r}")
    tmpdir = os.environ.get("TMPDIR", "/nonexistent")
    if not Path(os.path.realpath(tmpdir)).is_relative_to(world.root):
        raise AssertionError(f"TMPDIR is {tmpdir!r}, outside the temp tree")
    if not Path(os.path.realpath(Path.cwd())).is_relative_to(world.root):
        raise AssertionError(f"the cwd {Path.cwd()} is outside the temp tree")

"""The shared parts of the persona tests: a user file, a marketplace copy and the CLI dependencies.

`persona_deps` builds `InstallCliDeps` over the temp world with doubles that start nothing: the
roots point the state folder at `world.yakiire_home`, the marketplace copy is a folder the test
fills, and the spawn is a `RecordingSpawn` (a persona command must never use it).
`tree_digest` is the content, link target or folder marker of everything under a root, so a test
can say that a command wrote nothing but one file.
"""

import hashlib
import os
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Final

from tests.install.support.cli_world import RecordingSpawn
from tests.install.support.env import TempWorld
from yakiire.install.cli_deps import InstallCliDeps, default_deps
from yakiire.install.roots import Roots

USER_FILE_NAME: Final = "user.yaml"
SEED_TEXT: Final = (
    "# my own settings\n"
    "version: 1\n"
    "agents:\n"
    "  - codex\n"
    "x-owner: team-a\n"
    "personas:\n"
    "  - engineer\n"
    "  - reviewer\n"
    "sync:\n"
    "  interval_minutes: 60\n"
)


def user_file(world: TempWorld) -> Path:
    return world.yakiire_home / USER_FILE_NAME


def write_user(world: TempWorld, text: str) -> Path:
    path = user_file(world)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def tree_digest(root: Path) -> Mapping[str, str]:
    """What is under `root`: a file by content, a link by target, a folder by a marker."""
    found: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        key = str(path.relative_to(root))
        if path.is_symlink():
            found[key] = f"link:{os.readlink(path)}"
        elif path.is_dir():
            found[key] = "dir"
        else:
            found[key] = hashlib.sha256(path.read_bytes()).hexdigest()
    return found


def write_marketplace_persona(marketplace: Path, name: str, text: str) -> Path:
    path = marketplace / "config" / "personas" / f"{name}.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def persona_deps(
    world: TempWorld,
    *,
    marketplace: Path | None = None,
    environ: Mapping[str, str] | None = None,
    spawn: RecordingSpawn | None = None,
) -> InstallCliDeps:
    """Dependencies whose state folder is the temp `yakiire_home` and whose spawn is recorded."""
    roots = Roots(home=world.home, state_home=world.yakiire_home, cwd=world.cwd)
    env = MappingProxyType(dict(environ or {}))
    return replace(
        default_deps(),
        roots_for=lambda home, cwd: roots,
        environ=lambda: env,
        marketplace_dir_for=lambda _roots: marketplace,
        spawn=spawn if spawn is not None else RecordingSpawn(),
    )

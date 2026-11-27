"""Which skills Claude Code has available right now: the other half of "never used".

A skill that is installed but switched off is not unused, it is off. So "available" follows what
Claude Code itself loads (measured on a real config, 2026-11-27: 264 folders of your own skills,
155 of them switched off, and 63 plugins of which 32 are disabled):

* your own skills: `<config>/skills/<name>/SKILL.md` (a symlinked folder counts); the folder name
  is the identity (a skill's display `name:` in its frontmatter can differ and is not used);
* plugin skills: each installed plugin in `<config>/plugins/installed_plugins.json` has an
  `installPath` with a `skills/` folder; its skills are named `plugin:skill`;
* project skills: any extra directory the caller passes, read the same way;
* `settings.json` is read for exactly two keys, `skillOverrides` (a skill whose value is "off" is
  not available) and `enabledPlugins` (a plugin whose value is false is not). Nothing else in that
  file is kept, and no error message quotes it.

Everything is read, never written. What cannot be read is counted, not guessed.
"""

import json
import os
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from yakiire.telemetry import privacy

YOURS = "yours"
PROJECT = "project"
_OFF = "off"
MAX_CONFIG_BYTES = 8 * 1024 * 1024  # real settings and registry files are a few KB


@dataclass(frozen=True, slots=True)
class Skill:
    name: str  # what the model or the user types: a folder name, or `plugin:skill`
    origin: str  # YOURS, PROJECT, or the plugin name


@dataclass(frozen=True, slots=True)
class Inventory:
    available: tuple[Skill, ...]
    switched_off: int  # skills on disk that `skillOverrides` turns off
    disabled_plugin_skills: int  # skills of plugins that `enabledPlugins` turns off
    unreadable: int  # folders, registry entries or names that could not be used
    # False: nothing could be switched off, so every skill shows as available
    settings_readable: bool
    empty_project_dirs: tuple[str, ...] = ()  # directories passed in that held no skill folder


def default_config_dir(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    configured = env.get("CLAUDE_CONFIG_DIR")
    return Path(configured).expanduser() if configured else Path.home() / ".claude"


def read_inventory(config_dir: Path, project_dirs: Sequence[Path] = ()) -> Inventory:
    """The skills available under `config_dir`, plus any `project_dirs` of skill folders."""
    off, enabled, settings_readable = _read_settings(config_dir / "settings.json")
    unreadable = 0
    candidates: list[Skill] = []

    own, bad = _skills_in(config_dir / "skills", YOURS, "")
    candidates.extend(own)
    unreadable += bad
    empty_project_dirs: list[str] = []
    for directory in project_dirs:
        found, bad = _skills_in(directory, PROJECT, "")
        candidates.extend(found)
        unreadable += bad
        if not found:
            empty_project_dirs.append(str(directory))

    plugin_skills, bad = _plugin_skills(config_dir)
    unreadable += bad
    disabled = 0
    for key, found in plugin_skills:
        if enabled.get(key, True):  # installed and not turned off: available
            candidates.extend(found)
        else:
            disabled += len(found)

    available: list[Skill] = []
    seen: set[str] = set()
    switched_off = 0
    for skill in candidates:
        if skill.name in seen:
            continue
        seen.add(skill.name)
        if skill.name in off:
            switched_off += 1
        else:
            available.append(skill)
    return Inventory(
        tuple(available),
        switched_off,
        disabled,
        unreadable,
        settings_readable,
        tuple(empty_project_dirs),
    )


def _read_config_file(path: Path) -> bytes:
    """The bytes of a small config file, read through ONE descriptor.

    A named pipe would block the command forever and a huge file would fill memory, so the
    descriptor is opened without blocking, checked to be a regular file, and read up to a cap. A
    symlink is followed on purpose: dotfile managers link settings.json into place.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError(f"not a regular file: {path.name}")
        data = handle.read(MAX_CONFIG_BYTES + 1)
    if len(data) > MAX_CONFIG_BYTES:
        raise OSError(f"{path.name} is over {MAX_CONFIG_BYTES} bytes")
    return data


def _read_settings(path: Path) -> tuple[frozenset[str], dict[str, bool], bool]:
    """(skills switched off, plugin -> enabled, readable). Only these two keys are taken."""
    try:
        data = json.loads(_read_config_file(path))
    except FileNotFoundError:
        return frozenset(), {}, True  # no settings file: nothing is switched off
    except (OSError, ValueError, RecursionError):
        return frozenset(), {}, False
    if not isinstance(data, dict):
        return frozenset(), {}, False
    overrides = data.get("skillOverrides")
    off = (
        frozenset(k for k, v in overrides.items() if isinstance(k, str) and v == _OFF)
        if isinstance(overrides, dict)
        else frozenset()
    )
    flags = data.get("enabledPlugins")
    enabled = (
        {k: v for k, v in flags.items() if isinstance(k, str) and isinstance(v, bool)}
        if isinstance(flags, dict)
        else {}
    )
    return off, enabled, True


def _skills_in(directory: Path, origin: str, prefix: str) -> tuple[list[Skill], int]:
    """Skill folders (with a SKILL.md) under `directory`, and how many could not be used."""
    try:
        with os.scandir(directory) as listing:
            entries = sorted(listing, key=lambda entry: entry.name)
    except (FileNotFoundError, NotADirectoryError):
        return [], 0
    except (OSError, ValueError):  # ValueError: a NUL byte or a lone surrogate in the path
        return [], 1
    found: list[Skill] = []
    unusable = 0
    for entry in entries:
        try:
            is_skill = entry.is_dir() and os.path.isfile(os.path.join(entry.path, "SKILL.md"))
        except OSError:
            is_skill = False
        if not is_skill:
            continue
        if privacy.is_valid_name(entry.name):
            found.append(Skill(prefix + entry.name, origin))
        else:
            unusable += 1  # a folder name that cannot be a skill name can never be matched
    return found, unusable


def _plugin_skills(config_dir: Path) -> tuple[list[tuple[str, list[Skill]]], int]:
    """For each installed plugin: its registry key and its skills, named `plugin:skill`."""
    path = config_dir / "plugins" / "installed_plugins.json"
    try:
        data = json.loads(_read_config_file(path))
    except FileNotFoundError:
        return [], 0
    except (OSError, ValueError, RecursionError):
        return [], 1
    plugins = data.get("plugins") if isinstance(data, dict) else None
    if not isinstance(plugins, dict):
        return [], 1
    result: list[tuple[str, list[Skill]]] = []
    unreadable = 0
    for key, entries in plugins.items():
        # One plugin can be installed more than once (per scope, per version): read them all.
        items = entries if isinstance(entries, list) else []
        installs = list(
            dict.fromkeys(
                item["installPath"]
                for item in items
                if isinstance(item, dict)
                and isinstance(item.get("installPath"), str)
                and item["installPath"]
            )
        )
        plugin = key.partition("@")[0] if isinstance(key, str) else ""
        if not (installs and privacy.is_valid_name(plugin)):
            unreadable += 1
            continue
        merged: dict[str, Skill] = {}
        present = flagged = 0
        for install in installs:
            present += _is_directory(install)
            found, bad = _skills_in(Path(install) / "skills", plugin, plugin + ":")
            flagged += bad
            for skill in found:
                merged.setdefault(skill.name, skill)
        unreadable += flagged
        if not present and not flagged:
            unreadable += 1  # every recorded install directory is gone
        result.append((key, list(merged.values())))
    return result, unreadable


def _is_directory(path: str) -> bool:
    try:
        return os.path.isdir(path)
    except ValueError:  # a NUL byte in the path
        return False

"""`new-area` and `new-plugin`: create-only scaffolding of one area or one plugin (S02 4.2, M3-U15).

`new_area` writes `plugins/domain/<name>/AREA.yaml` and regenerates `.github/CODEOWNERS` from every
`AREA.yaml` under `plugins/domain` (`read_areas`) with `render_codeowners`. The file text is built
from JSON-quoted scalars and read back with `area.parse_area` before anything is written, so the
name (kebab case, 1-40 characters), the reviewers (owner tokens, one team or two users, no owner
twice) and the title are judged by the reader CI uses. An area that exists in any form is refused.
Every text is rendered and every target judged before the first write.

`new_plugin` writes a plugin that passes MK-001..MK-006 and the S01 lint at the domain tier:
`.claude-plugin/plugin.json` with the MK-004 keys only (`name`, `version` 0.1.0, `description`,
`author.name`, `license`), a `README.md` with a `## Rollback` section and `skills/<skill>/SKILL.md`
(the skill defaults to the plugin name). Exactly one of `area` and `tier` is given. A domain plugin
needs its area folder with a readable `AREA.yaml`; a core or always-on plugin needs its name in
`direct_add_allowlist` of that tier (D-S02-20) and the refusal names the rule, never the plugin.
The name must be in no tier and not in `retired.yaml` (MK-005, ignoring case). CODEOWNERS is not
touched: the tier lines belong to the platform already.

Writes are create-only (`scaffold_io`), but the generated CODEOWNERS (`replace_generated`). A write
that fails after others succeeded names the files left in place; no git command is run.

PROPOSALS (spec silent): the default title is the name with each hyphen part capitalised; the
description is fixed text built from the name; a license is one SPDX-shaped id or `LicenseRef-*`
(stricter than MK-004); a `retired.yaml` that cannot be read refuses `new_plugin`; a folder under
`plugins/domain` that is not a readable area refuses `read_areas`, so CODEOWNERS loses no line.

The module is pure: standard library and `yakiire.market` only; no process, network or clock.
"""

import json
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.market.area import (
    AREA_FILE,
    AREA_SCHEMA,
    MAX_TEXT_BYTES,
    RETIRED_FILE,
    AreaSpec,
    parse_area,
    parse_retired,
)
from yakiire.market.checks.manifest import MAX_AUTHOR_NAME_CHARS, RESERVED_NAMES, RESERVED_PREFIXES
from yakiire.market.codeowners import CODEOWNERS_PATH, render_codeowners
from yakiire.market.config_model import MarketConfig, tier_settings
from yakiire.market.errors import ConfigError
from yakiire.market.layout import AREA_NAME_MAX, MK_KEBAB, PLUGIN_NAME_MAX
from yakiire.market.manifest_file import MANIFEST_DIR, MANIFEST_FILE
from yakiire.market.models import Tier
from yakiire.market.safe_io import REASON_MISSING, UnsafeFile, read_regular_file
from yakiire.market.scaffold_io import check_free, create_only, replace_generated
from yakiire.market.workflows import ScaffoldError

__all__ = ["INITIAL_VERSION", "ScaffoldResult", "new_area", "new_plugin", "read_areas"]

INITIAL_VERSION: Final = "0.1.0"
PLUGINS_DIR: Final = "plugins"
DOMAIN_DIR: Final = "domain"
README_NAME: Final = "README.md"
SKILL_FILE: Final = "SKILL.md"
SKILLS_DIR: Final = "skills"
GITHUB_DIR: Final = ".github"
LEFT_IN_PLACE: Final = "already written and left in place"

_MK_LICENSE_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,63}\+?")
_TIER_DIRS: Final = {Tier.CORE: "core", Tier.ALWAYS_ON: "always-on"}

_README_TEXT: Final = """# {name}

{description}

## Rollback

To roll back, revert the change that brought in the new version of this plugin and release again.
A published version is never edited.
"""

_SKILL_TEXT: Final = """---
name: {skill}
description: Runs the {skill} task. Use when the user asks for {skill}.
---
# Run the {skill} task

1. Run `ls` to list the files of the task. Check that it prints at least one file.
2. Run `cat README.md` to read the notes of the task. Confirm that the notes name the goal.
3. Run `git status --short` to see what changed. Verify that only the expected files appear.

## Error recovery

| Failure | Fix |
| --- | --- |
| The listing is empty | Change to the folder of the task and run the command again |
| A file is missing | Restore it from git and run the command again |
"""


@dataclass(frozen=True, slots=True)
class ScaffoldResult:
    """The files that were created or regenerated, relative to the root, in the order written."""

    written: tuple[str, ...]


# --- small helpers ----------------------------------------------------------------------------


def _scalar(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def _encoded(text: str) -> bytes:
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ScaffoldError("a scaffold text is not valid UTF-8") from exc


def _left(written: Sequence[str], exc: ScaffoldError) -> ScaffoldError:
    return ScaffoldError(f"{exc}; {LEFT_IN_PLACE}: {', '.join(written)}")


def _kebab(value: object, limit: int, what: str) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= limit or not MK_KEBAB.fullmatch(value):
        raise ScaffoldError(f"the {what} must be kebab-case with 1-{limit} characters")
    return value


def _entry_names(folder: Path) -> tuple[str, ...]:
    """The names inside `folder`, every kind of entry; a missing folder holds none."""
    try:
        with os.scandir(folder) as entries:
            return tuple(sorted(entry.name for entry in entries))
    except (FileNotFoundError, NotADirectoryError):
        return ()
    except OSError as exc:
        raise ScaffoldError("a folder of the marketplace cannot be listed") from exc


def _area_folders(root: Path) -> tuple[str, ...]:
    domain = root / PLUGINS_DIR / DOMAIN_DIR
    try:
        is_folder = stat.S_ISDIR(os.lstat(domain).st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return ()
    except OSError as exc:
        raise ScaffoldError("plugins/domain cannot be listed") from exc
    if not is_folder:
        return ()
    try:
        with os.scandir(domain) as entries:
            return tuple(sorted(e.name for e in entries if e.is_dir(follow_symlinks=False)))
    except OSError as exc:
        raise ScaffoldError("plugins/domain cannot be listed") from exc


# --- areas ------------------------------------------------------------------------------------


def _read_area(root: Path, name: str) -> AreaSpec:
    _kebab(name, AREA_NAME_MAX, "name of a folder under plugins/domain")
    path = root / PLUGINS_DIR / DOMAIN_DIR / name / AREA_FILE
    try:
        text = read_regular_file(path, max_bytes=MAX_TEXT_BYTES).decode("utf-8")
        return parse_area(text, directory_name=name)
    except UnsafeFile as exc:
        raise ScaffoldError(f"area {name}: {AREA_FILE} cannot be read as a regular file") from exc
    except UnicodeDecodeError as exc:
        raise ScaffoldError(f"area {name}: {AREA_FILE} is not UTF-8 text") from exc
    except ConfigError as exc:
        raise ScaffoldError(f"area {name}: {exc}") from exc


def read_areas(root: Path) -> tuple[AreaSpec, ...]:
    """Every area of `plugins/domain`, sorted by name; one that cannot be read refuses the call."""
    return tuple(_read_area(root, name) for name in _area_folders(root))


def _title_of(name: str, title: str | None) -> str:
    if title is not None:
        return title
    return " ".join(part.capitalize() for part in name.split("-"))


def _area_text(name: str, title: str, reviewers: Sequence[str]) -> str:
    lines = [
        f"schema: {AREA_SCHEMA}",
        f"name: {_scalar(name)}",
        f"title: {_scalar(title)}",
        "reviewers:",
        *(f"  - {_scalar(token)}" for token in reviewers),
    ]
    return "\n".join(lines) + "\n"


def _checked_area(name: str, reviewers: Sequence[str], title: str | None) -> tuple[AreaSpec, str]:
    """The area that was asked for and its file text, proven to read back as the same value."""
    owners = tuple(reviewers) if not isinstance(reviewers, str) else ()
    wanted_title = _title_of(name, title)
    if not owners or not all(isinstance(token, str) for token in owners):
        raise ScaffoldError("the reviewers must be a list of owner tokens")
    if not isinstance(wanted_title, str) or not wanted_title.isprintable():
        raise ScaffoldError("the title must be printable text")
    wanted = AreaSpec(name=name, title=wanted_title, reviewers=owners, description=None)
    text = _area_text(name, wanted_title, owners)
    try:
        read_back = parse_area(text, directory_name=name)
    except ConfigError as exc:
        raise ScaffoldError(f"the area is refused ({exc})") from exc
    if read_back != wanted:
        raise ScaffoldError("the area does not survive a round trip through the file")
    return wanted, text


def _require_regenerable(root: Path) -> None:
    """The generated CODEOWNERS may be replaced: it is missing or a regular file behind no link."""
    for rel, want_folder in ((GITHUB_DIR, True), (CODEOWNERS_PATH, False)):
        try:
            info = os.lstat(root / rel)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ScaffoldError(f"{rel} cannot be inspected") from exc
        kind_ok = stat.S_ISDIR(info.st_mode) if want_folder else stat.S_ISREG(info.st_mode)
        if not kind_ok:
            raise ScaffoldError(f"{rel} is not what the scaffold can replace")


def _codeowners_text(areas: Sequence[AreaSpec], cfg: MarketConfig) -> str:
    try:
        return render_codeowners(areas, cfg)
    except ConfigError as exc:
        raise ScaffoldError(f"CODEOWNERS cannot be generated ({exc})") from exc


def new_area(
    root: Path,
    name: str,
    reviewers: Sequence[str],
    *,
    title: str | None,
    cfg: MarketConfig,
) -> ScaffoldResult:
    """Create `plugins/domain/<name>/AREA.yaml` and regenerate `.github/CODEOWNERS`.

    Raises `ScaffoldError` (exit 2) for a refused name, title or reviewer list, an area that
    exists in any form, an area of the repository that cannot be read, platform owners that
    cannot be rendered and a CODEOWNERS that is not a regular file. All of these are judged before
    the first write.
    """
    spec, text = _checked_area(name, reviewers, title)
    area_dir = f"{PLUGINS_DIR}/{DOMAIN_DIR}/{name}"
    check_free(root, area_dir)
    _require_regenerable(root)
    codeowners = _codeowners_text((*read_areas(root), spec), cfg)
    area_rel = f"{area_dir}/{AREA_FILE}"
    create_only(root, area_rel, _encoded(text))
    try:
        replace_generated(root, CODEOWNERS_PATH, _encoded(codeowners))
    except ScaffoldError as exc:
        raise _left((area_rel,), exc) from exc
    return ScaffoldResult(written=(area_rel, CODEOWNERS_PATH))


# --- plugins ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Place:
    tier: Tier
    area: str | None
    folder: str


def _place(root: Path, name: str, area: str | None, tier: Tier | None, cfg: MarketConfig) -> _Place:
    if (area is None) == (tier is None):
        raise ScaffoldError("give exactly one of the area and the tier")
    if area is not None:
        _read_area(root, _kebab(area, AREA_NAME_MAX, "area name"))
        return _Place(Tier.DOMAIN, area, f"{PLUGINS_DIR}/{DOMAIN_DIR}/{area}/{name}")
    if tier not in _TIER_DIRS:
        raise ScaffoldError("a domain plugin needs an area; the tier must be core or always-on")
    if name not in tier_settings(cfg, tier).direct_add_allowlist:
        raise ScaffoldError(f"tiers.{tier}.direct_add_allowlist does not list the plugin name")
    return _Place(tier, None, f"{PLUGINS_DIR}/{_TIER_DIRS[tier]}/{name}")


def _checked_name(name: str) -> str:
    _kebab(name, PLUGIN_NAME_MAX, "plugin name")
    if name in RESERVED_NAMES or name.startswith(RESERVED_PREFIXES):
        raise ScaffoldError("the plugin name is reserved")
    return name


def _checked_text(value: object, limit: int, what: str) -> str:
    if not isinstance(value, str) or not value.strip() or not 0 < len(value) <= limit:
        raise ScaffoldError(f"the {what} must be text of 1-{limit} characters")
    if not value.isprintable():
        raise ScaffoldError(f"the {what} must be printable text")
    return value


def _checked_license(value: object) -> str:
    if not isinstance(value, str) or _MK_LICENSE_ID.fullmatch(value) is None:
        raise ScaffoldError("the license must be one SPDX id or a LicenseRef-* id")
    return value


def _retired_names(root: Path) -> frozenset[str]:
    try:
        text = read_regular_file(root / RETIRED_FILE, max_bytes=MAX_TEXT_BYTES).decode("utf-8")
        return frozenset(entry.name.casefold() for entry in parse_retired(text))
    except UnsafeFile as exc:
        if exc.reason == REASON_MISSING:
            return frozenset()
        raise ScaffoldError(f"{RETIRED_FILE} cannot be read as a regular file") from exc
    except UnicodeDecodeError as exc:
        raise ScaffoldError(f"{RETIRED_FILE} is not UTF-8 text") from exc
    except ConfigError as exc:
        raise ScaffoldError(f"{RETIRED_FILE} is refused ({exc})") from exc


def _require_new_name(root: Path, name: str) -> None:
    """MK-005: the name is in no tier and not in `retired.yaml`, ignoring case."""
    plugins = root / PLUGINS_DIR
    folders = [plugins / _TIER_DIRS[Tier.ALWAYS_ON], plugins / _TIER_DIRS[Tier.CORE]]
    folders += [plugins / DOMAIN_DIR / area for area in _area_folders(root)]
    taken = {entry.casefold() for folder in folders for entry in _entry_names(folder)}
    if name.casefold() in taken:
        raise ScaffoldError("a plugin with this name already exists in the marketplace (MK-005)")
    if name.casefold() in _retired_names(root):
        raise ScaffoldError("this plugin name was retired and is never reused (MK-005)")


def _manifest_text(name: str, description: str, author: str, license_id: str) -> str:
    manifest = {
        "name": name,
        "version": INITIAL_VERSION,
        "description": description,
        "author": {"name": author},
        "license": license_id,
    }
    return _scalar(manifest) + "\n"


def _plugin_files(
    folder: str, name: str, skill: str, author: str, license_id: str
) -> tuple[tuple[str, bytes], ...]:
    description = f"The {name} plugin."
    manifest = _manifest_text(name, description, author, license_id)
    readme = _README_TEXT.format(name=name, description=description)
    return (
        (f"{folder}/{MANIFEST_DIR}/{MANIFEST_FILE}", _encoded(manifest)),
        (f"{folder}/{README_NAME}", _encoded(readme)),
        (f"{folder}/{SKILLS_DIR}/{skill}/{SKILL_FILE}", _encoded(_SKILL_TEXT.format(skill=skill))),
    )


def new_plugin(
    root: Path,
    name: str,
    *,
    area: str | None,
    tier: Tier | None,
    skill: str | None,
    cfg: MarketConfig,
    author: str = "Platform",
    license_id: str = "Apache-2.0",
) -> ScaffoldResult:
    """Create a plugin of version 0.1.0 with one skill under the area or the tier it is given.

    Raises `ScaffoldError` (exit 2) for a refused name, skill, author or license, both or neither
    of `area` and `tier`, a missing or unreadable area, a core or always-on name that the tier
    does not list in `direct_add_allowlist`, a name that is taken or retired and a target that
    exists. All of these are judged before the first write; the first target found is named.
    """
    checked = _checked_name(name)
    skill_name = _kebab(checked if skill is None else skill, PLUGIN_NAME_MAX, "skill name")
    by = _checked_text(author, MAX_AUTHOR_NAME_CHARS, "author name")
    licensed = _checked_license(license_id)
    place = _place(root, checked, area, tier, cfg)
    _require_new_name(root, checked)
    files = _plugin_files(place.folder, checked, skill_name, by, licensed)
    check_free(root, place.folder)
    for rel, _data in files:
        check_free(root, rel)
    written: list[str] = []
    for rel, data in files:
        try:
            create_only(root, rel, data)
        except ScaffoldError as exc:
            raise (_left(written, exc) if written else exc) from exc
        written.append(rel)
    return ScaffoldResult(written=tuple(written))

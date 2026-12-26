"""Read a marketplace release: `.claude-plugin/marketplace.json`, its plugins and their skills.

`load_catalog` is cheap on purpose: it reads the catalog file and one `plugin.json` per plugin,
lists `skills/*/SKILL.md` (a directory listing, nothing opened) and hashes nothing, so `config
show` and `plugin list --available` stay fast on 4,600 skills. `validate_release` is the heavier
check of the sync step (spec 5.8): no link or special file in a skill, no MCP surface, no name
shipped twice with different bytes.

Only a relative source string starting with `./` is a source; a command, npm, archive, github,
absolute, `~`, URL, backslash or NUL source is refused (`E_MARKETPLACE_INVALID`), a `..`
segment or a link that leaves the release is `E_PATH_ESCAPE`. Every name is checked by pattern
before it is part of a path or an argv. A version is the plugin's own `plugin.json` version,
else the entry's; a local release has no SHA fallback, so no version at all is
`E_MARKETPLACE_INVALID`. The caps below are proposals, labelled as such. The file is read
through `core.safeio` (no link, no pipe, bounded).

Only the plugin folder is gated, so whatever else would reach Claude is refused or read: an MCP
server declared in an entry is the MCP ban, the catalog keys that let a dependency come from
elsewhere or move the sources are refused, and the dependencies of `plugin.json` are planned.
"""

import itertools
import json
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Final

from yakiire.core.folderhash import HashRefused, folder_hash
from yakiire.core.mcpsurfaces import McpScanLimit, error_surfaces, find_mcp_surfaces
from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.core.terminal import printable
from yakiire.install.catalog_model import (
    Catalog,
    CatalogPlugin,
    CatalogSkill,
    PluginDependency,
    SkillHasher,
)
from yakiire.install.errors import InstallError, install_error
from yakiire.install.layer_schema import VERSION_RE, shown_key
from yakiire.install.roots import is_within, real

CATALOG_FILE: Final = ".claude-plugin/marketplace.json"
MANIFEST_FILE: Final = ".claude-plugin/plugin.json"
INDEX_FILE: Final = ".yakiire/index.json"
SKILLS_DIR: Final = "skills"
SKILL_FILE: Final = "SKILL.md"
MAX_CATALOG_BYTES: Final = 8 * 1024 * 1024  # proposal
MAX_PLUGINS: Final = 5_000  # proposal
MAX_ENTRY_BYTES: Final = 256 * 1024  # proposal
MAX_MANIFEST_BYTES: Final = 1024 * 1024
MAX_INDEX_BYTES: Final = 8 * 1024 * 1024
MAX_SKILLS_PER_PLUGIN: Final = 5_000  # proposal
MAX_SKILL_ENTRIES: Final = 10_000  # the ADR file cap, bounding the walk of one skill
MAX_NAME_CHARS: Final = 64
MAX_TEXT_CHARS: Final = 128
MAX_OWNERS: Final = 64
MAX_DEPENDENCIES: Final = 64  # proposal
ITEM_NAME_RE: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
# What a plugin entry may hold; `strict` only as true. Keys starting `x-` are free notes.
ENTRY_KEYS: Final = frozenset(
    {
        "name",
        "source",
        "version",
        "metadata",
        "dependencies",
        "description",
        "author",
        "category",
        "tags",
        "keywords",
        "homepage",
        "license",
        "repository",
        "displayName",
        "defaultEnabled",
        "engines",
        "strict",
        "tier",  # ignored here (the tier is metadata.tier) and declares nothing Claude runs
    }
)
NOTE_KEY_PREFIX: Final = "x-"
_CONTROL_RE: Final = re.compile(r"[\x00-\x1f\x7f]")


class _DuplicateKeyError(ValueError):
    """The same key twice in one JSON object."""


def _invalid(message: str, **details: object) -> InstallError:
    return install_error("E_MARKETPLACE_INVALID", message, details)


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    merged: dict[str, object] = {}
    for key, value in pairs:
        if key in merged:
            raise _DuplicateKeyError(key)
        merged[key] = value
    return merged


def _refuse_constant(name: str) -> object:
    raise ValueError(name)


def _read_json(path: Path, label: str, limit: int) -> object:
    """The JSON value in `path`: bounded, no link, UTF-8, no duplicate key, no NaN."""
    try:
        raw = read_untrusted_bytes(path, max_bytes=limit)
    except UnsafeFile as exc:
        raise _invalid(
            f"{label} cannot be read ({exc.reason})", file=label, reason=exc.reason
        ) from exc
    try:
        return json.loads(
            raw.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_refuse_constant
        )
    except RecursionError as exc:
        raise _invalid(f"{label} is nested too deeply", file=label, reason="too_deep") from exc
    except ValueError as exc:
        kind = type(exc).__name__
        raise _invalid(
            f"{label} is not valid JSON ({kind})", file=label, reason="not_json"
        ) from exc


def _text(value: object, where: str, limit: int) -> str:
    if not isinstance(value, str) or not value or len(value) > limit or _CONTROL_RE.search(value):
        raise _invalid(f"{where} must be short text without control characters", field=where)
    return value


def _optional_text(value: object, where: str, limit: int) -> str | None:
    return None if value is None else _text(value, where, limit)


def _kebab(value: object, where: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) > MAX_NAME_CHARS
        or not ITEM_NAME_RE.fullmatch(value)
    ):
        raise _invalid(f"{where} {shown_key(value)!r} is not a plain lowercase name", field=where)
    return value


def _version(value: object, where: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or VERSION_RE.fullmatch(value) is None:
        raise _invalid(f"{where} is not a plain version text", field=where)
    return value


def _rel(root: Path, path: Path) -> str:
    return PurePosixPath(*path.relative_to(root).parts).as_posix()


def _escape(plugin: str, source: object) -> InstallError:
    return install_error(
        "E_PATH_ESCAPE",
        f"plugin {plugin!r}: source {shown_key(source)!r} leaves the release folder",
        {"plugin": plugin},
    )


def _relative_source(source: object, plugin: str) -> str:
    """The part after `./` of a relative source string; anything else is refused."""
    if not isinstance(source, str) or _CONTROL_RE.search(source) or "\\" in source:
        raise _bad_source(source, plugin)
    if not source.startswith("./"):
        raise _bad_source(source, plugin)
    if ".." in source[2:].split("/"):
        raise _escape(plugin, source)
    return source[2:]


def _bad_source(source: object, plugin: str) -> InstallError:
    return _invalid(
        f"plugin {plugin!r}: source {shown_key(source)!r} is not a relative path starting with ./",
        plugin=plugin,
    )


def _source_folder(root: Path, rel: str, plugin: str, source: object) -> Path:
    target = real(root / rel) if rel else root
    if not is_within(root, target):
        raise _escape(plugin, source)
    if not target.is_dir():
        raise _invalid(
            f"plugin {plugin!r}: source {shown_key(source)!r} is not a folder of the release",
            plugin=plugin,
        )
    return target


def _metadata(value: object, plugin: str) -> tuple[str | None, str | None, tuple[str, ...]]:
    if value is None:
        return None, None, ()
    if not isinstance(value, dict):
        raise _invalid(f"plugin {plugin!r}: metadata must be an object", plugin=plugin)
    where = f"plugin {plugin!r} metadata"
    tier = _optional_text(value.get("tier"), f"{where}.tier", MAX_NAME_CHARS)
    area = _optional_text(value.get("area"), f"{where}.area", MAX_NAME_CHARS)
    listed = value.get("owners")
    if listed is None:
        return tier, area, ()
    if not isinstance(listed, list) or len(listed) > MAX_OWNERS:
        raise _invalid(f"{where}.owners must be a short list of names", plugin=plugin)
    return tier, area, tuple(_text(owner, f"{where}.owners", MAX_TEXT_CHARS) for owner in listed)


def _manifest(folder: Path, plugin: str) -> tuple[str | None, tuple[PluginDependency, ...]]:
    """The version and the dependencies of the plugin's `plugin.json`, none without the file."""
    path = folder / MANIFEST_FILE
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None, ()
    except OSError as exc:
        raise _invalid(f"plugin {plugin!r}: plugin.json cannot be read", plugin=plugin) from exc
    document = _read_json(path, f"plugin {plugin!r} plugin.json", MAX_MANIFEST_BYTES)
    if not isinstance(document, dict):
        raise _invalid(f"plugin {plugin!r}: plugin.json is not an object", plugin=plugin)
    version = _version(document.get("version"), f"plugin {plugin!r} plugin.json version")
    return version, _dependencies(document.get("dependencies"), plugin)


def _check_size(entry: dict[str, object]) -> None:
    try:
        size = len(json.dumps(entry))
    except RecursionError as exc:
        raise _invalid("a plugin entry is nested too deeply", reason="too_deep") from exc
    if size > MAX_ENTRY_BYTES:
        raise _invalid(
            f"a plugin entry is larger than {MAX_ENTRY_BYTES} bytes", reason="entry_too_large"
        )


def _skill(root: Path, plugin: str, item: os.DirEntry[str]) -> CatalogSkill | None:
    if item.is_symlink():
        raise install_error(
            "E_SYMLINK_IN_SKILL",
            f"plugin {plugin!r}: skill folder {shown_key(item.name)!r} is a symbolic link",
            {"plugin": plugin, "skill": shown_key(item.name)},
        )
    if not item.is_dir(follow_symlinks=False):
        return None
    if not os.path.lexists(os.path.join(item.path, SKILL_FILE)):
        return None
    if len(item.name) > MAX_NAME_CHARS or not ITEM_NAME_RE.fullmatch(item.name):
        raise install_error(
            "E_SKILL_INVALID",
            f"plugin {plugin!r}: skill folder {shown_key(item.name)!r} is not a plain name",
            {"plugin": plugin, "skill": shown_key(item.name)},
        )
    path = Path(item.path)
    return CatalogSkill(name=item.name, plugin=plugin, rel_path=_rel(root, path), path=path)


def _skills(root: Path, plugin_dir: Path, plugin: str) -> tuple[CatalogSkill, ...]:
    folder = plugin_dir / SKILLS_DIR
    try:
        info = os.lstat(folder)
    except (FileNotFoundError, NotADirectoryError):
        return ()
    except OSError as exc:
        raise _invalid(
            f"plugin {plugin!r}: the skills folder cannot be read", plugin=plugin
        ) from exc
    if stat.S_ISLNK(info.st_mode):
        raise install_error(
            "E_SYMLINK_IN_SKILL",
            f"plugin {plugin!r}: the skills folder is a symbolic link, which is not followed",
            {"plugin": plugin, "path": SKILLS_DIR},
        )
    if not stat.S_ISDIR(info.st_mode):
        return ()
    try:
        with os.scandir(folder) as listing:
            items = list(itertools.islice(listing, MAX_SKILLS_PER_PLUGIN + 1))
    except OSError as exc:
        raise _invalid(
            f"plugin {plugin!r}: the skills folder cannot be read", plugin=plugin
        ) from exc
    if len(items) > MAX_SKILLS_PER_PLUGIN:
        raise _invalid(f"plugin {plugin!r} has too many skills", plugin=plugin, reason="too_many")
    found = (_skill(root, plugin, item) for item in sorted(items, key=lambda entry: entry.name))
    return tuple(skill for skill in found if skill is not None)


def _dependency(item: object, plugin: str) -> PluginDependency:
    where = f"plugin {plugin!r} dependency"
    if isinstance(item, str):
        name, at, market = item.partition("@")
        return PluginDependency(_kebab(name, where), _kebab(market, where) if at else None)
    if isinstance(item, dict):
        named_market = item.get("marketplace")
        return PluginDependency(
            _kebab(item.get("name"), where),
            None if named_market is None else _kebab(named_market, where),
            _optional_text(item.get("version"), f"{where} version", MAX_TEXT_CHARS),
        )
    raise _invalid(f"{where} is neither a name nor an object", plugin=plugin)


def _dependencies(value: object, plugin: str) -> tuple[PluginDependency, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > MAX_DEPENDENCIES:
        raise _invalid(f"plugin {plugin!r} dependencies is not a short list", plugin=plugin)
    return tuple(_dependency(item, plugin) for item in value)


def _merged_dependencies(
    listed: tuple[PluginDependency, ...], manifest: tuple[PluginDependency, ...], plugin: str
) -> tuple[PluginDependency, ...]:
    """The entry's dependencies as written when `plugin.json` names none, else both: one per
    (name, marketplace), the `plugin.json` version range winning. Claude installs what
    `plugin.json` names by itself, so each one has to be planned and gated."""
    if not manifest:
        return listed
    merged: dict[tuple[str, str | None], PluginDependency] = {}
    for dep in (*listed, *manifest):
        key = (dep.name, dep.marketplace)
        if dep.version_range is not None or key not in merged:
            merged[key] = dep
    if len(merged) > MAX_DEPENDENCIES:
        raise _invalid(f"plugin {plugin!r} dependencies is not a short list", plugin=plugin)
    return tuple(merged.values())


def _refuse_entry_mcp(entry: dict[str, object], plugin: str) -> None:
    """An MCP server declared inline in the entry is the MCP ban, like one in the folder."""
    if "mcpServers" not in entry:
        return
    raise install_error(
        "E_MCP_IN_PLUGIN",
        f"plugin {plugin!r} installs MCP servers (BAN-4 {CATALOG_FILE})",
        {"plugin": plugin, "surfaces": ({"id": "BAN-4", "path": CATALOG_FILE},)},
    )


def _refuse_unlisted_keys(entry: dict[str, object], plugin: str) -> None:
    """Claude applies what an entry declares inline (hooks, commands, language servers) and only
    the plugin folder is scanned and hashed, so an entry holds descriptive keys and nothing else."""
    for key, value in entry.items():
        if key.startswith(NOTE_KEY_PREFIX):
            continue
        if key in ENTRY_KEYS and (key != "strict" or value is True):
            continue
        shown = shown_key(key)
        raise _invalid(
            f"plugin {plugin!r}: the entry key {shown!r} is not allowed",
            plugin=plugin,
            key=shown,
            reason="entry_key",
        )


def _plugin(entry: object, root: Path) -> CatalogPlugin:
    if not isinstance(entry, dict):
        raise _invalid("a plugin entry is not an object")
    _check_size(entry)
    name = _kebab(entry.get("name"), "plugin name")
    _refuse_entry_mcp(entry, name)
    _refuse_unlisted_keys(entry, name)
    source = entry.get("source")
    rel = _relative_source(source, name)
    folder = _source_folder(root, rel, name, source)
    tier, area, owners = _metadata(entry.get("metadata"), name)
    listed = _version(entry.get("version"), f"plugin {name!r} version")
    manifest_version, manifest_dependencies = _manifest(folder, name)
    version = manifest_version or listed
    if version is None:
        raise _invalid(
            f"plugin {name!r} has no version in plugin.json or in its entry (no SHA fallback)",
            plugin=name,
        )
    return CatalogPlugin(
        name=name,
        source=f"./{rel}",
        rel_path=_rel(root, folder),
        path=folder,
        version=version,
        tier=tier,
        area=area,
        owners=owners,
        skills=_skills(root, folder, name),
        dependencies=_merged_dependencies(
            _dependencies(entry.get("dependencies"), name), manifest_dependencies, name
        ),
    )


def _refuse_widening_keys(document: dict[str, object]) -> None:
    """Two catalog keys change what Claude reads: one lets a dependency come from another
    marketplace, the other moves every relative source."""
    metadata = document.get("metadata")
    if "allowCrossMarketplaceDependenciesOn" in document:
        key = "allowCrossMarketplaceDependenciesOn"
    elif isinstance(metadata, dict) and "pluginRoot" in metadata:
        key = "metadata.pluginRoot"
    else:
        return
    raise _invalid(f"marketplace.json: the key {key} is not allowed", key=key, reason="catalog_key")


def _parse(document: object, root: Path, hasher: SkillHasher) -> Catalog:
    if not isinstance(document, dict):
        raise _invalid("marketplace.json is not a JSON object")
    _refuse_widening_keys(document)
    name = _kebab(document.get("name"), "marketplace name")
    owner = document.get("owner")
    if not isinstance(owner, dict):
        raise _invalid("marketplace owner must be an object with a name")
    owner_name = _text(owner.get("name"), "marketplace owner name", MAX_TEXT_CHARS)
    entries = document.get("plugins")
    if not isinstance(entries, list):
        raise _invalid("marketplace plugins must be a list")
    if len(entries) > MAX_PLUGINS:
        raise _invalid(f"more than {MAX_PLUGINS} plugins", reason="too_many_plugins")
    plugins: list[CatalogPlugin] = []
    seen: set[str] = set()
    for entry in entries:
        plugin = _plugin(entry, root)
        if plugin.name in seen:
            raise _invalid(f"plugin name {plugin.name!r} is listed twice", plugin=plugin.name)
        seen.add(plugin.name)
        plugins.append(plugin)
    return Catalog(
        name=name,
        owner=owner_name,
        root=root,
        release_id=root.name,
        plugins=tuple(plugins),
        hasher=hasher,
    )


def load_catalog(release_dir: Path, *, hasher: SkillHasher = folder_hash) -> Catalog:
    """The catalog of the release at `release_dir` (a `current` link is resolved first)."""
    root = real(release_dir)
    if not root.is_dir():
        raise _invalid("the release folder does not exist", reason="no_release")
    path = root / CATALOG_FILE
    if not is_within(root, path):
        raise install_error(
            "E_PATH_ESCAPE", "the catalog file leaves the release folder", {"file": CATALOG_FILE}
        )
    return _parse(_read_json(path, CATALOG_FILE, MAX_CATALOG_BYTES), root, hasher)


def read_release_index(release_dir: Path) -> Mapping[str, object] | None:
    """`.yakiire/index.json` as a read-only mapping, None when absent or not a clean object.

    Read tolerantly: it never raises. Its shape belongs to S02; this function only hands the
    object to the install gate as provenance input. A `.yakiire` folder that is a link leaving
    the release is not read (None), so a cloned marketplace cannot borrow the index of another.
    """
    root = real(release_dir)
    path = root / INDEX_FILE
    if not is_within(root, path):
        return None
    try:
        document = _read_json(path, INDEX_FILE, MAX_INDEX_BYTES)
    except InstallError:
        return None
    return MappingProxyType(document) if isinstance(document, dict) else None


# --- release validation ---------------------------------------------------------------------------


def _refuse_mcp(plugin: CatalogPlugin) -> None:
    try:
        found = error_surfaces(find_mcp_surfaces(plugin.path))
    except McpScanLimit as exc:
        raise _invalid(
            f"plugin {plugin.name!r} has too many entries to scan for MCP files", plugin=plugin.name
        ) from exc
    except OSError as exc:
        raise _invalid(f"plugin {plugin.name!r} cannot be scanned", plugin=plugin.name) from exc
    if not found:
        return
    shown = tuple({"id": s.id, "path": printable(s.path)} for s in found)
    listed = ", ".join(f"{s['id']} {s['path']}" for s in shown[:5])
    raise install_error(
        "E_MCP_IN_PLUGIN",
        f"plugin {plugin.name!r} installs MCP servers ({listed})",
        {"plugin": plugin.name, "surfaces": shown},
    )


def _refuse_unsafe_tree(plugin: CatalogPlugin, skill: CatalogSkill) -> None:
    """No link, no special file, at most `MAX_SKILL_ENTRIES` entries, in one skill tree."""
    where = {"plugin": plugin.name, "skill": skill.name}
    label = f"skill {skill.name!r} of plugin {plugin.name!r}"
    pending = [skill.path]
    seen = 0
    while pending:
        try:
            with os.scandir(pending.pop()) as listing:
                for item in listing:
                    seen += 1
                    if seen > MAX_SKILL_ENTRIES:
                        raise install_error(
                            "E_SKILL_TOO_LARGE",
                            f"{label} has more than {MAX_SKILL_ENTRIES} entries",
                            where,
                        )
                    shown = printable(Path(item.path).relative_to(skill.path).as_posix())
                    if item.is_symlink():
                        raise install_error(
                            "E_SYMLINK_IN_SKILL",
                            f"{label} holds a symbolic link ({shown})",
                            {**where, "path": shown},
                        )
                    if item.is_dir(follow_symlinks=False):
                        pending.append(Path(item.path))
                    elif not item.is_file(follow_symlinks=False):
                        raise install_error(
                            "E_SKILL_INVALID",
                            f"{label} holds an entry that is neither a file nor a folder ({shown})",
                            {**where, "path": shown},
                        )
        except OSError as exc:
            raise _invalid(f"{label} cannot be read", **where) from exc


def _hash_of(catalog: Catalog, skill: CatalogSkill) -> str:
    try:
        return catalog.source_sha256(skill)
    except HashRefused as exc:
        raise install_error(
            "E_SKILL_TOO_LARGE",
            f"skill {skill.name!r} of {skill.plugin!r} cannot be hashed ({exc.reason.value})",
            {"plugin": skill.plugin, "skill": skill.name, "reason": exc.reason.value},
        ) from exc


def _refuse_collisions(catalog: Catalog) -> None:
    """A skill name in two plugins is fine with the same bytes and `E_NAME_COLLISION` otherwise.
    Only names seen twice are hashed."""
    groups: dict[str, list[CatalogSkill]] = {}
    for plugin in catalog.plugins:
        for skill in plugin.skills:
            groups.setdefault(skill.name, []).append(skill)
    for name, skills in groups.items():
        if len(skills) < 2:
            continue
        first = _hash_of(catalog, skills[0])
        if any(_hash_of(catalog, other) != first for other in skills[1:]):
            plugins = tuple(skill.plugin for skill in skills)
            raise install_error(
                "E_NAME_COLLISION",
                f"skill {name!r} is shipped with different content by plugins {', '.join(plugins)}",
                {"skill": name, "plugins": plugins},
            )


def validate_release(release_dir: Path, *, hasher: SkillHasher = folder_hash) -> Catalog:
    """The catalog of `release_dir` once the sync-step checks pass, else the typed error."""
    catalog = load_catalog(release_dir, hasher=hasher)
    for plugin in catalog.plugins:
        _refuse_mcp(plugin)
        for skill in plugin.skills:
            _refuse_unsafe_tree(plugin, skill)
    _refuse_collisions(catalog)
    return catalog

"""The head and base snapshot of a CI run: areas, retired.yaml, the base view and the change set.

This module is pure. It starts no process and reads no environment: git is reached only through
the `GitRunner` port it is handed, and a file of the checkout is read only through
`safe_io.read_regular_file`, which never follows a link.

- `load_areas` reads every `plugins/domain/<area>/AREA.yaml` of the head checkout. A file that
  is missing, a link, too large, not UTF-8 or not valid becomes an `AreaEntry` with an error, never
  an exception.
- `load_retired` and `read_retired_file` turn the text of `retired.yaml` into a `RetiredLoad`;
  `read_retired_at` reads it at a ref through `git.show`. A file that is missing is an empty load.
  PROPOSAL: `GitRunner.show` does not tell a missing file from a failed git call, so after a
  failure the tree is listed: a file that is not there is empty, any other failure propagates.
- `build_base_view` extracts the plugins of the base ref into a MIRROR ROOT that keeps the layout
  of the repository, one fresh folder per plugin, and runs the same `discover_plugins` as for the
  head on it, so the base hash, version and tier come from the same code. The plugins extracted
  are the wanted ones and every always-on plugin (the always-on listing must be complete for the
  budget). A link is never created: `ArchiveResult.symlinks` names it and the record carries it.
  PROPOSAL: the whole tree of the base is listed, not `ls-tree <ref>:plugins`, because a base
  without a `plugins/` folder makes that call fail in a way a real failure cannot be told from.
- `detect_changes` sorts what the diff touched into added, modified, moved and deleted plugins.
  The diff has no rename detection, so a move is a delete and an add: the same directory name
  under a new path is a move, reported once at the new path whether or not the content is equal
  (MK-019 judges purity). Paths outside a plugin make no change and stay in the diff paths.
"""

import os
import stat
from collections.abc import Collection, Iterable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Final

from yakiire.market.area import AREA_FILE, RETIRED_FILE, parse_area, parse_retired
from yakiire.market.ci_model import AreaEntry, BaseView, RetiredLoad
from yakiire.market.config_model import MarketConfig
from yakiire.market.discover import discover_plugins
from yakiire.market.errors import ConfigError, GitError, LayoutError
from yakiire.market.git_port import ArchiveCaps, DiffEntry, GitRunner, TreeEntry
from yakiire.market.layout import classify_path
from yakiire.market.models import PathClass, PathKind, PluginRecord, Tier
from yakiire.market.ports import Ports
from yakiire.market.report import MAX_NAME_CHARS, ChangedPlugin, ChangeKind
from yakiire.market.safe_io import REASON_MISSING, UnsafeFile, read_regular_file

__all__ = [
    "MIRROR_DIR",
    "build_base_view",
    "detect_changes",
    "load_areas",
    "load_retired",
    "plugin_root",
    "read_retired_at",
    "read_retired_file",
    "select_plugins",
    "touched_plugin_paths",
]

PLUGINS_DIR: Final = "plugins"
DOMAIN_DIR: Final = "domain"
MIRROR_DIR: Final = "base"
ALWAYS_ON_PREFIX: Final = f"{PLUGINS_DIR}/{Tier.ALWAYS_ON.value}/"
DOMAIN_PREFIX: Final = f"{PLUGINS_DIR}/{DOMAIN_DIR}/"
PROBE_SEGMENT: Final = "_"
BLOB_KIND: Final = "blob"
REGULAR_BLOB_MODES: Final = frozenset({"100644", "100755"})
UTF8: Final = "utf-8"
NOT_UTF8: Final = "file is not valid UTF-8 text"
AREA_NAME_INDEX: Final = 2


def _reason(exc: Exception, source: str) -> str:
    """The text of a refusal on one line; never empty."""
    return " ".join(str(exc).split()) or f"{source}: cannot be read"


# --- paths --------------------------------------------------------------------------------------


def _root_of(classified: PathClass) -> str | None:
    if (
        classified.kind is not PathKind.PLUGIN_FILE
        or classified.tier is None
        or classified.plugin is None
    ):
        return None
    parts = [PLUGINS_DIR, classified.tier.value]
    if classified.tier is Tier.DOMAIN:
        if classified.area is None:
            return None
        parts.append(classified.area)
    parts.append(classified.plugin)
    return "/".join(parts)


def plugin_root(rel: str) -> str | None:
    """The plugin folder a file path lies in; None for a path that is no file of a plugin."""
    return _root_of(classify_path(rel))


def _is_plugin_folder(path: str) -> bool:
    """True when `path` is exactly the folder of a plugin (a valid, kebab-named position)."""
    return plugin_root(f"{path}/{PROBE_SEGMENT}") == path


def touched_plugin_paths(diff_entries: Iterable[DiffEntry]) -> tuple[str, ...]:
    """The plugin folders a diff touches, sorted; a file outside a plugin touches none."""
    roots = {root for entry in diff_entries if (root := plugin_root(entry.path)) is not None}
    return tuple(sorted(roots))


# --- areas and retired.yaml ---------------------------------------------------------------------


def _area_names(domain: Path) -> tuple[str, ...]:
    """The real folders below `plugins/domain`; a link is never entered, none if it is missing."""
    try:
        mode = os.lstat(domain).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return ()
    except OSError:
        raise LayoutError("plugins/domain cannot be listed") from None
    if not stat.S_ISDIR(mode):
        return ()
    try:
        with os.scandir(domain) as entries:
            return tuple(sorted(e.name for e in entries if e.is_dir(follow_symlinks=False)))
    except OSError:
        raise LayoutError("plugins/domain cannot be listed") from None


def _read_area(domain: Path, name: str, max_bytes: int) -> AreaEntry:
    try:
        text = read_regular_file(domain / name / AREA_FILE, max_bytes=max_bytes).decode(UTF8)
        return AreaEntry(name, parse_area(text, directory_name=name), None)
    except UnsafeFile as exc:
        return AreaEntry(name, None, f"{AREA_FILE}: {exc}")
    except UnicodeDecodeError:
        return AreaEntry(name, None, f"{AREA_FILE}: {NOT_UTF8}")
    except ConfigError as exc:
        return AreaEntry(name, None, _reason(exc, AREA_FILE))


def load_areas(root: Path, cfg: MarketConfig) -> tuple[AreaEntry, ...]:
    """Every area folder of the checkout `root`, by name: its `AREA.yaml` or why it has none."""
    domain = root / PLUGINS_DIR / DOMAIN_DIR
    limit = cfg.limits.max_config_bytes
    return tuple(_read_area(domain, name, limit) for name in _area_names(domain))


def load_retired(source: bytes | str | None) -> RetiredLoad:
    """The entries of a `retired.yaml` text, or the reason it is invalid; None is a missing file."""
    if source is None:
        return RetiredLoad((), None)
    try:
        text = source if isinstance(source, str) else source.decode(UTF8)
        return RetiredLoad(parse_retired(text), None)
    except UnicodeDecodeError:
        return RetiredLoad((), f"{RETIRED_FILE}: {NOT_UTF8}")
    except ConfigError as exc:
        return RetiredLoad((), _reason(exc, RETIRED_FILE))


def read_retired_file(root: Path, *, max_bytes: int) -> RetiredLoad:
    """`retired.yaml` of the checkout `root`; a missing file is an empty load, no error."""
    try:
        raw = read_regular_file(root / RETIRED_FILE, max_bytes=max_bytes)
    except UnsafeFile as exc:
        if exc.reason == REASON_MISSING:
            return RetiredLoad((), None)
        return RetiredLoad((), f"{RETIRED_FILE}: {exc}")
    return load_retired(raw)


def _has_regular_file(git: GitRunner, ref: str, path: str) -> bool:
    return any(
        entry.path == path and entry.kind == BLOB_KIND and entry.mode in REGULAR_BLOB_MODES
        for entry in git.ls_tree(ref)
    )


def read_retired_at(git: GitRunner, ref: str, *, max_bytes: int) -> RetiredLoad:
    """`retired.yaml` at a ref through `git.show`; a file that is not there is an empty load.

    A failure of `show` with the file present (too large, a failed git call) propagates, and so
    does a failure of the listing that tells the two apart.
    """
    try:
        raw = git.show(ref, RETIRED_FILE, max_bytes=max_bytes)
    except GitError:
        if _has_regular_file(git, ref, RETIRED_FILE):
            raise
        return RetiredLoad((), None)
    return load_retired(raw)


# --- the base view ------------------------------------------------------------------------------


def _scan_tree(entries: Iterable[TreeEntry]) -> tuple[frozenset[str], dict[str, str]]:
    """The plugin folders of a tree and the path of each area's regular `AREA.yaml`."""
    roots: set[str] = set()
    area_files: dict[str, str] = {}
    for entry in entries:
        classified = classify_path(entry.path)
        root = _root_of(classified)
        if root is not None:
            roots.add(root)
        elif (
            classified.kind is PathKind.AREA_FILE
            and classified.area is not None
            and entry.mode in REGULAR_BLOB_MODES
        ):
            area_files[classified.area] = entry.path
    return frozenset(roots), area_files


def _copy_area_files(
    git: GitRunner,
    base: str,
    extracted: Iterable[str],
    area_files: dict[str, str],
    mirror: Path,
    max_bytes: int,
) -> None:
    areas = {
        root.split("/")[AREA_NAME_INDEX] for root in extracted if root.startswith(DOMAIN_PREFIX)
    }
    for area in sorted(areas):
        rel = area_files.get(area)
        if rel is None:
            continue
        target = mirror / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(git.show(base, rel, max_bytes=max_bytes))


def _with_links(record: PluginRecord, links: tuple[str, ...]) -> PluginRecord:
    """The record with the links the archive named; the mirror holds none, the hasher skips them."""
    if not links:
        return record
    return replace(record, symlinks=tuple(sorted({*record.symlinks, *links})))


def build_base_view(
    git: GitRunner,
    base: str,
    cfg_base: MarketConfig,
    ports: Ports,
    *,
    wanted_paths: Collection[str],
    workdir: Path,
) -> BaseView:
    """The plugins at `base`: the wanted plugin folders and every always-on one, as records.

    `wanted_paths` are plugin folders (`touched_plugin_paths` gives them for a diff); a path that
    is not a plugin folder at the base is ignored. `workdir` must not hold a mirror yet: the
    plugins go below `<workdir>/base/<repo-relative path>`. A plugin the base does not have is
    simply absent. Two plugins with one directory name keep the first by path.
    """
    mirror = workdir / MIRROR_DIR
    if mirror.exists():
        raise ValueError("workdir already holds a base mirror")
    roots, area_files = _scan_tree(git.ls_tree(base))
    wanted = frozenset(path for path in wanted_paths if _is_plugin_folder(path))
    chosen = sorted(root for root in roots if root in wanted or root.startswith(ALWAYS_ON_PREFIX))
    if not chosen:
        return BaseView({}, ())
    limits = cfg_base.limits
    caps = ArchiveCaps(
        max_files=limits.max_files,
        max_file_bytes=limits.max_file_bytes,
        max_total_bytes=limits.max_plugin_bytes,
    )
    mirror.mkdir(parents=True)
    links: dict[str, tuple[str, ...]] = {}
    for root in chosen:
        links[root] = git.archive_to(base, root, mirror / root, caps).symlinks
    _copy_area_files(git, base, chosen, area_files, mirror, limits.max_config_bytes)
    records = tuple(
        _with_links(record, links.get(record.path, ()))
        for record in discover_plugins(mirror, cfg_base, ports)
    )
    by_name: dict[str, PluginRecord] = {}
    for record in records:
        by_name.setdefault(record.dir_name, record)
    always_on = tuple(record for record in records if record.tier is Tier.ALWAYS_ON)
    return BaseView(by_name, always_on)


# --- the change set -----------------------------------------------------------------------------


def _version(record: PluginRecord | None) -> str | None:
    """The version text of a record when it is a line a report can hold; hostile text is None."""
    if record is None or record.version is None:
        return None
    text = record.version
    return text if 0 < len(text) <= MAX_NAME_CHARS and text.isprintable() else None


def _changed(
    kind: ChangeKind,
    shown: PluginRecord,
    before: PluginRecord | None,
    after: PluginRecord | None,
) -> ChangedPlugin:
    return ChangedPlugin(
        name=shown.dir_name,
        path=shown.path,
        tier=shown.tier,
        area=shown.area,
        change=kind,
        version_before=_version(before),
        version_after=_version(after),
    )


def detect_changes(
    plugins: Sequence[PluginRecord],
    base_view: BaseView | None,
    diff_entries: Sequence[DiffEntry],
) -> tuple[ChangedPlugin, ...]:
    """The plugins a change adds, modifies, moves or deletes, sorted by path.

    `plugins` are the head records; `diff_entries` are A, D, M and T lines (no rename detection).
    With no base every plugin is added and nothing is deleted. A plugin folder the diff touches
    is modified when it is on both sides, added when only the head has it and deleted when only
    the base has it, except that a deleted and an added folder with the same directory name are
    one move, reported at the new path. A plugin whose path is not a valid plugin position makes
    no change here (MK-001 reports it).
    """
    head = {record.path: record for record in plugins if _is_plugin_folder(record.path)}
    if base_view is None:
        added = (_changed("added", record, None, record) for record in head.values())
        return tuple(sorted(added, key=lambda item: item.path))
    base = {record.path: record for record in base_view.plugins.values()}
    touched = touched_plugin_paths(diff_entries)
    changes = [
        _changed("modified", head[path], base[path], head[path])
        for path in touched
        if path in head and path in base
    ]
    remaining = [head[path] for path in touched if path in head and path not in base]
    for path in touched:
        if path not in base or path in head:
            continue
        gone = base[path]
        twin = next((item for item in remaining if item.dir_name == gone.dir_name), None)
        if twin is None:
            changes.append(_changed("deleted", gone, gone, None))
        else:
            remaining.remove(twin)
            changes.append(_changed("moved", twin, gone, twin))
    changes.extend(_changed("added", record, None, record) for record in remaining)
    return tuple(sorted(changes, key=lambda item: (item.path, item.change)))


def select_plugins(
    plugins: Sequence[PluginRecord],
    changes: Sequence[ChangedPlugin],
    *,
    all_plugins: bool,
) -> tuple[PluginRecord, ...]:
    """The head plugins a run checks: all of them, or the ones a change adds, modifies or moves."""
    if all_plugins:
        return tuple(plugins)
    chosen = {item.path for item in changes if item.change != "deleted"}
    return tuple(record for record in plugins if record.path in chosen)

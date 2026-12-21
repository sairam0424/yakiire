"""Path classification and the layout scan of `plugins/` (S02 section 5.1, contract C7).

`classify_path` sorts one repository-relative path into exactly one class and never raises on a
text. `scan_layout` walks the `plugins/` folder of a checkout with `lstat` only: it never follows a
link, never opens a file, and reports what it finds as `DiscoveryIssue` records.

The three patterns of the spec, with kebab = `[a-z0-9]+(-[a-z0-9]+)*`, a plugin name of 1-64
characters and an area name of 1-40:

    plugins/(always-on|core)/<plugin>/<rest>
    plugins/domain/<area>/<plugin>/<rest>
    plugins/domain/<area>/AREA.yaml

Any other path under `plugins/` is invalid with exactly one reason of `INVALID_REASONS` (M2 maps
each reason to MK-001). A path that is not under `plugins/` is `OUTSIDE`, with no reason.

The reason is the first test that fails, in this order: control-char, path-too-long, backslash,
empty-segment, dot-segment, and then the shape of the path (stray-file, unknown-tier,
file-at-plugin-depth, bad-area-name, bad-plugin-name).

PROPOSALS where the spec is silent, all recorded in the unit notes:
- the bare text `plugins` (no slash) is outside: it is not a path under `plugins/`;
- an invalid path carries no tier, area, plugin or rest, only the reason;
- a symlink or special entry gets its own issue and also its class: a link at plugin depth is
  both `symlink` and `layout-invalid`;
- an issue with no defined detail has the empty text as its detail;
- the issues come back sorted by path, then kind, then detail, whatever order the walk had;
- a folder that cannot be listed raises `LayoutError`, naming the path and never the system text.
"""

import os
import re
import stat
from pathlib import Path
from typing import Final

from yakiire.market.errors import LayoutError
from yakiire.market.models import DiscoveryIssue, PathClass, PathKind, Tier

__all__ = [
    "AREA_NAME_MAX",
    "INVALID_REASONS",
    "MK_KEBAB",
    "PLUGIN_NAME_MAX",
    "classify_path",
    "scan_layout",
]

PLUGINS_DIR: Final = "plugins"
AREA_FILE_NAME: Final = "AREA.yaml"
PLUGIN_NAME_MAX: Final = 64
AREA_NAME_MAX: Final = 40
PATH_MAX_CHARS: Final = 4096

MK_KEBAB: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")

INVALID_REASONS: Final[tuple[str, ...]] = (
    "control-char",
    "path-too-long",
    "backslash",
    "empty-segment",
    "dot-segment",
    "stray-file",
    "unknown-tier",
    "file-at-plugin-depth",
    "bad-area-name",
    "bad-plugin-name",
)

_FLAT_TIERS: Final[dict[str, Tier]] = {"always-on": Tier.ALWAYS_ON, "core": Tier.CORE}
_DOMAIN: Final = "domain"
_DOT_SEGMENTS: Final = (".", "..")
_PREFIX: Final = PLUGINS_DIR + "/"

# Depths of a split path, counting the leading `plugins` as the first segment.
_DEPTH_UNDER_PLUGINS: Final = 2
_DEPTH_UNDER_TIER: Final = 3
_DEPTH_UNDER_AREA: Final = 4


def _is_control(char: str) -> bool:
    code = ord(char)
    return code < 0x20 or 0x7F <= code <= 0x9F


def _is_name(text: str, limit: int) -> bool:
    return len(text) <= limit and MK_KEBAB.fullmatch(text) is not None


def _invalid(reason: str) -> PathClass:
    return PathClass(PathKind.INVALID, None, None, None, None, reason)


def _outside() -> PathClass:
    return PathClass(PathKind.OUTSIDE, None, None, None, None, None)


def _text_reason(rel: str, segments: list[str]) -> str | None:
    """The reason the text of the path alone makes it invalid, or None."""
    if any(_is_control(char) for char in rel):
        return "control-char"
    if len(rel) > PATH_MAX_CHARS:
        return "path-too-long"
    if "\\" in rel:
        return "backslash"
    if "" in segments:
        return "empty-segment"
    if any(segment in _DOT_SEGMENTS for segment in segments):
        return "dot-segment"
    return None


def _classify_flat(tier: Tier, segments: list[str]) -> PathClass:
    if len(segments) == _DEPTH_UNDER_TIER:
        return _invalid("file-at-plugin-depth")
    plugin = segments[2]
    if not _is_name(plugin, PLUGIN_NAME_MAX):
        return _invalid("bad-plugin-name")
    return PathClass(PathKind.PLUGIN_FILE, tier, None, plugin, "/".join(segments[3:]), None)


def _classify_domain(segments: list[str]) -> PathClass:
    if len(segments) == _DEPTH_UNDER_TIER:
        return _invalid("stray-file")
    area = segments[2]
    if not _is_name(area, AREA_NAME_MAX):
        return _invalid("bad-area-name")
    if len(segments) == _DEPTH_UNDER_AREA:
        if segments[3] == AREA_FILE_NAME:
            return PathClass(PathKind.AREA_FILE, Tier.DOMAIN, area, None, None, None)
        return _invalid("file-at-plugin-depth")
    plugin = segments[3]
    if not _is_name(plugin, PLUGIN_NAME_MAX):
        return _invalid("bad-plugin-name")
    return PathClass(PathKind.PLUGIN_FILE, Tier.DOMAIN, area, plugin, "/".join(segments[4:]), None)


def classify_path(rel: str) -> PathClass:
    """Classify one repository-relative posix path; total, so it never raises on a text."""
    if not rel.startswith(_PREFIX):
        return _outside()
    segments = rel.split("/")
    reason = _text_reason(rel, segments)
    if reason is not None:
        return _invalid(reason)
    if len(segments) == _DEPTH_UNDER_PLUGINS:
        return _invalid("stray-file")
    tier_name = segments[1]
    if tier_name in _FLAT_TIERS:
        return _classify_flat(_FLAT_TIERS[tier_name], segments)
    if tier_name == _DOMAIN:
        return _classify_domain(segments)
    return _invalid("unknown-tier")


# --- the scan -----------------------------------------------------------------------------------


def _list_folder(folder: str, rel: str) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(folder) as entries:
            return sorted(entries, key=lambda entry: entry.name)
    except OSError as exc:
        raise LayoutError(f"cannot list the folder {rel}") from exc


def _lstat_mode(path: str, rel: str) -> int | None:
    """The file mode of the entry itself (a link is not followed), None when it is gone."""
    try:
        return os.lstat(path).st_mode
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise LayoutError(f"cannot read the entry {rel}") from exc


def _entry_issues(rel: str, mode: int) -> list[DiscoveryIssue]:
    issues: list[DiscoveryIssue] = []
    found = classify_path(rel)
    if found.kind is PathKind.INVALID and found.reason is not None:
        issues.append(DiscoveryIssue("layout-invalid", rel, found.reason))
    if stat.S_ISLNK(mode):
        issues.append(DiscoveryIssue("symlink", rel, ""))
    elif not stat.S_ISREG(mode):
        issues.append(DiscoveryIssue("special-file", rel, ""))
    return issues


def _is_area_folder(rel: str) -> bool:
    parts = rel.split("/")
    return len(parts) == _DEPTH_UNDER_TIER and parts[1] == _DOMAIN


def scan_layout(root: Path) -> tuple[DiscoveryIssue, ...]:
    """Walk `root/plugins` with `lstat` only and report every layout problem, sorted.

    One `layout-invalid` per invalid path (the detail is the reason), one `area-missing` per
    folder of `plugins/domain/` that has no `AREA.yaml`, and one `symlink` or `special-file` per
    entry that is a link or neither a folder nor a regular file. A link is never followed and no
    file is opened. A root without a `plugins` folder has no issues.
    """
    top = os.path.join(os.fspath(root), PLUGINS_DIR)
    top_mode = _lstat_mode(top, PLUGINS_DIR)
    if top_mode is None:
        return ()
    if stat.S_ISLNK(top_mode):
        return (DiscoveryIssue("symlink", PLUGINS_DIR, ""),)
    if not stat.S_ISDIR(top_mode):
        return ()
    issues: list[DiscoveryIssue] = []
    pending = [(top, PLUGINS_DIR)]
    while pending:
        folder, rel = pending.pop()
        entries = _list_folder(folder, rel)
        has_area_file = False
        for entry in entries:
            child_rel = f"{rel}/{entry.name}"
            mode = _lstat_mode(entry.path, child_rel)
            if mode is None:
                continue
            if stat.S_ISDIR(mode):
                pending.append((entry.path, child_rel))
                continue
            has_area_file = has_area_file or entry.name == AREA_FILE_NAME
            issues.extend(_entry_issues(child_rel, mode))
        if _is_area_folder(rel) and not has_area_file:
            issues.append(DiscoveryIssue("area-missing", rel, ""))
    return tuple(sorted(issues, key=lambda issue: (issue.path, issue.kind, issue.detail)))

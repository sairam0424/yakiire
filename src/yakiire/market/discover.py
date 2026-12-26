"""Discovery of the plugins of a checkout, and the real folder hasher behind the hasher port.

`discover_plugins(root, cfg, ports)` finds every plugin folder by position and returns one
`PluginRecord` per folder, sorted by path:

    plugins/always-on/<plugin>      plugins/core/<plugin>      plugins/domain/<area>/<plugin>

Nothing is followed: a folder is listed with `os.scandir` and judged with `lstat` or the
`follow_symlinks=False` form of the entry tests, so a link at any depth is never entered and never
read. The problems of the tree as a whole (a bad name, a stray file, a missing `AREA.yaml`) are the
job of `layout.scan_layout`, which M2 calls separately; what this module reports is per plugin and
carried on `PluginRecord.issues`, of the closed kinds of contract C7. A problem becomes an issue,
never an exception, except that a folder of the fixed positions that cannot be listed raises
`LayoutError`, as the layout scan does.

What is read of a plugin:

- `.claude-plugin/plugin.json`: a regular file of at most `cfg.limits.max_config_bytes`, strict JSON
  (a duplicate key, `NaN` and a non-object top level are refused). The record keeps `name`,
  `version`, `description`, `license`, `maintainers` and `dependencies`; every other key is left to
  the checks of M2.
- the plugin hash: `'sha256:' + ports.hasher.manifest(folder).folder_hash`. A `HashRefused` becomes
  `content_hash` None and a `hash-refused` issue whose detail is the refusal reason. The links and
  special files the hasher skipped are carried on the record, relative to the plugin folder, and
  are not issues here (the layout scan reports them once). The same call serves every skill folder.
- the limits of `cfg.limits`: `max_plugin_bytes` goes to the hasher as `budget_bytes`, which refuses
  from the sizes in the listing before it reads a byte (`hash-refused`). A lowered `max_files`
  (more files than it) and a lowered `max_file_bytes` (a file larger than it) are judged on the
  manifest the hasher returned, from `len(files)` and `FileDigest.size`, never by reading a file:
  each is a `limit-exceeded` issue (detail `max_files` or `max_file_bytes`, both when both are
  over) on that folder, and the folder then has no hash, as after a refusal. A limit equal to the
  count or the size is met, not exceeded. The hasher keeps its own caps whatever the config says.
- each `skills/<s>/` folder: the listing fields from `read_stage1` (the prefix of SKILL.md, not the
  body), the line count streamed from the bytes in 64 KiB chunks (never decoded, so a body that is
  not UTF-8 costs nothing), its own folder hash, whether it has a `scripts/` folder, and its listing
  size.
- the code components, from the names in the plugin root, the parsed manifest and the heads (at
  most 256 KiB) of each SKILL.md, each `agents/*.md` and each `commands/**/*.md` (the suffix of a
  command file in any letter case). Such a file counts for frontmatter hooks when its YAML mapping
  has a `hooks` key or its block cannot be read (`frontmatter_hooks_state`), which includes a block
  that does not close within the head. In a tier that forbids code, a file whose block cannot be
  read is also a `layout-invalid` issue at that file (`surfaces`).
- the names in the plugin root are compared casefolded for those components, and an entry that is
  a component folder in another letter case is a `layout-invalid` issue in every tier.
- a `skills`, `commands`, `agents` or `workflows` key in the parsed manifest is a `layout-invalid`
  issue at plugin.json in every tier: only the default folders are read (`surfaces`).

A folder inside a plugin that cannot be listed is read as empty here: the folder hasher walks the
same tree and refuses it as `unlistable`, and that refusal is the one report of it.

PROPOSALS where the spec is silent, recorded in the unit notes:
- every real folder at the three positions is a plugin, whatever its name (layout reports a bad
  name); a link at a position is skipped;
- `maintainers` come from `metadata.maintainers` when the manifest has it (section 5.2 of the spec),
  else from a top-level `maintainers`; a dependency written as an object keeps its `name`, with
  `@marketplace` appended when it names one, and its version range is not carried;
- the skill name is the `name` of the frontmatter, else the name of its folder, and the plugin part
  of `plugin:skill` is the manifest name, else the folder name; a missing description is empty;
- a name is too long above 255 bytes (the limit of a file name), checked on the plugin folder, the
  skill folders, the manifest name and the frontmatter name of a skill (detail `name`, path of its
  SKILL.md);
- a link in the plugin root counts as a folder and as a file for the code components, because it is
  never followed to find out which it is;
- the version of a tag is strict `X.Y.Z` of integers without leading zeros (D-S02-9, the form of
  `signals` and `git_port`) and the plugin name must be kebab case of at most 64 characters (the
  layout rule); otherwise the record has no tag;
- the `plugins` folder, the tier and area folders and the `.claude-plugin` folder are judged with
  `lstat` like every folder below them: a link or a file in their place is not entered, and a
  `.claude-plugin` that is not a real folder is `manifest-unreadable` with detail `not-regular`;
- bytes of the SKILL.md prefix that are not UTF-8, or a NUL byte there, are a `skill-unreadable`
  issue (detail `not-utf-8` or `nul-byte`); the skill then keeps its folder name and an empty
  description.

Every compiled regular expression here is named `_MK_*` (contract C4).
"""

import json
import os
import re
import stat
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final, Literal

from yakiire.core.folderhash import MAX_FILE_BYTES, HashRefused, TreeManifest, tree_manifest
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.frontmatter import load_frontmatter
from yakiire.core.skillfmt.models import Stage1
from yakiire.core.skillfmt.parser import SKILL_MD, read_stage1
from yakiire.core.skillfmt.split import split_frontmatter
from yakiire.market.config_model import LimitsSection, MarketConfig, tier_settings
from yakiire.market.errors import LayoutError
from yakiire.market.layout import MK_KEBAB, PLUGIN_NAME_MAX, PLUGINS_DIR
from yakiire.market.listing import (
    count_lines_chunks,
    detect_code_components,
    frontmatter_has_hooks,
    listing_chars,
    qualified_name,
)
from yakiire.market.models import DiscoveryIssue, PluginRecord, SkillRecord, Tier
from yakiire.market.ports import Ports, TreeManifestLike
from yakiire.market.surfaces import (
    case_variant_issues,
    custom_path_issues,
    unreadable_frontmatter_issues,
)

__all__ = ["CoreFolderHasher", "discover_plugins", "frontmatter_hooks_state"]

_HooksState = Literal["present", "absent", "unreadable"]
_FENCE: Final = "---"
_BYTE_ORDER_MARK: Final = "\ufeff"
_HASH_PREFIX: Final = "sha256:"
_NAME_BYTES_MAX: Final = 255
_CHUNK_BYTES: Final = 64 * 1024
# The largest block the splitter accepts is 65,536 bytes after CRLF became LF: on disk at most twice
# that, plus a byte order mark and both fences. A shorter head would cut off an accepted block.
_HEAD_BYTES: Final = 256 * 1024
_MANIFEST_DIR: Final = ".claude-plugin"
_MANIFEST_FILE: Final = "plugin.json"
_SKILLS_DIR: Final = "skills"
_AGENTS_DIR: Final = "agents"
_COMMANDS_DIR: Final = "commands"
_SCRIPTS_DIR: Final = "scripts"
_MARKDOWN_SUFFIX: Final = ".md"
_DOMAIN_DIR: Final = "domain"
_FLAT_TIERS: Final[tuple[tuple[str, Tier], ...]] = (
    ("always-on", Tier.ALWAYS_ON),
    ("core", Tier.CORE),
)
_OPEN_FLAGS: Final = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NONBLOCK", 0)
)
_MK_VERSION: Final = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
# The reasons of `read_stage1` that say the prefix of SKILL.md is not text, and their details.
_UNREADABLE_REASONS: Final = MappingProxyType({"not_utf8": "not-utf-8", "nul_byte": "nul-byte"})


class CoreFolderHasher:
    """The real `FolderHasherPort`: the core tree manifest, with the budget the caller gives."""

    def manifest(self, path: Path, *, budget_bytes: int | None = None) -> TreeManifest:
        """Hash `path`; raises `HashRefused` when the tree is over a limit."""
        return tree_manifest(path, budget_bytes=budget_bytes)


# --- the positions of the plugins ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Placement:
    """Where one plugin folder was found."""

    tier: Tier
    area: str | None
    name: str
    rel: str


def _real_folder(folder: str, rel: str) -> bool:
    """Whether `folder` is a real folder: False when it is absent, a link or not a folder.

    One that cannot be examined raises `LayoutError` that names the relative path.
    """
    try:
        return stat.S_ISDIR(os.lstat(folder).st_mode)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise LayoutError(f"cannot read the entry {rel}") from exc


def _folder_names(folder: str, rel: str) -> list[str]:
    """The names of the real folders directly in `folder`, sorted; a link or a file is left out.

    A folder that is absent, is a link or is not a folder has none. One that cannot be listed
    raises `LayoutError` that names the relative path.
    """
    if not _real_folder(folder, rel):
        return []
    try:
        with os.scandir(folder) as entries:
            return sorted(entry.name for entry in entries if entry.is_dir(follow_symlinks=False))
    except OSError as exc:
        raise LayoutError(f"cannot list the folder {rel}") from exc


def _placements(root: Path) -> Iterator[_Placement]:
    base = os.path.join(os.fspath(root), PLUGINS_DIR)
    if not _real_folder(base, PLUGINS_DIR):
        return
    for tier_name, tier in _FLAT_TIERS:
        rel = f"{PLUGINS_DIR}/{tier_name}"
        for name in _folder_names(os.path.join(base, tier_name), rel):
            yield _Placement(tier, None, name, f"{rel}/{name}")
    domain_rel = f"{PLUGINS_DIR}/{_DOMAIN_DIR}"
    domain = os.path.join(base, _DOMAIN_DIR)
    for area in _folder_names(domain, domain_rel):
        area_rel = f"{domain_rel}/{area}"
        for name in _folder_names(os.path.join(domain, area), area_rel):
            yield _Placement(Tier.DOMAIN, area, name, f"{area_rel}/{name}")


# --- reading files without following links or decoding bodies ----------------------------------


def _read_chunks(fd: int, max_bytes: int) -> Iterator[bytes]:
    """Up to `max_bytes` of the open file, in chunks of at most 64 KiB."""
    remaining = max_bytes
    while remaining > 0:
        chunk = os.read(fd, min(_CHUNK_BYTES, remaining))
        if not chunk:
            return
        remaining -= len(chunk)
        yield chunk


@dataclass(frozen=True, slots=True)
class _Bytes:
    """The outcome of reading one file: its bytes, or why it could not be read."""

    data: bytes | None
    problem: str


def _read_regular(path: str, limit: int) -> _Bytes:
    """All bytes of the regular file `path`, which must not be longer than `limit`.

    Problems: `missing`, `not-regular` (a link, a folder, a pipe), `too-large`, `io`.
    """
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return _Bytes(None, "not-regular")
        fd = os.open(path, _OPEN_FLAGS)
    except (FileNotFoundError, NotADirectoryError):
        return _Bytes(None, "missing")
    except OSError:
        return _Bytes(None, "io")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return _Bytes(None, "not-regular")
        if info.st_size > limit:
            return _Bytes(None, "too-large")
        return _Bytes(b"".join(_read_chunks(fd, info.st_size)), "")
    except OSError:
        return _Bytes(None, "io")
    finally:
        os.close(fd)


def _count_lines(path: str) -> tuple[int, str]:
    """The line count of the regular file `path` streamed as bytes, and the problem if any."""
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except OSError:
        return 0, "io"
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return 0, "not-regular"
        if info.st_size > MAX_FILE_BYTES:
            return 0, "too-large"
        return count_lines_chunks(_read_chunks(fd, info.st_size)), ""
    except OSError:
        return 0, "io"
    finally:
        os.close(fd)


def _head_text(path: str) -> str:
    """The first 256 KiB of the regular file `path` as text; empty when it cannot be read."""
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except OSError:
        return ""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        return b"".join(_read_chunks(fd, _HEAD_BYTES)).decode("utf-8", errors="replace")
    except OSError:
        return ""
    finally:
        os.close(fd)


# --- frontmatter hooks --------------------------------------------------------------------------


def frontmatter_hooks_state(text: str) -> _HooksState:
    """Whether the frontmatter mapping of `text` has a `hooks` key.

    The block is split and loaded as the lint does it, so the key counts however YAML spells it
    (indented with its whole block, in a flow mapping, tagged or escaped). A text whose first line
    is not `---` (after one byte order mark) has no frontmatter: 'absent'. An opened block that
    does not close, is too large or does not load as a mapping is 'unreadable', never 'absent'.
    """
    first, _, rest = text.removeprefix(_BYTE_ORDER_MARK).partition("\n")
    if first.rstrip() != _FENCE:
        # a JavaScript reader counts U+FEFF as white space and Python does not: fail closed
        hidden = first.replace(_BYTE_ORDER_MARK, "").rstrip() == _FENCE
        return "unreadable" if hidden else "absent"
    parts = split_frontmatter(f"{_FENCE}\n{rest}")
    if parts.status != "ok":
        return "unreadable"
    mapping = load_frontmatter(parts.fm_text, parts.fm_first_line).mapping
    if mapping is None:
        return "unreadable"
    return "present" if "hooks" in mapping else "absent"


def _hooks_state(path: str) -> _HooksState:
    """How the frontmatter of the file at `path` stands; anything but 'absent' counts as hooks.

    The line test of `listing` and the loaded mapping are both asked: either one is enough.
    """
    text = _head_text(path)
    state = frontmatter_hooks_state(text)
    return "present" if state == "absent" and frontmatter_has_hooks(text) else state


# --- the manifest -------------------------------------------------------------------------------


class _DuplicateKey(ValueError):
    """The plugin.json repeats a key of one object."""


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            raise _DuplicateKey
        found[key] = value
    return found


def _no_constant(_name: str) -> object:
    raise ValueError("NaN and Infinity are not JSON")


@dataclass(frozen=True, slots=True)
class _Manifest:
    """What the record keeps of plugin.json, and the issues met while reading it."""

    data: Mapping[str, object] | None
    name: str | None
    version: str | None
    description: str | None
    license: str | None
    maintainers: tuple[str, ...]
    dependencies: tuple[str, ...]
    issues: tuple[DiscoveryIssue, ...]


def _parse_object(raw: bytes) -> tuple[dict[str, object] | None, str]:
    """The top-level object of the JSON bytes, or the reason it is not one."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, "not-utf-8"
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except _DuplicateKey:
        return None, "duplicate-key"
    except (ValueError, RecursionError):
        return None, "bad-json"
    if not isinstance(value, dict):
        return None, "not-object"
    return value, ""


def _text_field(data: Mapping[str, object], key: str) -> tuple[str | None, bool]:
    """The text under `key` and whether the key is well formed (absent is well formed)."""
    value = data.get(key)
    if value is None:
        return None, key not in data
    if isinstance(value, str):
        return value, True
    return None, False


def _string_list(value: object) -> tuple[str, ...] | None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return tuple(str(item) for item in value)


def _maintainers(data: Mapping[str, object]) -> tuple[tuple[str, ...], bool]:
    metadata = data.get("metadata")
    if isinstance(metadata, dict) and "maintainers" in metadata:
        value: object = metadata["maintainers"]
    elif "maintainers" in data:
        value = data["maintainers"]
    else:
        return (), True
    names = _string_list(value)
    return (names, True) if names is not None else ((), False)


def _dependency(item: object) -> str | None:
    if isinstance(item, str):
        return item
    if isinstance(item, dict) and isinstance(item.get("name"), str):
        marketplace = item.get("marketplace")
        suffix = f"@{marketplace}" if isinstance(marketplace, str) else ""
        return f"{item['name']}{suffix}"
    return None


def _dependencies(data: Mapping[str, object]) -> tuple[tuple[str, ...], bool]:
    if "dependencies" not in data:
        return (), True
    value = data["dependencies"]
    if not isinstance(value, list):
        return (), False
    found = [_dependency(item) for item in value]
    if any(item is None for item in found):
        return (), False
    return tuple(item for item in found if item is not None), True


def _fields(data: Mapping[str, object], path: str) -> _Manifest:
    issues: list[DiscoveryIssue] = []
    texts: dict[str, str | None] = {}
    for key in ("name", "version", "description", "license"):
        texts[key], well_formed = _text_field(data, key)
        if not well_formed:
            issues.append(DiscoveryIssue("manifest-invalid", path, key))
    maintainers, maintainers_ok = _maintainers(data)
    if not maintainers_ok:
        issues.append(DiscoveryIssue("manifest-invalid", path, "maintainers"))
    dependencies, dependencies_ok = _dependencies(data)
    if not dependencies_ok:
        issues.append(DiscoveryIssue("manifest-invalid", path, "dependencies"))
    name = texts["name"]
    if name is not None and _utf8_too_long(name):
        issues.append(DiscoveryIssue("name-too-long", path, "name"))
    return _Manifest(
        data=data,
        name=name,
        version=texts["version"],
        description=texts["description"],
        license=texts["license"],
        maintainers=maintainers,
        dependencies=dependencies,
        issues=tuple(issues),
    )


def _empty_manifest(issue: DiscoveryIssue | None) -> _Manifest:
    return _Manifest(None, None, None, None, None, (), (), () if issue is None else (issue,))


def _manifest_folder_problem(folder: str) -> str:
    """Why `.claude-plugin` cannot be read through (`missing`, `not-regular`, `io`), else empty.

    `lstat` on a file does not resolve a link in the middle of its path, so the folder is judged
    first: a link there would make the system read the manifest of some other tree.
    """
    try:
        mode = os.lstat(folder).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return "missing"
    except OSError:
        return "io"
    return "" if stat.S_ISDIR(mode) else "not-regular"


def _load_manifest(plugin_abs: str, plugin_rel: str, max_bytes: int) -> _Manifest:
    rel = f"{plugin_rel}/{_MANIFEST_DIR}/{_MANIFEST_FILE}"
    problem = _manifest_folder_problem(os.path.join(plugin_abs, _MANIFEST_DIR))
    read = (
        _Bytes(None, problem)
        if problem
        else _read_regular(os.path.join(plugin_abs, _MANIFEST_DIR, _MANIFEST_FILE), max_bytes)
    )
    if read.data is None:
        if read.problem == "missing":
            return _empty_manifest(DiscoveryIssue("manifest-missing", rel, ""))
        return _empty_manifest(DiscoveryIssue("manifest-unreadable", rel, read.problem))
    data, problem = _parse_object(read.data)
    if data is None:
        return _empty_manifest(DiscoveryIssue("manifest-invalid", rel, problem))
    return _fields(data, rel)


# --- listings that never follow a link ----------------------------------------------------------


def _entries(folder: str) -> list[os.DirEntry[str]]:
    """The entries of the real folder `folder`, sorted by name.

    A folder that is absent, is a link, or cannot be listed has none. Inside a plugin that is the
    right answer for the last case too: the folder hasher walks the same tree and refuses it as
    `unlistable`, which is where that is reported.
    """
    try:
        if not stat.S_ISDIR(os.lstat(folder).st_mode):
            return []
        with os.scandir(folder) as scan:
            return sorted(scan, key=lambda entry: entry.name)
    except OSError:
        return []


def _subfolders(folder: str) -> list[str]:
    return [entry.name for entry in _entries(folder) if entry.is_dir(follow_symlinks=False)]


def _too_long(name: str) -> bool:
    return len(os.fsencode(name)) > _NAME_BYTES_MAX


def _utf8_too_long(text: str) -> bool:
    """Whether the text, as UTF-8 bytes (a lone surrogate counts as three), is over 255."""
    return len(text.encode("utf-8", "surrogatepass")) > _NAME_BYTES_MAX


def _limit_issues(
    tree: TreeManifestLike, rel: str, limits: LimitsSection
) -> tuple[DiscoveryIssue, ...]:
    """The `limit-exceeded` issues of a manifest over a limit that the config lowered."""
    found: list[DiscoveryIssue] = []
    if len(tree.files) > limits.max_files:
        found.append(DiscoveryIssue("limit-exceeded", rel, "max_files"))
    if any(digest.size > limits.max_file_bytes for digest in tree.files):
        found.append(DiscoveryIssue("limit-exceeded", rel, "max_file_bytes"))
    return tuple(found)


def _hash_of(
    path: Path, rel: str, ports: Ports, limits: LimitsSection
) -> tuple[TreeManifestLike | None, tuple[DiscoveryIssue, ...]]:
    """The manifest of a folder within the limits, else None and the issues that say why.

    The hasher gets `limits.max_plugin_bytes` as its budget; a `HashRefused` is a `hash-refused`
    issue, and a manifest over a lowered `max_files` or `max_file_bytes` is `limit-exceeded`.
    """
    try:
        tree = ports.hasher.manifest(path, budget_bytes=limits.max_plugin_bytes)
    except HashRefused as refusal:
        return None, (DiscoveryIssue("hash-refused", rel, refusal.reason.value),)
    exceeded = _limit_issues(tree, rel, limits)
    return (None, exceeded) if exceeded else (tree, ())


def _prefixed(tree: TreeManifestLike | None) -> str | None:
    return None if tree is None else _HASH_PREFIX + tree.folder_hash


# --- skills -------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _SkillRead:
    """One skill, the issues it raised and how the frontmatter of its SKILL.md stands."""

    record: SkillRecord
    issues: tuple[DiscoveryIssue, ...]
    hooks: _HooksState


def _skill_file_state(skill_abs: str) -> tuple[str, bool]:
    """How SKILL.md stands in the folder (empty when it is a regular file) and `scripts/`."""
    problem = "missing"
    has_scripts = False
    try:
        with os.scandir(skill_abs) as scan:
            for entry in scan:
                if entry.name == SKILL_MD:
                    problem = "" if entry.is_file(follow_symlinks=False) else "not-regular"
                elif entry.name == _SCRIPTS_DIR:
                    has_scripts = entry.is_dir(follow_symlinks=False)
    except OSError:
        return "io", False
    return problem, has_scripts


def _stage1_issues(stage1: Stage1, rel: str) -> list[DiscoveryIssue]:
    """The issues of one prefix read: bytes that are not text, and a frontmatter name too long."""
    found = [
        DiscoveryIssue("skill-unreadable", rel, _UNREADABLE_REASONS[diagnostic.reason])
        for diagnostic in stage1.diagnostics
        if diagnostic.reason in _UNREADABLE_REASONS
    ]
    if stage1.name is not None and _utf8_too_long(stage1.name):
        found.append(DiscoveryIssue("name-too-long", f"{rel}/{SKILL_MD}", "name"))
    return found


def _read_skill(
    plugin_abs: str,
    plugin_rel: str,
    plugin_label: str,
    dir_name: str,
    ports: Ports,
    limits: LimitsSection,
) -> _SkillRead:
    skill_abs = os.path.join(plugin_abs, _SKILLS_DIR, dir_name)
    rel = f"{plugin_rel}/{_SKILLS_DIR}/{dir_name}"
    issues: list[DiscoveryIssue] = []
    if _too_long(dir_name):
        issues.append(DiscoveryIssue("name-too-long", rel, "skill"))
    problem, has_scripts = _skill_file_state(skill_abs)
    name, description, when_to_use = dir_name, "", None
    lines = 0
    hooks: _HooksState = "absent"
    if problem:
        issues.append(DiscoveryIssue("skill-unreadable", rel, problem))
    else:
        skill_md = os.path.join(skill_abs, SKILL_MD)
        try:
            stage1 = read_stage1(Path(skill_abs))
        except SkillIOError:
            issues.append(DiscoveryIssue("skill-unreadable", rel, "io"))
        else:
            name = stage1.name or dir_name
            description = stage1.description or ""
            when_to_use = stage1.when_to_use
            issues.extend(_stage1_issues(stage1, rel))
        lines, line_problem = _count_lines(skill_md)
        if line_problem:
            issues.append(DiscoveryIssue("skill-unreadable", rel, line_problem))
        hooks = _hooks_state(skill_md)
    tree, hash_issues = _hash_of(Path(skill_abs), rel, ports, limits)
    qualified = qualified_name(plugin_label, name)
    record = SkillRecord(
        name=name,
        qualified=qualified,
        path=rel,
        description=description,
        when_to_use=when_to_use,
        lines=lines,
        has_scripts=has_scripts,
        content_hash=_prefixed(tree),
        listing_chars=listing_chars(qualified, description, when_to_use),
    )
    return _SkillRead(record, (*issues, *hash_issues), hooks)


# --- plugins ------------------------------------------------------------------------------------


def _agent_states(plugin_abs: str, plugin_rel: str) -> list[tuple[str, _HooksState]]:
    """The `agents/*.md` files (suffix in any case) by path from the root, each with its state."""
    folder = os.path.join(plugin_abs, _AGENTS_DIR)
    return [
        (f"{plugin_rel}/{_AGENTS_DIR}/{entry.name}", _hooks_state(entry.path))
        for entry in _entries(folder)
        if entry.name.casefold().endswith(_MARKDOWN_SUFFIX) and entry.is_file(follow_symlinks=False)
    ]


def _command_states(plugin_abs: str, plugin_rel: str) -> list[tuple[str, _HooksState]]:
    """The same for the `.md` files below `commands/`, at any depth.

    Only real folders are entered and only regular files read: a link is never followed (MK-002
    reports it). The walk keeps its own stack, so a deep tree cannot exhaust the recursion.
    """
    found: list[tuple[str, _HooksState]] = []
    pending = [(os.path.join(plugin_abs, _COMMANDS_DIR), f"{plugin_rel}/{_COMMANDS_DIR}")]
    while pending:
        folder, rel = pending.pop()
        for entry in _entries(folder):
            child = f"{rel}/{entry.name}"
            if entry.is_dir(follow_symlinks=False):
                pending.append((entry.path, child))
            elif entry.name.casefold().endswith(_MARKDOWN_SUFFIX) and entry.is_file(
                follow_symlinks=False
            ):
                found.append((child, _hooks_state(entry.path)))
    return found


def _frontmatter_states(
    plugin_abs: str, plugin_rel: str, skills: tuple[_SkillRead, ...]
) -> tuple[tuple[str, _HooksState], ...]:
    """Every skill, agent and command file of a plugin with how its frontmatter stands."""
    return (
        *((f"{read.record.path}/{SKILL_MD}", read.hooks) for read in skills),
        *_agent_states(plugin_abs, plugin_rel),
        *_command_states(plugin_abs, plugin_rel),
    )


def _code_components(
    root_entries: list[os.DirEntry[str]],
    manifest: _Manifest,
    states: tuple[tuple[str, _HooksState], ...],
) -> tuple[str, ...]:
    # A link counts as a folder and as a file: it is never followed to find out which it is.
    # Names are casefolded: a default macOS disk loads `Hooks/` where `hooks/` is looked for.
    dir_names = [
        entry.name.casefold()
        for entry in root_entries
        if entry.is_dir(follow_symlinks=False) or entry.is_symlink()
    ]
    file_names = [
        entry.name.casefold() for entry in root_entries if not entry.is_dir(follow_symlinks=False)
    ]
    hook_files = [path for path, state in states if state != "absent"]
    return detect_code_components(file_names, dir_names, manifest.data, hook_files)


def _tag(name: str | None, version: str | None) -> str | None:
    """`<name>--v<version>` when the name is a plugin name and the version is `X.Y.Z`."""
    if name is None or version is None:
        return None
    if MK_KEBAB.fullmatch(name) is None or len(name) > PLUGIN_NAME_MAX:
        return None
    if _MK_VERSION.fullmatch(version) is None:
        return None
    return f"{name}--v{version}"


def _read_plugin(
    root: Path, placement: _Placement, cfg: MarketConfig, ports: Ports
) -> PluginRecord:
    rel = placement.rel
    plugin_abs = os.path.join(os.fspath(root), *rel.split("/"))
    issues: list[DiscoveryIssue] = []
    if _too_long(placement.name):
        issues.append(DiscoveryIssue("name-too-long", rel, "plugin"))
    manifest = _load_manifest(plugin_abs, rel, cfg.limits.max_config_bytes)
    issues.extend(manifest.issues)
    issues.extend(custom_path_issues(rel, manifest.data))
    tree, hash_issues = _hash_of(Path(plugin_abs), rel, ports, cfg.limits)
    issues.extend(hash_issues)
    label = manifest.name or placement.name
    skills = tuple(
        _read_skill(plugin_abs, rel, label, name, ports, cfg.limits)
        for name in _subfolders(os.path.join(plugin_abs, _SKILLS_DIR))
    )
    for read in skills:
        issues.extend(read.issues)
    states = _frontmatter_states(plugin_abs, rel, skills)
    if not tier_settings(cfg, placement.tier).allow_code_components:
        unreadable = (path for path, state in states if state == "unreadable")
        issues.extend(unreadable_frontmatter_issues(unreadable))
    root_entries = _entries(plugin_abs)
    issues.extend(case_variant_issues(rel, (entry.name for entry in root_entries)))
    has_scripts_dir = any(
        entry.name == _SCRIPTS_DIR and entry.is_dir(follow_symlinks=False) for entry in root_entries
    )
    has_executable = tree is not None and any(digest.executable for digest in tree.files)
    return PluginRecord(
        name=manifest.name,
        dir_name=placement.name,
        version=manifest.version,
        tier=placement.tier,
        area=placement.area,
        path=rel,
        description=manifest.description,
        license=manifest.license,
        maintainers=manifest.maintainers,
        dependencies=manifest.dependencies,
        content_hash=_prefixed(tree),
        tag=_tag(manifest.name, manifest.version),
        has_scripts=has_scripts_dir or has_executable or any(r.record.has_scripts for r in skills),
        code_components=_code_components(root_entries, manifest, states),
        listing_chars=sum(read.record.listing_chars for read in skills),
        skills=tuple(read.record for read in skills),
        symlinks=() if tree is None else tuple(tree.symlinks),
        special=() if tree is None else tuple(tree.special),
        issues=tuple(sorted(issues, key=lambda issue: (issue.path, issue.kind, issue.detail))),
    )


def discover_plugins(root: Path, cfg: MarketConfig, ports: Ports) -> tuple[PluginRecord, ...]:
    """Every plugin folder of the checkout `root`, as records sorted by path.

    Deterministic: the same tree and the same hasher answers give the same tuple. The problems of
    one plugin are on its record; only a folder of the fixed positions that cannot be listed
    raises `LayoutError`.
    """
    records = [_read_plugin(root, placement, cfg, ports) for placement in _placements(root)]
    return tuple(sorted(records, key=lambda record: record.path))

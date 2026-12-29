"""MK-014 evals (S02 section 5.1): the eval cases of a plugin against the minimum of its tier.

For every selected plugin, the manifest is read through `manifest_file`; a plugin whose manifest
cannot be read is MK-004's finding and MK-014 says nothing about it.

- `experimental.evals`, when it is declared as text, must be a relative plain folder inside the
  plugin: no `..`, not absolute, no backslash, no link on the way (every component is judged with
  `lstat`), and it must exist and be a folder. A declaration that breaks this is the only MK-014
  finding of the plugin: the case count of a path nobody may follow is not worth a second error.
  A declaration that is not text is left to MK-004.
- A case is a folder that holds a regular `prompt.md` or `case.yaml` anywhere below the declared
  folder, plus a folder that holds a regular `case.yaml` anywhere below `skills/*/yakiire-evals/`
  (S08 D-S08-2). It counts only with at least one grader: a regular `graders/*.md` file, or a
  non-empty `graders` list in its `case.yaml` (read through `core.strictyaml`, capped). What a
  grader says is S08's business; this check counts their presence.
- The count must reach `min_eval_cases` of the tier, read from the JUDGING configuration `ctx.cfg`.

Nothing is followed through a link: entries are classified with `lstat` semantics, a linked folder
is not entered and a linked `prompt.md` or `case.yaml` marks no case. The walk reads at most
`limits.max_files` entries and a `case.yaml` of at most `limits.max_file_bytes` bytes (and never
more than `MAX_CASE_YAML_BYTES`); a tree past the entry limit is an error, not a silent undercount.

PROPOSAL where the spec is silent: a `case.yaml` that is unreadable, too large or not a YAML
mapping proves no grader, so its folder is not counted; a declared folder that is also (or holds) a
`yakiire-evals` folder counts each case once.

This module is pure: it only reads the checkout, through `os.lstat` and `os.scandir`.
"""

import os
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.redact import redact_text
from yakiire.core.strictyaml import load_mapping
from yakiire.market.checks.issues import plugin_label, unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.config_model import tier_settings
from yakiire.market.manifest_file import MANIFEST_DIR, MANIFEST_FILE, read_plugin_manifest
from yakiire.market.models import PluginRecord
from yakiire.market.report import CheckFinding, Severity, finding
from yakiire.market.safe_io import UnsafeFile, read_regular_file

__all__ = ["EvalsCheck"]

CHECK_ID: Final = "MK-014"
SKILLS_DIR: Final = "skills"
SKILL_EVALS_DIR: Final = "yakiire-evals"
GRADERS_DIR: Final = "graders"
GRADERS_KEY: Final = "graders"
CASE_YAML: Final = "case.yaml"
MAX_CASE_YAML_BYTES: Final = 256 * 1024
MAX_SHOWN_CHARS: Final = 40

_DECLARED_MARKERS: Final = frozenset({"prompt.md", CASE_YAML})
_SKILL_MARKERS: Final = frozenset({CASE_YAML})
_KIND_FILE: Final = "file"
_KIND_DIR: Final = "dir"
_KIND_OTHER: Final = "other"
_EVALS_FIX: Final = (
    "Add eval cases: a folder with prompt.md or case.yaml and at least one grader "
    "(graders/*.md or a graders list in case.yaml)."
)

_Entry = tuple[str, str]
_Pending = tuple[Path, str]


@dataclass(frozen=True, slots=True)
class _Caps:
    """The limits one plugin is read within."""

    entries: int
    yaml_bytes: int


@dataclass(frozen=True, slots=True)
class _Walk:
    """The case folders a walk found, by path relative to the plugin, and what it cost."""

    graded: frozenset[str]
    ungraded: frozenset[str]
    seen: int
    truncated: bool


def _merge(first: _Walk, second: _Walk) -> _Walk:
    return _Walk(
        first.graded | second.graded,
        first.ungraded | second.ungraded,
        first.seen + second.seen,
        first.truncated or second.truncated,
    )


def _kind(entry: os.DirEntry[str]) -> str:
    try:
        if entry.is_symlink():
            return _KIND_OTHER
        if entry.is_dir(follow_symlinks=False):
            return _KIND_DIR
        if entry.is_file(follow_symlinks=False):
            return _KIND_FILE
    except OSError:
        return _KIND_OTHER
    return _KIND_OTHER


def _list_folder(folder: Path, budget: int) -> tuple[tuple[_Entry, ...], bool]:
    """The (name, kind) pairs of a folder sorted by name, and whether `budget` was exceeded."""
    found: list[_Entry] = []
    try:
        with os.scandir(folder) as scan:
            for entry in scan:
                if len(found) >= budget:
                    return tuple(sorted(found)), True
                found.append((entry.name, _kind(entry)))
    except OSError:
        return (), False
    return tuple(sorted(found)), False


def _is_real_folder(path: Path) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def _yaml_has_graders(path: Path, max_bytes: int) -> bool:
    try:
        text = read_regular_file(path, max_bytes=max_bytes).decode("utf-8")
    except (UnsafeFile, UnicodeDecodeError):
        return False
    mapping = load_mapping(text).mapping
    if mapping is None:
        return False
    graders = mapping.get(GRADERS_KEY)
    return isinstance(graders, tuple | list) and len(graders) > 0


def _is_grader_name(name: str) -> bool:
    return len(name) > len(".md") and name.endswith(".md") and not name.startswith(".")


def _has_markdown_file(folder: Path, cap: int) -> bool:
    entries, _ = _list_folder(folder, cap)
    return any(kind == _KIND_FILE and _is_grader_name(name) for name, kind in entries)


def _is_graded(folder: Path, files: frozenset[str], dirs: frozenset[str], caps: _Caps) -> bool:
    if CASE_YAML in files and _yaml_has_graders(folder / CASE_YAML, caps.yaml_bytes):
        return True
    return GRADERS_DIR in dirs and _has_markdown_file(folder / GRADERS_DIR, caps.entries)


def _walk(start: Path, label: str, markers: frozenset[str], caps: _Caps, budget: int) -> _Walk:
    """Every case folder at or below `start`; `label` is the path of `start` in the plugin."""
    graded: set[str] = set()
    ungraded: set[str] = set()
    pending: list[_Pending] = [(start, label)]
    used = 0
    while pending:
        folder, folder_label = pending.pop()
        entries, truncated = _list_folder(folder, budget - used)
        used += len(entries)
        if truncated:
            return _Walk(frozenset(graded), frozenset(ungraded), used, True)
        files = frozenset(name for name, kind in entries if kind == _KIND_FILE)
        dirs = frozenset(name for name, kind in entries if kind == _KIND_DIR)
        if files & markers:
            held = graded if _is_graded(folder, files, dirs, caps) else ungraded
            held.add(folder_label)
        pending.extend((folder / name, f"{folder_label}/{name}") for name in sorted(dirs))
    return _Walk(frozenset(graded), frozenset(ungraded), used, False)


def _skill_walk(plugin_dir: Path, caps: _Caps, budget: int) -> _Walk:
    """The cases below `skills/*/yakiire-evals/` of the plugin."""
    skills = plugin_dir / SKILLS_DIR
    empty = _Walk(frozenset(), frozenset(), 0, False)
    if not _is_real_folder(skills):
        return empty
    entries, truncated = _list_folder(skills, budget)
    total = _Walk(frozenset(), frozenset(), len(entries), truncated)
    for name, kind in entries:
        evals = skills / name / SKILL_EVALS_DIR
        if total.truncated:
            break
        if kind != _KIND_DIR or not _is_real_folder(evals):
            continue
        label = f"{SKILLS_DIR}/{name}/{SKILL_EVALS_DIR}"
        total = _merge(total, _walk(evals, label, _SKILL_MARKERS, caps, budget - total.seen))
    return total


def _declared_value(data: Mapping[str, object]) -> str | None:
    experimental = data.get("experimental")
    if not isinstance(experimental, Mapping):
        return None
    value = experimental.get("evals")
    return value if isinstance(value, str) else None


def _shown(text: str) -> str:
    safe = redact_text(text)
    cut = "".join(char if char.isprintable() else "?" for char in safe[:MAX_SHOWN_CHARS])
    return f"'{cut}...'" if len(safe) > MAX_SHOWN_CHARS else f"'{cut}'"


def _path_parts(value: str) -> tuple[tuple[str, ...], str | None]:
    """The components of a declared path, or why it is not a plain relative path."""
    if not value.strip() or not value.isprintable() or "\\" in value:
        return (), "is not a plain relative folder path"
    if value.startswith("/"):
        return (), "is an absolute path; it must be relative to the plugin"
    parts = tuple(part for part in value.split("/") if part not in ("", "."))
    if ".." in parts:
        return (), "goes up with '..'; it must stay inside the plugin"
    if not parts:
        return (), "must name a folder inside the plugin"
    return parts, None


def _folder_problem(plugin_dir: Path, parts: Sequence[str]) -> str | None:
    """Why the folder cannot be walked: missing, a link on the way, or not a folder."""
    current = plugin_dir
    for part in parts:
        current = current / part
        try:
            mode = os.lstat(current).st_mode
        except (FileNotFoundError, NotADirectoryError):
            return "does not exist"
        except OSError:
            return "cannot be read"
        if stat.S_ISLNK(mode):
            return "goes through a symlink"
        if not stat.S_ISDIR(mode):
            return "is not a folder"
    return None


def _cases(count: int) -> str:
    return "1 eval case" if count == 1 else f"{count} eval cases"


def _declared_finding(record: PluginRecord, declared: str, problem: str) -> CheckFinding:
    return finding(
        CHECK_ID,
        Severity.ERROR,
        f"experimental.evals {_shown(declared)} {problem}",
        plugin=plugin_label(record),
        path=f"{record.path}/{MANIFEST_DIR}/{MANIFEST_FILE}",
        fix='Set experimental.evals to a plain folder inside the plugin, such as "evals".',
    )


def _walk_plugin(plugin_dir: Path, parts: Sequence[str], caps: _Caps) -> _Walk:
    walk = _skill_walk(plugin_dir, caps, caps.entries)
    if not parts or walk.truncated:
        return walk
    declared = _walk(
        plugin_dir.joinpath(*parts),
        "/".join(parts),
        _DECLARED_MARKERS,
        caps,
        caps.entries - walk.seen,
    )
    return _merge(walk, declared)


def _count_findings(
    ctx: CheckContext, record: PluginRecord, parts: Sequence[str]
) -> tuple[CheckFinding, ...]:
    plugin_dir = ctx.root.joinpath(*record.path.split("/"))
    limits = ctx.cfg.limits
    caps = _Caps(limits.max_files, min(MAX_CASE_YAML_BYTES, limits.max_file_bytes))
    walk = _walk_plugin(plugin_dir, parts, caps)
    label = plugin_label(record)
    where = "/".join((record.path, *parts))
    if walk.truncated:
        text = (
            f"the eval folders hold more entries than the limit max_files ({caps.entries}) allows"
        )
        return (finding(CHECK_ID, Severity.ERROR, text, plugin=label, path=where),)
    minimum = tier_settings(ctx.cfg, record.tier).min_eval_cases
    count = len(walk.graded)
    if count >= minimum:
        return ()
    text = (
        f"the plugin has {_cases(count)} with a grader; "
        f"the {record.tier} tier needs at least {minimum}"
    )
    loose = len(walk.ungraded - walk.graded)
    if loose:
        text += f"; {_cases(loose)} without a grader not counted"
    return (finding(CHECK_ID, Severity.ERROR, text, plugin=label, path=where, fix=_EVALS_FIX),)


def _record_findings(ctx: CheckContext, record: PluginRecord) -> tuple[CheckFinding, ...]:
    plugin_dir = ctx.root.joinpath(*record.path.split("/"))
    read = read_plugin_manifest(plugin_dir, max_bytes=ctx.cfg.limits.max_config_bytes)
    if read.data is None:
        return ()
    declared = _declared_value(read.data)
    parts: tuple[str, ...] = ()
    if declared is not None:
        parts, problem = _path_parts(declared)
        if problem is None:
            problem = _folder_problem(plugin_dir, parts)
        if problem is not None:
            return (_declared_finding(record, declared, problem),)
    return _count_findings(ctx, record, parts)


class EvalsCheck:
    """MK-014: a plain declared evals folder, and enough graded cases for the tier."""

    id = "MK-014"
    name = "evals"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for record in ctx.selected:
            found.extend(_record_findings(ctx, record))
        return unique_findings(found)

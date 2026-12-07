"""The plugin side of a scan (S12 5.2, D-S12-3): which folders of a plugin are skills, what the
plugin is called and how the results of its tree and of its skills add up.

A plugin is scanned twice over. Its whole tree is scanned as a plugin (the manifest, the code
components and every file below `skills/` too, so a finding of a skill is also one of the tree),
and each skill folder is scanned as a skill of its own. The two are put together in one
`PluginScanResult` (`combine`): the band is the worst of all of them and the plugin is complete only
when every one of them is.

Which folders are skills (`skill_folders`). The rules are those the lint check follows for a plugin
root, so the two list the same folders (a contract test holds them equal):

1. Only the folder `skills` directly below the plugin root counts. Its name is matched in any
   letter case (a case-insensitive disk loads `Skills`); a `skills` folder anywhere else, or
   inside a skill, is not looked at.
2. A skill is a folder directly below it: `skills/<name>/`, not `skills/<group>/<name>/`.
3. A name that starts with a dot is skipped (`skills/.hidden`). Its files are still scanned, as
   part of the whole tree.
4. The folder must hold an entry named `SKILL.md`, in any letter case, directly inside it. It is
   the name that counts, not the kind of entry: a regular file, a link, a pipe or a device makes a
   skill folder (the scan of that folder then reports the link or the pipe, SCAN-AST-003, and
   never opens it). A folder with that name, or a name that differs in any other way
   (`SKILL.md.bak`), does not.
5. A folder that is itself a link is not a skill: it is never followed or entered, and the scan of
   the whole tree reports it (SCAN-AST-003). The same holds for a `skills` folder that is a link.
6. The folders are taken in the order of the bytes of their names, at most 500
   (`MAX_SKILLS_PER_DIR`); one more makes the plugin incomplete, with the reason
   `skills_truncated`, and only the first 500 get a result. Folders that are not skills do not
   count towards the 500.

The name of a plugin (`manifest_members`, `name_in`) is the `name` of its manifest: first
`.claude-plugin/plugin.json` (the one Claude Code reads), then a `plugin.json` at the root (the one
the MCP detector and the code-component rule read too), each in any letter case, the first one that
gives a name. A manifest that is missing, too large, unreadable, not JSON or not an object, or whose
name is not a string or is only white space, gives none, and the folder's own name is used, as for
a skill with no name. A name is cut at `NAME_MAX` characters and a lone surrogate is shown as its
escape, as every name of a report is.

Standard library only; nothing is compiled at import.
"""

import json
import os
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Final

from yakiire.security.models import (
    MAX_SKILLS_PER_DIR,
    PluginScanResult,
    Recommendation,
    ScanResult,
)
from yakiire.security.names import display_name
from yakiire.security.score import scan_status
from yakiire.security.tree import Listing, Member

SKILLS_FOLDER: Final = "skills"
REASON_SKILLS_TRUNCATED: Final = "skills_truncated"

_SKILL_FILE: Final = "skill.md"
_HIDDEN_PREFIX: Final = "."
_PARTS_OF_A_SKILL_FILE: Final = 3  # skills / <name> / SKILL.md
_MANIFESTS: Final = ((".claude-plugin", "plugin.json"), ("plugin.json",))  # in order of preference
_BAND_RANK: Final = {band: rank for rank, band in enumerate(Recommendation)}


@dataclass(frozen=True, slots=True)
class SkillFolders:
    """The skill folders of a plugin as paths from its root (`skills/one`), in the order they are
    scanned, and whether there were more of them than were kept."""

    paths: tuple[str, ...]
    truncated: bool


# --- which folders are skills ---------------------------------------------------------------------


def skill_folders(listing: Listing, limit: int = MAX_SKILLS_PER_DIR) -> SkillFolders:
    """The skill folders in `listing`, the listing of the whole plugin, by the rules above: at
    most `limit` of them, in the order of the bytes of their names. Raises ValueError for a
    `limit` below 1."""
    if limit < 1:
        raise ValueError(f"limit must be at least 1, got {limit}")
    entries = (*(member.rel for member in listing.members), *listing.symlinks, *listing.special)
    found = {folder for rel in entries if (folder := _skill_folder_of(rel)) is not None}
    ordered = sorted(found, key=os.fsencode)
    return SkillFolders(tuple(ordered[:limit]), len(ordered) > limit)


def _skill_folder_of(rel: str) -> str | None:
    """The folder `skills/<name>` that the entry `rel` is the skill file of, or None."""
    parts = rel.split("/")
    if len(parts) != _PARTS_OF_A_SKILL_FILE:
        return None
    top, name, entry = parts
    if top.casefold() != SKILLS_FOLDER or name.startswith(_HIDDEN_PREFIX):
        return None
    if entry.casefold() != _SKILL_FILE:
        return None
    return f"{top}/{name}"


# --- what a plugin is called ----------------------------------------------------------------------


def manifest_members(listing: Listing) -> tuple[Member, ...]:
    """The files of `listing` that are a plugin manifest, the one in `.claude-plugin` first. Only
    regular files: a link is not a manifest, and is never followed to find a name."""
    return tuple(
        member
        for wanted in _MANIFESTS
        for member in listing.members
        if tuple(part.casefold() for part in member.rel.split("/")) == wanted
    )


def name_in(raw: bytes) -> str | None:
    """The name a manifest gives (as a report shows it), or None when it gives none.

    `raw` is the content of the file. It gives none when it is not JSON (also when it is nested
    too deeply to parse), is not an object, or has no `name` that is a string with something in
    it besides white space.
    """
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    name = document.get("name")
    if not isinstance(name, str):
        return None
    stripped = name.strip()
    return display_name(stripped) if stripped else None


def renamed(result: ScanResult, name: str) -> ScanResult:
    """`result` with `name` as the name of its target, and nothing else changed."""
    return replace(result, target=replace(result.target, name=name))


# --- how the results add up -----------------------------------------------------------------------


def worst(recommendations: Iterable[Recommendation]) -> Recommendation:
    """The band furthest from `SAFE`. Raises ValueError for no band at all: a plugin is never
    called safe because there was nothing to look at."""
    return max(recommendations, key=_BAND_RANK.__getitem__)


def combine(
    plugin: ScanResult, skills: Sequence[ScanResult], reasons: Iterable[str] = ()
) -> PluginScanResult:
    """The result of a plugin: the band is the worst of `plugin` (its whole tree) and `skills`,
    and it is complete when all of them are. `reasons` are what the plugin level could not do (a
    skill folder not scanned): when there are any, the whole-tree result says them too, and is
    incomplete and failed, its band unchanged."""
    tree = _incomplete(plugin, frozenset(reasons))
    bands = (tree.risk.recommendation, *(each.risk.recommendation for each in skills))
    is_complete = tree.completeness.is_complete and all(
        each.completeness.is_complete for each in skills
    )
    return PluginScanResult(worst(bands), is_complete, tree, tuple(skills))


def _incomplete(result: ScanResult, reasons: frozenset[str]) -> ScanResult:
    if not reasons:
        return result
    completeness = result.completeness
    merged = tuple(sorted({*completeness.reasons, *reasons}))
    return replace(
        result,
        completeness=replace(completeness, is_complete=False, reasons=merged),
        risk=replace(result.risk, scan_status=scan_status(result.risk.recommendation, False)),
    )

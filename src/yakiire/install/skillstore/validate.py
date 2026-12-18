"""Spec 5.5 step 1: decide whether a skill folder may be installed, writing nothing.

`validate_skill` reads the folder and either returns what the install needs to know about it or
raises the typed refusal. It runs before the first byte is copied, so a refusal leaves no stage.

Order of the checks: the tree itself (size caps, links, special files), hard links, the Agent
Skills spec (name, frontmatter, size of the frontmatter), the MCP-installing surfaces, then the
overlay collision. The copy engine repeats the structural checks on the bytes it actually opens,
because a folder can change between this call and the copy.

Deviation, flagged: LENS-1 asks to refuse a file with more than one hard link "for local-path
sources". This module has no notion of the source kind, so it refuses for every source unless the
caller passes `allow_hardlinks=True`; the owner may relax the default.
"""

import os
from dataclasses import dataclass
from pathlib import Path

from yakiire.core.folderhash import TreeManifest
from yakiire.core.mcpsurfaces import McpScanLimit, error_surfaces, find_mcp_surfaces
from yakiire.core.skillfmt import parse_skill, spec_errors
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.frontmatter import as_boolean
from yakiire.core.skillfmt.models import ParsedSkill
from yakiire.install.errors import install_error
from yakiire.install.skillstore.hashroles import strict_manifest
from yakiire.install.skillstore.overlay import OVERLAY_PATH, conflict_error, overlay_conflict

OPT_OUT_KEY = "disable-model-invocation"
FRONTMATTER_TOO_LARGE = "frontmatter_too_large"
MCP_WARNING_CODE = "W_MCP_SURFACE"


@dataclass(frozen=True, slots=True)
class SkillNote:
    """A non-blocking remark about a skill that was accepted (a warning code and where)."""

    code: str
    path: str
    message: str


@dataclass(frozen=True, slots=True)
class ValidatedSkill:
    """What a valid folder tells the install: its name, its SOURCE hash, its opt-out switch."""

    name: str
    source_sha256: str
    disable_model_invocation: bool
    notes: tuple[SkillNote, ...] = ()


def validate_skill(src: Path, *, allow_hardlinks: bool = False) -> ValidatedSkill:
    """Validate the skill folder `src`; read-only. Raises an `InstallError` for a refusal."""
    manifest = strict_manifest(src)
    if not allow_hardlinks:
        _refuse_hard_links(src, manifest)
    parsed = _parse(src)
    errors: list[str] = spec_errors(src)
    if errors:
        reason = (
            FRONTMATTER_TOO_LARGE
            if any(item.reason == FRONTMATTER_TOO_LARGE for item in parsed.diagnostics)
            else "spec"
        )
        raise install_error(
            "E_SKILL_INVALID",
            f"{src.name} is not a valid skill: {errors[0]}",
            {"reason": reason, "errors": errors},
        )
    notes = _mcp_notes(src)
    name = (parsed.frontmatter or {}).get("name")
    if not isinstance(name, str):
        raise install_error(
            "E_SKILL_INVALID", f"{src.name} has no skill name", {"reason": "no_name"}
        )
    opt_out = as_boolean((parsed.frontmatter or {}).get(OPT_OUT_KEY)) is True
    if opt_out and overlay_conflict(src):
        raise conflict_error(OVERLAY_PATH)
    return ValidatedSkill(
        name=name,
        source_sha256=manifest.folder_hash,
        disable_model_invocation=opt_out,
        notes=notes,
    )


def _parse(src: Path) -> ParsedSkill:
    try:
        parsed: ParsedSkill = parse_skill(src)
    except SkillIOError as exc:
        raise install_error(
            "E_SKILL_INVALID",
            f"{src.name} cannot be read: {exc}",
            {"reason": "unreadable_skill_md"},
        ) from exc
    return parsed


def _refuse_hard_links(src: Path, manifest: TreeManifest) -> None:
    linked = [digest.rel for digest in manifest.files if os.lstat(src / digest.rel).st_nlink > 1]
    if linked:
        raise install_error(
            "E_SKILL_INVALID",
            f"{src.name} holds a file with more than one hard link: {linked[0]}",
            {"reason": "hardlink", "paths": linked},
        )


def _mcp_notes(src: Path) -> tuple[SkillNote, ...]:
    try:
        found = find_mcp_surfaces(src)
    except McpScanLimit as exc:
        raise install_error("E_SKILL_TOO_LARGE", str(exc), {"reason": "mcp_scan_limit"}) from exc
    except OSError as exc:
        raise install_error(
            "E_SKILL_INVALID",
            f"{src.name} cannot be scanned: {exc.strerror or exc}",
            {"reason": "unreadable_member"},
        ) from exc
    blocking = error_surfaces(found)
    if blocking:
        raise install_error(
            "E_MCP_IN_PLUGIN",
            f"{src.name} installs an MCP server ({blocking[0].path}); the installer refuses it",
            {
                "ban_ids": sorted({surface.id for surface in blocking}),
                "surfaces": [surface.to_dict() for surface in blocking],
            },
        )
    return tuple(
        SkillNote(MCP_WARNING_CODE, surface.path, f"{surface.id}: {surface.kind}")
        for surface in found
    )

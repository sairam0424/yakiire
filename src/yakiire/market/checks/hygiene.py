"""MK-003 hygiene: files a plugin must not carry, and carriage returns the hash would keep.

The folder hash has no ignore list and does not normalise line endings (D-S12-2), so the hygiene
that keeps two checkouts equal is enforced before hashing, by this check:

- names: any file or folder whose name starts with a dot, except `.claude-plugin/` and `.lsp.json`
  (a code component, so MK-009 decides where it may sit), `.DS_Store`, `__pycache__`, `*.pyc` and
  `node_modules`. The list of files is the manifest of the hasher, read through the port. A whole
  offending folder is one finding, at its first offending path.
- line endings: a carriage return (the byte 0x0D, anywhere) in a `SKILL.md`, in
  `.claude-plugin/plugin.json` and, once per area, in the `AREA.yaml` of every area of a selected
  domain plugin (every area with `--all`). D-S02-27 keeps CRLF out by `* text=auto eol=lf`.

A manifest the hasher refuses (`HashRefused`) is not this check's finding: MK-012 reports it, and
the names of that plugin are then not judged. A file that cannot be read for the line-ending test
(a link, too large, gone) is not judged either: MK-002, MK-006 and MK-012 report those.

PROPOSALS where the spec is silent: at most 50 findings of names per plugin, then one finding that
counts the rest, so a hostile tree cannot flood the report; the exceptions `.claude-plugin` and
`.lsp.json` apply to a path segment wherever it sits, as the spec words them.
"""

from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Final

from yakiire.market.checks.issues import plugin_label, unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.ports import FileDigestLike
from yakiire.market.report import CheckFinding, Severity, finding
from yakiire.market.safe_io import UnsafeFile, read_regular_file

__all__ = ["HygieneCheck"]

_ID: Final = "MK-003"
_ALLOWED_DOT: Final = frozenset({".claude-plugin", ".lsp.json"})
_MANIFEST_FILE: Final = ".claude-plugin/plugin.json"
_SKILL_FILE: Final = "SKILL.md"
_AREA_FILE: Final = "AREA.yaml"
_DOMAIN_DIR: Final = "plugins/domain"
_MAX_NAME_FINDINGS: Final = 50
_CARRIAGE_RETURN: Final = b"\r"
_HASH_REFUSED: Final = ("yakiire.core.folderhash", "HashRefused")
_EOL_FIX: Final = (
    "Convert the file to LF line endings and add `* text=auto eol=lf` to .gitattributes."
)


def _is_hash_refused(exc: BaseException) -> bool:
    """Whether `exc` is the hasher's refusal, recognised by where it is defined (no core import)."""
    return any((cls.__module__, cls.__qualname__) == _HASH_REFUSED for cls in type(exc).__mro__)


def _forbidden_reason(segment: str, *, is_last: bool) -> str | None:
    if segment == "node_modules":
        return "a node_modules folder"
    if segment == "__pycache__":
        return "a __pycache__ folder"
    if is_last and segment.endswith(".pyc"):
        return "a compiled Python file (*.pyc)"
    if segment.startswith(".") and segment not in _ALLOWED_DOT:
        return f"the hidden file or folder {segment}"
    return None


def _first_offence(rel: str) -> tuple[str, str] | None:
    """The shortest offending path inside a plugin (and why) for one file of its manifest."""
    segments = rel.split("/")
    for index, segment in enumerate(segments):
        reason = _forbidden_reason(segment, is_last=index == len(segments) - 1)
        if reason is not None:
            return "/".join(segments[: index + 1]), reason
    return None


def _manifest_files(ctx: CheckContext, record: PluginRecord) -> tuple[FileDigestLike, ...] | None:
    try:
        return ctx.ports.hasher.manifest(ctx.root / record.path).files
    except Exception as exc:
        if _is_hash_refused(exc):
            return None
        raise


def _name_findings(record: PluginRecord, files: Iterable[FileDigestLike]) -> list[CheckFinding]:
    offences = {offence for item in files if (offence := _first_offence(item.rel)) is not None}
    ordered = sorted(offences)
    found = [
        finding(
            _ID,
            Severity.ERROR,
            f"the plugin contains {reason}",
            plugin=plugin_label(record),
            path=f"{record.path}/{rel}",
            fix="Remove it from the plugin; the folder hash has no ignore list.",
        )
        for rel, reason in ordered[:_MAX_NAME_FINDINGS]
    ]
    if len(ordered) > _MAX_NAME_FINDINGS:
        found.append(
            finding(
                _ID,
                Severity.ERROR,
                f"{len(ordered) - _MAX_NAME_FINDINGS} more forbidden files or folders",
                plugin=plugin_label(record),
                path=record.path,
            )
        )
    return found


def _line_ending_files(record: PluginRecord, files: Sequence[FileDigestLike] | None) -> list[str]:
    """The files of the plugin whose line endings are judged, relative to the plugin folder."""
    if files is None:
        return [
            _MANIFEST_FILE,
            *(
                f"{skill.path.removeprefix(record.path + '/')}/{_SKILL_FILE}"
                for skill in record.skills
            ),
        ]
    wanted = (item.rel for item in files)
    return sorted(
        rel for rel in wanted if rel == _MANIFEST_FILE or rel.rsplit("/", 1)[-1] == _SKILL_FILE
    )


def _has_carriage_return(path: Path, max_bytes: int) -> bool:
    try:
        return _CARRIAGE_RETURN in read_regular_file(path, max_bytes=max_bytes)
    except UnsafeFile:
        return False


def _crlf_finding(path: str, plugin: str | None) -> CheckFinding:
    name = path.rsplit("/", 1)[-1]
    return finding(
        _ID,
        Severity.ERROR,
        f"{name} has a carriage return (CRLF line endings)",
        plugin=plugin,
        path=path,
        fix=_EOL_FIX,
    )


def _plugin_findings(ctx: CheckContext, record: PluginRecord) -> list[CheckFinding]:
    files = _manifest_files(ctx, record)
    found = [] if files is None else _name_findings(record, files)
    limit = ctx.cfg.limits.max_config_bytes
    for rel in _line_ending_files(record, files):
        if _has_carriage_return(ctx.root / record.path / rel, limit):
            found.append(_crlf_finding(f"{record.path}/{rel}", plugin_label(record)))
    return found


def _areas_to_judge(ctx: CheckContext) -> list[str]:
    areas = {
        record.area
        for record in ctx.selected
        if record.tier is Tier.DOMAIN and record.area is not None
    }
    if ctx.options.all_plugins:
        areas.update(ctx.areas)
    return sorted(areas)


def _area_findings(ctx: CheckContext) -> list[CheckFinding]:
    limit = ctx.cfg.limits.max_config_bytes
    return [
        _crlf_finding(f"{_DOMAIN_DIR}/{area}/{_AREA_FILE}", None)
        for area in _areas_to_judge(ctx)
        if _has_carriage_return(ctx.root / _DOMAIN_DIR / area / _AREA_FILE, limit)
    ]


class HygieneCheck:
    """MK-003: no dot-files, caches or node_modules; no CRLF in SKILL.md, plugin.json, AREA.yaml."""

    id = _ID
    name = "hygiene"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for record in ctx.selected:
            found.extend(_plugin_findings(ctx, record))
        found.extend(_area_findings(ctx))
        return unique_findings(found)

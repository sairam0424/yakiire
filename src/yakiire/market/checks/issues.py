"""The shared plumbing of the layout checks: which check owns which discovery issue, and the scope.

Discovery (`discover`) and the layout scan (`layout.scan_layout`) report problems as
`DiscoveryIssue` records of a closed vocabulary (`models.ISSUE_KINDS`). `ISSUE_KIND_CHECK` says
which check turns each kind into a finding, one check per kind and every kind covered, so a new
kind cannot be added to the vocabulary without the table (a test holds the two together).

`issue_findings(record, check_id)` is the findings of the issues of ONE record that belong to one
check. `scan_findings(ctx, check_id)` is the same for the layout scan of the whole `plugins/` tree,
narrowed to what the run is about: the whole tree when there is no base or `--all` was given, else
the selected plugin folders and the paths the diff touches. Both give one finding per distinct
(path, message), sorted by path, so two sources that see one problem report it once.

This module is pure: it reads no file but the `plugins/` tree through `scan_layout`, which only
uses `lstat`, and it starts no process.
"""

from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType
from typing import Final

from yakiire.market.ci_model import CheckContext
from yakiire.market.layout import scan_layout
from yakiire.market.models import DiscoveryIssue, PluginRecord
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = [
    "ISSUE_KIND_CHECK",
    "finding_of",
    "issue_findings",
    "plugin_label",
    "scan_findings",
    "unique_findings",
]

ISSUE_KIND_CHECK: Final[Mapping[str, str]] = MappingProxyType(
    {
        "layout-invalid": "MK-001",
        "area-missing": "MK-001",
        "symlink": "MK-002",
        "special-file": "MK-002",
        "manifest-missing": "MK-004",
        "manifest-unreadable": "MK-004",
        "manifest-invalid": "MK-004",
        "name-too-long": "MK-004",
        "hash-refused": "MK-012",
        "limit-exceeded": "MK-012",
        "skill-unreadable": "MK-006",
    }
)

_FIXED_TEXT: Final[Mapping[str, str]] = MappingProxyType(
    {
        "area-missing": "the area folder has no AREA.yaml",
        "symlink": "a symlink inside the plugin: links are not hashed and could hide content",
        "special-file": "a special file (pipe, socket or device) inside the plugin",
        "manifest-missing": "the plugin has no .claude-plugin/plugin.json",
    }
)

_DETAIL_TEXT: Final[Mapping[str, str]] = MappingProxyType(
    {
        "too_many_files": "too many files",
        "file_too_large": "a file has too many bytes",
        "tree_too_large": "the folder has too many bytes",
        "hash_budget_exhausted": "the bytes budget of the hash ran out",
        "unreadable_member": "a file could not be read",
        "unlistable": "a folder could not be listed",
        "max_files": "more files than the limit max_files allows",
        "max_file_bytes": "a file has more bytes than the limit max_file_bytes allows",
        "missing": "the folder has no SKILL.md",
        "not-regular": "SKILL.md is not a regular file",
    }
)

_KIND_PREFIX: Final[Mapping[str, str]] = MappingProxyType(
    {
        "layout-invalid": "the path breaks the plugin layout",
        "manifest-unreadable": "plugin.json cannot be read",
        "manifest-invalid": "plugin.json has an invalid key",
        "name-too-long": "a name is longer than 255 UTF-8 bytes",
        "hash-refused": "the folder hash was refused",
        "limit-exceeded": "a configured limit is exceeded",
        "skill-unreadable": "a skill cannot be read",
    }
)

_FIXES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "MK-001": "Move the file or folder to a valid place under plugins/.",
        "MK-002": "Replace the link with a regular file or remove it.",
        "MK-006": "Give every skills/<name>/ folder a SKILL.md regular file.",
        "MK-012": "Remove files or shrink the plugin until the folder can be hashed.",
    }
)


def plugin_label(record: PluginRecord) -> str:
    """The name a finding shows for a plugin: its manifest name, else its folder name."""
    return record.name or record.dir_name


def issue_text(issue: DiscoveryIssue) -> str:
    """The one-line message of a discovery issue; the detail is part of it where it says more."""
    fixed = _FIXED_TEXT.get(issue.kind)
    if fixed is not None:
        return fixed
    detail = _DETAIL_TEXT.get(issue.detail, issue.detail)
    prefix = _KIND_PREFIX[issue.kind]
    return f"{prefix}: {detail}" if detail else prefix


def finding_of(issue: DiscoveryIssue, check_id: str, plugin: str | None = None) -> CheckFinding:
    """The error finding of one discovery issue for `check_id`."""
    return finding(
        check_id,
        Severity.ERROR,
        issue_text(issue),
        plugin=plugin,
        path=issue.path,
        fix=_FIXES.get(check_id),
    )


def unique_findings(items: Iterable[CheckFinding]) -> tuple[CheckFinding, ...]:
    """The findings without repeats of (path, message), sorted by path and message."""
    seen: dict[tuple[str, str], CheckFinding] = {}
    for item in items:
        seen.setdefault((item.path or "", item.message), item)
    return tuple(seen[key] for key in sorted(seen))


def issue_findings(record: PluginRecord, check_id: str) -> tuple[CheckFinding, ...]:
    """An error finding for each issue of `record` whose kind belongs to `check_id`."""
    return unique_findings(
        finding_of(issue, check_id, plugin_label(record))
        for issue in record.issues
        if ISSUE_KIND_CHECK[issue.kind] == check_id
    )


def _touched(ctx: CheckContext) -> tuple[str, ...]:
    return (*(plugin.path for plugin in ctx.selected), *(entry.path for entry in ctx.diff_paths))


def _related(path: str, other: str) -> bool:
    return path == other or path.startswith(other + "/") or other.startswith(path + "/")


def _in_scope(ctx: CheckContext, issue: DiscoveryIssue, touched: Sequence[str]) -> bool:
    if ctx.base is None or ctx.options.all_plugins:
        return True
    return any(_related(issue.path, other) for other in touched)


def scan_findings(ctx: CheckContext, check_id: str) -> tuple[CheckFinding, ...]:
    """The findings of `check_id` from the layout scan of the checkout, within the run's scope."""
    touched = _touched(ctx)
    return unique_findings(
        finding_of(issue, check_id)
        for issue in scan_layout(ctx.root)
        if ISSUE_KIND_CHECK[issue.kind] == check_id and _in_scope(ctx, issue, touched)
    )

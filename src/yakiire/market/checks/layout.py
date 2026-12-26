"""MK-001 layout, MK-002 no-symlinks, MK-006 skills and MK-012 hash-caps (S02 section 5.1).

Four small checks over the records of the selected plugins and the layout scan of the checkout:

- MK-001 (`LayoutCheck`): the `layout-invalid` and `area-missing` issues of the records and of the
  scan, a plugin whose folder name is not its `plugin.json` name, and a domain plugin whose area
  has no `AREA.yaml`.
- MK-002 (`SymlinkCheck`): every link and every special file inside a plugin. The folder hash
  skips both, so one left in place would hide content from the hash. Also every submodule entry
  (gitlink) under `plugins/` in the tree of the judged head (`ctx.head`), whatever the run
  selected: its content is never read, hashed or scanned. With no git runner there is no tree to
  list and nothing is added; a git error ends the run.
- MK-006 (`SkillsCheck`): a plugin has at least one `skills/<s>/SKILL.md`, and every folder below
  `skills/` has a `SKILL.md` that is a regular file (`skill-unreadable` issues, and the empty case).
- MK-012 (`HashCapsCheck`): the folder hash was refused, or a configured limit is exceeded; the
  message says whether it was files or bytes.

Every finding is an error. A check returns findings for bad plugin content and never raises for
it; a `LayoutError` of the scan is a `MarketError` and ends the run unchanged.

PROPOSAL where the spec is silent: a plugin whose `plugin.json` has no name is not reported as a
name mismatch (MK-004 reports the missing name); the area-level finding carries no plugin name,
so the record rule and the scan, which see the same area, report it once.
"""

from collections.abc import Sequence

from yakiire.market.checks.issues import (
    finding_of,
    issue_findings,
    plugin_label,
    scan_findings,
    unique_findings,
)
from yakiire.market.ci_model import CheckContext
from yakiire.market.gitlinks import plugin_gitlinks
from yakiire.market.models import DiscoveryIssue, PluginRecord, Tier
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = ["HashCapsCheck", "LayoutCheck", "SkillsCheck", "SymlinkCheck"]

_DOMAIN_DIR = "plugins/domain"
_NO_SKILL_FILE = frozenset({"missing", "not-regular", "io"})


def _name_mismatch(record: PluginRecord) -> tuple[CheckFinding, ...]:
    if record.name is None or record.name == record.dir_name:
        return ()
    return (
        finding(
            "MK-001",
            Severity.ERROR,
            f"the folder is named {record.dir_name} but plugin.json says {record.name}",
            plugin=plugin_label(record),
            path=record.path,
            fix="Rename the folder or the name in plugin.json so that the two are equal.",
        ),
    )


def _area_without_file(ctx: CheckContext, record: PluginRecord) -> tuple[CheckFinding, ...]:
    if record.tier is not Tier.DOMAIN or record.area is None or record.area in ctx.areas:
        return ()
    missing = DiscoveryIssue("area-missing", f"{_DOMAIN_DIR}/{record.area}", "")
    return (finding_of(missing, "MK-001"),)


class LayoutCheck:
    """MK-001: valid path classes, the folder is the plugin name, a domain area has AREA.yaml."""

    id = "MK-001"
    name = "layout"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for record in ctx.selected:
            found.extend(issue_findings(record, self.id))
            found.extend(_name_mismatch(record))
            found.extend(_area_without_file(ctx, record))
        found.extend(scan_findings(ctx, self.id))
        return unique_findings(found)


def _gitlink_findings(ctx: CheckContext) -> tuple[CheckFinding, ...]:
    git = ctx.ports.git
    if git is None:
        return ()
    return tuple(
        finding(
            "MK-002",
            Severity.ERROR,
            "a submodule (gitlink) under plugins/: its content is never read, hashed or scanned",
            plugin=None,
            path=path,
            fix="Remove the submodule and commit the files as regular files.",
        )
        for path in plugin_gitlinks(git.ls_tree(ctx.head))
    )


class SymlinkCheck:
    """MK-002: no symlink and no special file inside a plugin, no gitlink under plugins/."""

    id = "MK-002"
    name = "no-symlinks"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for record in ctx.selected:
            label = plugin_label(record)
            found.extend(issue_findings(record, self.id))
            for rel in record.symlinks:
                found.append(
                    finding_of(
                        DiscoveryIssue("symlink", f"{record.path}/{rel}", ""), self.id, label
                    )
                )
            for rel in record.special:
                found.append(
                    finding_of(
                        DiscoveryIssue("special-file", f"{record.path}/{rel}", ""), self.id, label
                    )
                )
        found.extend(scan_findings(ctx, self.id))
        found.extend(_gitlink_findings(ctx))
        return unique_findings(found)


def _has_skill_file(record: PluginRecord) -> bool:
    broken = {
        issue.path
        for issue in record.issues
        if issue.kind == "skill-unreadable" and issue.detail in _NO_SKILL_FILE
    }
    return any(skill.path not in broken for skill in record.skills)


class SkillsCheck:
    """MK-006: at least one skills/<s>/SKILL.md, and a SKILL.md in every skills subfolder."""

    id = "MK-006"
    name = "skills"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for record in ctx.selected:
            found.extend(issue_findings(record, self.id))
            if not _has_skill_file(record):
                found.append(
                    finding(
                        self.id,
                        Severity.ERROR,
                        "the plugin has no skills/<name>/SKILL.md",
                        plugin=plugin_label(record),
                        path=f"{record.path}/skills",
                        fix="Add at least one skill folder with a SKILL.md.",
                    )
                )
        return unique_findings(found)


class HashCapsCheck:
    """MK-012: the folder hash was refused or a configured file or byte limit is exceeded."""

    id = "MK-012"
    name = "hash-caps"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for record in ctx.selected:
            found.extend(issue_findings(record, self.id))
        return unique_findings(found)

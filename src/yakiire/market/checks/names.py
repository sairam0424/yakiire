"""MK-005 names (S02 section 5.1, decision D-S02-19): plugin names are global and never reused.

For every selected plugin:

- its name is unique across ALL plugins at head (`ctx.plugins`, not only the selected ones), tiers
  included, so `core/demo` and `domain/x/demo` collide. Names are compared ignoring case, because
  `Demo` and `demo` would be two folders on a case-sensitive disk and one on a Mac;
- its name is not in `retired.yaml`: a retired name is never reused. The list read at head
  (`ctx.retired`) is judged together with the list read at the base (`ctx.base_retired`), so a pull
  request cannot free a name by deleting its entry in the same change (PROPOSAL; the unit text
  names only `ctx.retired`);
- its skill names are unique inside the plugin, again ignoring case, because skills are namespaced
  as `plugin:skill` and two of the same name would shadow each other.

A plugin whose manifest has no usable name is not judged for its name (MK-004 says so); its skills
still are. Reserved names and prefixes are MK-004. Every finding is an error.

This module is pure: it reads nothing from disk.
"""

from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType
from typing import Final

from yakiire.market.area import RetiredEntry
from yakiire.market.checks.issues import plugin_label, unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.models import PluginRecord, SkillRecord
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = ["NamesCheck"]

CHECK_ID: Final = "MK-005"


def _by_folded_name(plugins: Iterable[PluginRecord]) -> Mapping[str, tuple[PluginRecord, ...]]:
    groups: dict[str, tuple[PluginRecord, ...]] = {}
    for plugin in plugins:
        if plugin.name is not None:
            key = plugin.name.casefold()
            groups[key] = (*groups.get(key, ()), plugin)
    return MappingProxyType(groups)


def _retired_by_folded_name(ctx: CheckContext) -> Mapping[str, RetiredEntry]:
    entries = (*ctx.retired.entries, *(ctx.base_retired.entries if ctx.base_retired else ()))
    folded: dict[str, RetiredEntry] = {}
    for entry in entries:
        folded.setdefault(entry.name.casefold(), entry)
    return MappingProxyType(folded)


def _duplicate_name_findings(
    record: PluginRecord, name: str, same_name: Iterable[PluginRecord]
) -> tuple[CheckFinding, ...]:
    others = sorted(plugin.path for plugin in same_name if plugin.path != record.path)
    if not others:
        return ()
    return (
        finding(
            CHECK_ID,
            Severity.ERROR,
            f"plugin name {name} is also the name of {', '.join(others)} "
            "(names are compared ignoring case)",
            plugin=plugin_label(record),
            path=record.path,
            fix="Give one of the plugins another name; plugin names are unique across all tiers.",
        ),
    )


def _retired_findings(
    record: PluginRecord, name: str, entry: RetiredEntry | None
) -> tuple[CheckFinding, ...]:
    if entry is None:
        return ()
    fix = (
        f"Use {entry.replaced_by}, which replaced it."
        if entry.replaced_by
        else "Choose a name that was never used."
    )
    return (
        finding(
            CHECK_ID,
            Severity.ERROR,
            f"plugin name {name} was retired on {entry.retired_at.isoformat()} "
            "and a retired name is never reused",
            plugin=plugin_label(record),
            path=record.path,
            fix=fix,
        ),
    )


def _folder_name(skill: SkillRecord) -> str:
    return skill.path.rsplit("/", 1)[-1]


def _skill_findings(record: PluginRecord) -> tuple[CheckFinding, ...]:
    groups: dict[str, tuple[SkillRecord, ...]] = {}
    for skill in record.skills:
        key = skill.name.casefold()
        groups[key] = (*groups.get(key, ()), skill)
    found: list[CheckFinding] = []
    for group in groups.values():
        if len(group) < 2:
            continue
        ordered = sorted(group, key=lambda skill: skill.path)
        folders = ", ".join(_folder_name(skill) for skill in ordered)
        found.append(
            finding(
                CHECK_ID,
                Severity.ERROR,
                f"skill name {ordered[0].name} is used by {len(ordered)} skill folders "
                f"of this plugin ({folders}); names are compared ignoring case",
                plugin=plugin_label(record),
                path=ordered[0].path,
                fix="Give every skill of the plugin its own name.",
            )
        )
    return tuple(found)


class NamesCheck:
    """MK-005: unique plugin names across tiers, no retired name, unique skill names per plugin."""

    id = CHECK_ID
    name = "names"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        plugins = _by_folded_name(ctx.plugins)
        retired = _retired_by_folded_name(ctx)
        found: list[CheckFinding] = []
        for record in ctx.selected:
            if record.name is not None:
                key = record.name.casefold()
                found.extend(_duplicate_name_findings(record, record.name, plugins.get(key, ())))
                found.extend(_retired_findings(record, record.name, retired.get(key)))
            found.extend(_skill_findings(record))
        return unique_findings(found)

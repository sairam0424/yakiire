"""MK-013 dependencies (S02 section 5.1 and decision D-S02-12): dependencies stay inside the market.

For every selected plugin the `dependencies` of its `plugin.json` are read again through
`manifest_file` (`PluginRecord.dependencies` keeps only `name` or `name@marketplace` strings and
loses the versions). An item is a name string or an object `{name, version?, marketplace?}`, and
each item must satisfy:

- the target exists among all plugins at head (`ctx.plugins`, not only the selected ones);
- the tier rank of the target is at least the rank of the dependent (`models.TIER_RANK`: always-on
  3, core 2, domain 1), so an always-on plugin never pulls in a domain plugin;
- the dependency is not cross-marketplace: an object with a `marketplace` key, or any name with an
  `@`, is an error;
- a `version` is a range of the conservative grammar below.

The head graph has no cycle: one finding per cycle (per strongly connected group of plugins),
listing the member names sorted, and only for a cycle with at least one selected member. The graph
is built from the discovered records, so a plugin that is not selected is not read again.

The range grammar (`range_is_allowed`) is a subset chosen so that every accepted range is testable;
it is stricter than the npm-semver ranges Claude Code accepts (`^2.0.0-0` is rejected here, with a
message that lists the allowed forms). The whole text is capped at `MAX_RANGE_CHARS` characters
BEFORE any matching, then split on single spaces, and each token must `fullmatch` `MK_RANGE_TOKEN`:
every quantifier is bounded and none is nested, so the match is linear and a hostile 1 MiB range
costs one length comparison.

What `plugin.json` that cannot be read, or a `dependencies` that is not a list, or a `version` that
is not text, gives is left to MK-004; nothing is reported twice.

This module is pure: it reads only `.claude-plugin/plugin.json`, through `manifest_file`.
"""

import re
from collections.abc import Mapping, Sequence
from typing import Final

from yakiire.core.redact import redact_text
from yakiire.market.checks.issues import plugin_label, unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.manifest_file import MANIFEST_DIR, MANIFEST_FILE, read_plugin_manifest
from yakiire.market.models import TIER_RANK, PluginRecord
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = [
    "ALLOWED_RANGE_FORMS",
    "MAX_RANGE_CHARS",
    "MK_RANGE_TOKEN",
    "DepsCheck",
    "range_is_allowed",
]

CHECK_ID: Final = "MK-013"

MAX_RANGE_CHARS: Final = 256
MAX_SHOWN_CHARS: Final = 40
ALLOWED_RANGE_FORMS: Final = (
    "X.Y.Z, =X.Y.Z, ^V, ~V, >=V, >V, <=V or <V (V is X, X.Y or X.Y.Z), joined by single spaces"
)

MK_RANGE_TOKEN: Final = re.compile(
    r"\d{1,9}\.\d{1,9}\.\d{1,9}"
    r"|=\d{1,9}\.\d{1,9}\.\d{1,9}"
    r"|(?:\^|~|>=|>|<=|<)\d{1,9}(?:\.\d{1,9}){0,2}",
    re.ASCII,
)

_Problem = tuple[str, str]
_CROSS_MARKETPLACE_FIX: Final = "Depend only on plugins of this marketplace, by their plain name."
_NAME_FIX: Final = "Write each dependency as a plugin name or as an object with a name."
_RANGE_FIX: Final = f"Write the range with the allowed forms: {ALLOWED_RANGE_FORMS}."


def range_is_allowed(text: str) -> bool:
    """Whether `text` is a range of the conservative grammar: tokens of single spaces, capped."""
    if len(text) > MAX_RANGE_CHARS:
        return False
    return all(MK_RANGE_TOKEN.fullmatch(token) is not None for token in text.split(" "))


def _shown(text: str) -> str:
    safe = redact_text(text)
    cut = safe[:MAX_SHOWN_CHARS]
    return f"'{cut}...'" if len(safe) > MAX_SHOWN_CHARS else f"'{cut}'"


def _plugins_by_name(plugins: Sequence[PluginRecord]) -> Mapping[str, PluginRecord]:
    """The head plugin of each name; where MK-005 sees a duplicate, the first by path."""
    found: dict[str, PluginRecord] = {}
    for record in sorted(plugins, key=lambda item: item.path):
        if record.name is not None:
            found.setdefault(record.name, record)
    return found


def _target_problems(
    name: str, record: PluginRecord, by_name: Mapping[str, PluginRecord]
) -> tuple[_Problem, ...]:
    target = by_name.get(name)
    if target is None:
        return (
            (
                f"dependency {_shown(name)} is not a plugin of this marketplace",
                "Depend on a plugin that exists at head, or remove the dependency.",
            ),
        )
    if TIER_RANK[target.tier] >= TIER_RANK[record.tier]:
        return ()
    return (
        (
            f"{record.tier.value} plugin depends on {target.tier.value} plugin {_shown(name)}; "
            "a dependency must have the same tier or a higher one (domain, core, always-on)",
            "Depend on a plugin of the same or a higher tier, or move this plugin down a tier.",
        ),
    )


def _range_problems(index: int, version: object) -> tuple[_Problem, ...]:
    if not isinstance(version, str) or range_is_allowed(version):
        return ()
    return (
        (
            f"dependencies[{index}].version {_shown(version)} is not an allowed range; "
            f"allowed forms are {ALLOWED_RANGE_FORMS}",
            _RANGE_FIX,
        ),
    )


def _item_name(item: object) -> tuple[str | None, bool, object]:
    """The name, whether the item names a marketplace, and the version of one dependency item."""
    if isinstance(item, str):
        return item, "@" in item, None
    if isinstance(item, Mapping):
        name = item.get("name")
        return (
            name if isinstance(name, str) else None,
            "marketplace" in item or (isinstance(name, str) and "@" in name),
            item.get("version"),
        )
    return None, False, None


def _item_problems(
    index: int, item: object, record: PluginRecord, by_name: Mapping[str, PluginRecord]
) -> tuple[_Problem, ...]:
    name, is_cross, version = _item_name(item)
    if not name:
        return ((f"dependencies[{index}] has no plugin name", _NAME_FIX),)
    if is_cross:
        return (
            (
                f"dependency {_shown(name)} points to another marketplace; "
                "dependencies stay inside this marketplace",
                _CROSS_MARKETPLACE_FIX,
            ),
            *_range_problems(index, version),
        )
    return (*_target_problems(name, record, by_name), *_range_problems(index, version))


def _record_findings(
    ctx: CheckContext, record: PluginRecord, by_name: Mapping[str, PluginRecord]
) -> tuple[CheckFinding, ...]:
    plugin_dir = ctx.root.joinpath(*record.path.split("/"))
    read = read_plugin_manifest(plugin_dir, max_bytes=ctx.cfg.limits.max_config_bytes)
    value = None if read.data is None else read.data.get("dependencies")
    if not isinstance(value, list):
        return ()
    path = f"{record.path}/{MANIFEST_DIR}/{MANIFEST_FILE}"
    return tuple(
        finding(
            CHECK_ID,
            Severity.ERROR,
            message,
            plugin=plugin_label(record),
            path=path,
            fix=fix,
        )
        for index, item in enumerate(value)
        for message, fix in _item_problems(index, item, record, by_name)
    )


# --- cycles -------------------------------------------------------------------------------------


def _graph(plugins: Sequence[PluginRecord]) -> Mapping[str, frozenset[str]]:
    """The head graph: plugin name to the names it depends on inside this marketplace."""
    edges: dict[str, set[str]] = {}
    for record in plugins:
        if record.name is not None:
            edges.setdefault(record.name, set()).update(
                dep for dep in record.dependencies if "@" not in dep
            )
    names = frozenset(edges)
    return {name: frozenset(targets & names) for name, targets in edges.items()}


def _components(graph: Mapping[str, frozenset[str]]) -> tuple[tuple[str, ...], ...]:
    """The strongly connected groups (Tarjan, with an explicit stack), members sorted."""
    order: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    groups: list[tuple[str, ...]] = []
    for start in sorted(graph):
        if start in order:
            continue
        order[start] = low[start] = len(order)
        stack.append(start)
        on_stack.add(start)
        work = [(start, iter(sorted(graph[start])))]
        while work:
            node, children = work[-1]
            child = next(children, None)
            if child is None:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[node])
                if low[node] == order[node]:
                    members: list[str] = []
                    while not members or members[-1] != node:
                        members.append(stack.pop())
                        on_stack.discard(members[-1])
                    groups.append(tuple(sorted(members)))
            elif child not in order:
                order[child] = low[child] = len(order)
                stack.append(child)
                on_stack.add(child)
                work.append((child, iter(sorted(graph[child]))))
            elif child in on_stack:
                low[node] = min(low[node], order[child])
    return tuple(groups)


def _cycle_findings(ctx: CheckContext) -> tuple[CheckFinding, ...]:
    graph = _graph(ctx.plugins)
    selected = {record.name: record for record in sorted(ctx.selected, key=lambda r: r.path)}
    found: list[CheckFinding] = []
    for members in _components(graph):
        cyclic = len(members) > 1 or members[0] in graph[members[0]]
        chosen = [selected[name] for name in members if name in selected]
        if not cyclic or not chosen:
            continue
        shown = ", ".join(redact_text(name)[:MAX_SHOWN_CHARS] for name in members)
        text = (
            f"plugin {shown} depends on itself"
            if len(members) == 1
            else f"plugins {shown} depend on each other in a cycle"
        )
        found.append(
            finding(
                CHECK_ID,
                Severity.ERROR,
                text,
                plugin=plugin_label(chosen[0]),
                path=chosen[0].path,
                fix="Remove one dependency of the cycle.",
            )
        )
    return tuple(found)


class DepsCheck:
    """MK-013: dependencies exist, point up or level in tier, stay local, have simple ranges."""

    id = CHECK_ID
    name = "dependencies"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        by_name = _plugins_by_name(ctx.plugins)
        found: list[CheckFinding] = []
        for record in ctx.selected:
            found.extend(_record_findings(ctx, record, by_name))
        found.extend(_cycle_findings(ctx))
        return unique_findings(found)

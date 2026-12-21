"""The two views of a `SkillMeasures`: the small-group floor and the text of the owner CLI (S05).

`present(m, surface)` returns a new dict of the measures for a surface. The `'owner'` surface is
the CLI reading the local database (file access is the credential) and shows exact counts. The
`'public'` surface is every non-owner reader (the JSON API, the dashboards) and applies the floor
of D-S05-22: a user-count field below `measures.MIN_GROUP` becomes the string `'<3'`, and so does
every ratio built from such a count, because a visible ratio times a visible denominator would give
the hidden count back.

* user-count fields: `users`, `retained_users`, `active_users`, `installs_active`,
  `installs_new`, `installs_removed`, `adopters` and the `users` of every row of `versions`. Zero
  counts as below the floor (the rule is a plain `value < MIN_GROUP`); exactly `MIN_GROUP` stays.
* ratios and their inputs: `reach` from `users` and `active_users`, `retention_rate` from
  `retained_users` and `users`, `adoption` from `adopters` and `installs_active` (D10: `adopters`
  is the adoption numerator, so the view hides it with the ratio). A ratio is hidden when ANY of
  its inputs is below the floor.
* a None count or a None ratio stays None (no data is not a small group); a ratio that is None
  stays None even when its inputs are small.
* everything else stays: invocation counts, `sessions`, `sessions_both` of the co-use pairs, the
  error and cost statistics, `share_on_latest` and the identity keys.

`render_text(m)` renders the owner view in the layout of spec 4.1, one line per measure group.
Every string that came from the database (skill key, agent and team, qualities, versions, tool and
model names, co-use skills) is printed through `core.terminal.printable` (S05-12). A measure that
is None prints `n/a`, never 0; an empty tools, models, versions or agent map also prints `n/a`
(no data), an empty co-use list prints `none` (no pair reached `MIN_SUPPORT` sessions). Layout
choices where 4.1 is silent are PROPOSALS: the team is added to the header when it is not `'*'`;
tools, models and agents are ordered by `(-count, name)` and agents by name so a stored window
(whose JSON keys are sorted) prints like a fresh one; several co-use pairs are joined by `; `;
a latest version without an invocation is added to the versions line as `<v> 0 (<share>, latest)`;
the absolute context, the load time and the cost sums are not part of the 4.1 layout and are not
printed. The text has no trailing newline.

Both functions are read only: they build new objects and never mutate their argument.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final, Literal

from yakiire.core.terminal import printable
from yakiire.telemetry.measures import ANY, MIN_GROUP, RETENTION_DAYS, SkillMeasures, make_window

Surface = Literal["owner", "public"]

HIDDEN: Final[str] = f"<{MIN_GROUP}"
NOT_AVAILABLE: Final[str] = "n/a"
NONE_TEXT: Final[str] = "none"

_COUNT_KEYS: Final[tuple[str, ...]] = (
    "users",
    "retained_users",
    "active_users",
    "installs_active",
    "installs_new",
    "installs_removed",
    "adopters",
)
# each ratio with the counts it is built from
_RATIO_INPUTS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "reach": ("users", "active_users"),
        "retention_rate": ("retained_users", "users"),
        "adoption": ("adopters", "installs_active"),
    }
)
_LABEL_WIDTH: Final[int] = 10
_TOOLS_GAP: Final[str] = " " * 8
_VERSIONS_GAP: Final[str] = " " * 3


def _is_small(value: object) -> bool:
    """True for an integer count below `MIN_GROUP`; None, floats and strings are not counts."""
    return isinstance(value, int) and not isinstance(value, bool) and value < MIN_GROUP


def _floor_version(row: object) -> object:
    """A copy of one `versions` row with its `users` count floored."""
    if not isinstance(row, Mapping):
        return row
    return {**row, "users": HIDDEN} if _is_small(row.get("users")) else dict(row)


def _floor(data: Mapping[str, object]) -> dict[str, object]:
    """A new mapping where the small user counts and the ratios built from them are `'<3'`."""
    hidden_counts = {key: HIDDEN for key in _COUNT_KEYS if _is_small(data.get(key))}
    hidden_ratios = {
        ratio: HIDDEN
        for ratio, inputs in _RATIO_INPUTS.items()
        if data.get(ratio) is not None and any(_is_small(data.get(name)) for name in inputs)
    }
    versions = data.get("versions")
    floored = (
        {"versions": [_floor_version(row) for row in versions]}
        if isinstance(versions, list)
        else {}
    )
    return {**data, **hidden_counts, **hidden_ratios, **floored}


def present(m: SkillMeasures, surface: Surface) -> dict[str, object]:
    """The measures of `m` for `surface`: exact for `'owner'`, floored for `'public'`.

    The result is a new dict whose nested lists and dicts are copies, so a caller can edit it
    without touching `m`. Any other surface is a `ValueError`.
    """
    if surface not in ("owner", "public"):
        raise ValueError("surface must be 'owner' or 'public'")
    exact = copy.deepcopy(m.as_dict())
    return exact if surface == "owner" else _floor(exact)


def _text(value: object) -> str:
    """A database-sourced value as printable text."""
    return printable(str(value))


def _num(value: object, spec: str = "") -> str:
    """A number formatted by `spec`; None is `n/a`; anything else is shown as printable text."""
    if value is None:
        return NOT_AVAILABLE
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return _text(value)
    return format(value, spec)


def _mappings(value: object) -> list[Mapping[str, object]]:
    """The mapping items of a list; anything that is not a list holds none."""
    return [row for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def _counts(value: object) -> list[tuple[str, int]]:
    """The `(name, count)` pairs of a mapping by `(-count, name)`; non-integer counts drop."""
    if not isinstance(value, Mapping):
        return []
    pairs = [
        (str(name), count)
        for name, count in value.items()
        if isinstance(count, int) and not isinstance(count, bool)
    ]
    return sorted(pairs, key=lambda pair: (-pair[1], pair[0]))


def _line(label: str, body: str) -> str:
    return f"{label:<{_LABEL_WIDTH}} {body}"


def _all_none(data: Mapping[str, object], *keys: str) -> bool:
    return all(data.get(key) is None for key in keys)


def _header(m: SkillMeasures, start_day: str) -> str:
    team = "" if m.team == ANY else f"  team {_text(m.team)}"
    return (
        f"{_text(m.skill_key)}  window {_text(start_day)}..{_text(m.window_end)} "
        f"({m.window_days}d)  agent {_text(m.agent)}{team}  quality {_text(m.quality)}"
    )


def _usage(d: Mapping[str, object]) -> str:
    return (
        f"{_num(d.get('invocations'))} (agent {_num(d.get('inv_agent'))}, "
        f"user {_num(d.get('inv_user'))}, nested {_num(d.get('inv_nested'))})  "
        f"users {_num(d.get('users'))}"
    )


def _retention(d: Mapping[str, object]) -> str:
    return (
        f"{_num(d.get('retained_users'))} of {_num(d.get('users'))} users on "
        f">={RETENTION_DAYS} days  rate {_num(d.get('retention_rate'), '.2f')}"
    )


def _reach(d: Mapping[str, object]) -> str:
    return (
        f"{_num(d.get('reach'), '.2f')} ({_num(d.get('users'))} of "
        f"{_num(d.get('active_users'))} active users)"
    )


def _co_use(d: Mapping[str, object]) -> str:
    if d.get("co_use") is None:
        return NOT_AVAILABLE
    pairs = [
        f"{_text(row.get('skill'))}: {_num(row.get('sessions_both'))} sessions, "
        f"jaccard {_num(row.get('jaccard'), '.2f')}"
        for row in _mappings(d.get("co_use"))
    ]
    return "; ".join(pairs) if pairs else NONE_TEXT


def _cost(d: Mapping[str, object]) -> str:
    if _all_none(d, "cost_mean_micros", "cost_p50_micros", "cost_p90_micros"):
        return NOT_AVAILABLE
    return (
        f"mean {_num(d.get('cost_mean_micros'), '.1f')} micros  "
        f"p50 {_num(d.get('cost_p50_micros'))}  p90 {_num(d.get('cost_p90_micros'))}"
    )


def _context(d: Mapping[str, object]) -> str:
    if _all_none(d, "ctx_added_p50", "ctx_added_mean"):
        return NOT_AVAILABLE
    return f"added p50 {_num(d.get('ctx_added_p50'))}  mean {_num(d.get('ctx_added_mean'), '.1f')}"


def _latency(d: Mapping[str, object]) -> str:
    if _all_none(d, "latency_p50_ms", "latency_p90_ms"):
        return NOT_AVAILABLE
    return f"p50 {_num(d.get('latency_p50_ms'))} ms  p90 {_num(d.get('latency_p90_ms'))} ms"


def _errors(d: Mapping[str, object]) -> str:
    if _all_none(d, "errors_total", "error_rate"):
        return NOT_AVAILABLE
    return (
        f"{_num(d.get('inv_with_error'))} of {_num(d.get('invocations'))} invocations "
        f"({_num(d.get('error_rate'), '.2f')}), {_num(d.get('errors_total'))} total"
    )


def _named_counts(value: object) -> str:
    pairs = [f"{_text(name)} {count}" for name, count in _counts(value)]
    return ", ".join(pairs) if pairs else NOT_AVAILABLE


def _tools_and_models(d: Mapping[str, object]) -> str:
    return f"{_named_counts(d.get('tools'))}{_TOOLS_GAP}models  {_named_counts(d.get('models'))}"


def _versions(d: Mapping[str, object]) -> str:
    latest = d.get("latest_version")
    share = _num(d.get("share_on_latest"), ".0%")
    rows = _mappings(d.get("versions"))
    entries: list[str] = []
    for row in rows:
        entry = f"{_text(row.get('version'))} {_num(row.get('invocations'))}"
        is_latest = latest is not None and latest == row.get("version")
        entries.append(f"{entry} ({share}, latest)" if is_latest else entry)
    if latest is not None and latest not in {row.get("version") for row in rows}:
        entries.append(f"{_text(latest)} 0 ({share}, latest)")
    return ", ".join(entries) if entries else NOT_AVAILABLE


def _agents(d: Mapping[str, object]) -> str:
    coverage = d.get("coverage")
    covered = coverage if isinstance(coverage, Mapping) else {}
    pairs = []
    for name, count in sorted(_counts(d.get("agents")), key=lambda pair: pair[0]):
        how = covered.get(name)
        pairs.append(f"{_text(name)} {count}" + ("" if how is None else f" ({_text(how)})"))
    return ", ".join(pairs) if pairs else NOT_AVAILABLE


def _versions_and_agents(d: Mapping[str, object]) -> str:
    return f"{_versions(d)}{_VERSIONS_GAP}agent  {_agents(d)}"


def _installs(d: Mapping[str, object]) -> str:
    return (
        f"active {_num(d.get('installs_active'))}, new {_num(d.get('installs_new'))}, "
        f"removed {_num(d.get('installs_removed'))}, "
        f"adoption {_num(d.get('adoption'), '.2f')}"
    )


def render_text(m: SkillMeasures) -> str:
    """The owner view of `m` as the text of spec 4.1 (twelve lines, no trailing newline).

    A `window_end` that is not a `YYYY-MM-DD` day or a `window_days` under 1 is a `ValueError`.
    """
    d = m.data
    window = make_window(m.window_end, m.window_days)
    lines = (
        _header(m, window.start_day),
        _line("usage", _usage(d)),
        _line("retention", _retention(d)),
        _line("reach", _reach(d)),
        _line("co-use", _co_use(d)),
        _line("cost", _cost(d)),
        _line("context", _context(d)),
        _line("latency", _latency(d)),
        _line("errors", _errors(d)),
        _line("tools", _tools_and_models(d)),
        _line("versions", _versions_and_agents(d)),
        _line("installs", _installs(d)),
    )
    return "\n".join(lines)

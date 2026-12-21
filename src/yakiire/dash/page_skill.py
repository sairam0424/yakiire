"""The skill page of the static dashboard (S05): the twelve measure groups and three sparklines.

`render_skill(payload, daily, *, generated_at)` is a pure function of two plain structures, the
shapes `api.skill_measures_payload` and `api.daily_series` return. It reads no connection and no
clock (`generated_at` is an explicit `YYYY-MM-DD` string), walks every mapping in a fixed order and
gives the same bytes for the same input. It is built on `pages.layout` and `pages.esc` and on
`svg.sparkline`; a page lives in `skills/`, so its two links are `../index.html` and
`../health.html` and it has no other link, no script, no `src`, no `on*` attribute and no absolute
URL (the CSP meta tag of the layout backs this up in a browser).

* The floor is applied again: the payload goes through `measure_display.present(.., 'public')`, so
  an owner payload that a caller passes by mistake still shows `<3` for a small user count and for
  every ratio built from one. A hidden count is the text `'<3'` (HTML `&lt;3`).
* A missing value (None) is `n/a`, never 0. Every cost is labelled `estimated` (S05 section 7).
* The daily payload has no per-day user count, so none is drawn: the three sparklines are the
  invocations, the mean cost (estimated) and the error rate, in that order.
* Every database-sourced string (skill, agent, version, tool, model, co-used skill, quality) goes
  through `esc`. A list longer than `MAX_DETAIL_ROWS` (tools, models, versions, agents, co-used
  skills) shows its first rows and one line that says how many are not shown, so a client that
  invents names cannot make a page of any size.
* Only the first twelve fields of `measure_display.render_text` are shown; the absolute context,
  the load time and the cost sums are not part of the page (the same choice as the owner text).
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from datetime import date
from typing import Final

from yakiire.dash.names import HEALTH_FILE, INDEX_FILE
from yakiire.dash.pages import esc, layout
from yakiire.dash.svg import sparkline
from yakiire.telemetry.measure_display import HIDDEN, NONE_TEXT, NOT_AVAILABLE, present
from yakiire.telemetry.measures import MIN_GROUP, SkillMeasures

#: The most rows of one list (tools, models, versions, agents, co-used skills) the page shows.
MAX_DETAIL_ROWS: Final[int] = 50

_STAMP_PATTERN: Final[re.Pattern[str]] = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_PERCENT_SPEC: Final[str] = ".1%"
_ONE_DECIMAL_SPEC: Final[str] = ".1f"
_TWO_DECIMAL_SPEC: Final[str] = ".2f"
_IDENTITY_KEYS: Final[tuple[str, ...]] = (
    "skill_key",
    "window_end",
    "window_days",
    "agent",
    "team",
    "quality",
)

# the simple groups: key -> (group title, ((row label, payload key, number format), ...))
_SIMPLE_GROUPS: Final[Mapping[str, tuple[str, tuple[tuple[str, str, str], ...]]]] = {
    "usage": (
        "Usage",
        (
            ("Invocations", "invocations", ""),
            ("Agent invocations", "inv_agent", ""),
            ("User invocations", "inv_user", ""),
            ("Nested invocations", "inv_nested", ""),
            ("Invocations excluding nested", "usage_excl_nested", ""),
            ("Users", "users", ""),
            ("Sessions", "sessions", ""),
        ),
    ),
    "retention": (
        "Retention",
        (
            ("Retained users", "retained_users", ""),
            ("Retention rate", "retention_rate", _PERCENT_SPEC),
        ),
    ),
    "reach": (
        "Reach",
        (("Active users", "active_users", ""), ("Reach", "reach", _PERCENT_SPEC)),
    ),
    "cost": (
        "Cost (estimated)",
        (
            ("Mean cost (estimated, micros)", "cost_mean_micros", _ONE_DECIMAL_SPEC),
            ("Median cost p50 (estimated, micros)", "cost_p50_micros", ""),
            ("Cost p90 (estimated, micros)", "cost_p90_micros", ""),
        ),
    ),
    "context": (
        "Context",
        (
            ("Context added p50 (tokens)", "ctx_added_p50", ""),
            ("Context added mean (tokens)", "ctx_added_mean", _ONE_DECIMAL_SPEC),
        ),
    ),
    "latency": (
        "Latency",
        (("Latency p50 (ms)", "latency_p50_ms", ""), ("Latency p90 (ms)", "latency_p90_ms", "")),
    ),
    "errors": (
        "Errors",
        (
            ("Invocations with an error", "inv_with_error", ""),
            ("Error rate", "error_rate", _PERCENT_SPEC),
            ("Errors total", "errors_total", ""),
        ),
    ),
    "installs": (
        "Installs",
        (
            ("Active installs", "installs_active", ""),
            ("New installs", "installs_new", ""),
            ("Removed installs", "installs_removed", ""),
            ("Adoption", "adoption", _PERCENT_SPEC),
        ),
    ),
}

# the three sparklines: (series label, key of a daily entry, number format of its range)
_SERIES: Final[tuple[tuple[str, str, str], ...]] = (
    ("Invocations per day", "invocations", ""),
    ("Mean cost per day (estimated, micros)", "cost_mean_micros", _ONE_DECIMAL_SPEC),
    ("Error rate per day", "error_rate", _PERCENT_SPEC),
)
_MEASURE_HEADERS: Final[tuple[str, ...]] = ("Measure", "Value")
_VERSION_HEADERS: Final[tuple[str, ...]] = ("Version", "Invocations", "Users", "Latest")
_CO_USE_HEADERS: Final[tuple[str, ...]] = ("Skill", "Sessions together", "Jaccard")
_TREND_HEADERS: Final[tuple[str, ...]] = ("Series", "Trend", "Range (min to max)")


def _stamp(generated_at: str) -> str:
    """`generated_at` when it is a real `YYYY-MM-DD` date; a ValueError otherwise."""
    if not isinstance(generated_at, str) or _STAMP_PATTERN.fullmatch(generated_at) is None:
        raise ValueError("generated_at must be a YYYY-MM-DD date")
    date.fromisoformat(generated_at)
    return generated_at


def _clean(value: object) -> int | float | None:
    """`value` when it is a finite int or float; None for anything else (bool, NaN, infinity)."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        return value if math.isfinite(value) else None
    except OverflowError:  # an int past the float range
        return None


def _text(value: object) -> str:
    """A database-sourced value as escaped text; None is `n/a`."""
    return NOT_AVAILABLE if value is None else esc(value)


def _number(value: object, spec: str = "") -> str:
    """A number formatted by `spec`; None and a number that is not finite are `n/a`.

    A string (the hidden count `'<3'` or anything else) is escaped text, never a number.
    """
    if value is None:
        return NOT_AVAILABLE
    if isinstance(value, bool) or not isinstance(value, int | float):
        return esc(value)
    number = _clean(value)
    return NOT_AVAILABLE if number is None else esc(format(number, spec))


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


def _floored(payload: Mapping[str, object]) -> dict[str, object]:
    """The payload with the public floor applied again (idempotent for a public payload)."""
    data = {key: value for key, value in payload.items() if key not in _IDENTITY_KEYS}
    holder = SkillMeasures(
        skill_key="", window_end="", window_days=0, agent="", team="", quality="", data=data
    )
    shown = {k: v for k, v in present(holder, "public").items() if k not in _IDENTITY_KEYS}
    return {**shown, **{key: payload.get(key) for key in _IDENTITY_KEYS}}


def _row(cells: Sequence[str]) -> str:
    return "<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>"


def _message_row(columns: int, text: str) -> str:
    return f'<tr><td colspan="{columns}">{esc(text)}</td></tr>'


def _table(caption: str, headers: Sequence[str], bodies: Sequence[str]) -> str:
    """A table of ready `<tbody>` markup under a visible caption."""
    head = "".join(f'<th scope="col">{esc(name)}</th>' for name in headers)
    return (
        f"<table><caption>{esc(caption)}</caption>"
        f"<thead><tr>{head}</tr></thead>{''.join(bodies)}</table>"
    )


def _plain_table(caption: str, headers: Sequence[str], rows: Sequence[str]) -> str:
    return _table(caption, headers, [f"<tbody>{''.join(rows)}</tbody>"])


def _group(title: str, rows: Sequence[tuple[str, str]]) -> str:
    """One row group: a title row, then `(label, already escaped value)` rows (labels escaped)."""
    head = f'<tr><th scope="rowgroup" colspan="2">{esc(title)}</th></tr>'
    body = "".join(
        f'<tr><th scope="row">{esc(label)}</th><td>{value}</td></tr>' for label, value in rows
    )
    return f"<tbody>{head}{body}</tbody>"


def _simple_group(key: str, d: Mapping[str, object]) -> str:
    title, fields = _SIMPLE_GROUPS[key]
    return _group(title, [(label, _number(d.get(name), spec)) for label, name, spec in fields])


def _overflow(shown: int, total: int) -> str:
    return f"{total - shown} more not shown"


def _co_use_group(d: Mapping[str, object]) -> str:
    pairs = d.get("co_use")
    if pairs is None:
        value = NOT_AVAILABLE
    else:
        value = esc(len(_mappings(pairs))) if _mappings(pairs) else NONE_TEXT
    return _group("Co-use", [("Co-used skills", value)])


def _named_rows(prefix: str, empty_label: str, value: object) -> list[tuple[str, str]]:
    pairs = _counts(value)
    if not pairs:
        return [(empty_label, NOT_AVAILABLE)]
    rows = [(f"{prefix}: {name}", _number(count)) for name, count in pairs[:MAX_DETAIL_ROWS]]
    if len(pairs) > MAX_DETAIL_ROWS:
        rows.append((f"{prefix}: others", esc(_overflow(MAX_DETAIL_ROWS, len(pairs)))))
    return rows


def _tools_and_models_group(d: Mapping[str, object]) -> str:
    rows = _named_rows("Tool", "Tools", d.get("tools")) + _named_rows(
        "Model", "Models", d.get("models")
    )
    return _group("Tools and models", rows)


def _versions_group(d: Mapping[str, object]) -> str:
    return _group(
        "Versions",
        [
            ("Latest version", _text(d.get("latest_version"))),
            (
                "Share of invocations on the latest version",
                _number(d.get("share_on_latest"), _PERCENT_SPEC),
            ),
        ],
    )


def _agents_group(d: Mapping[str, object]) -> str:
    coverage = d.get("coverage")
    covered = coverage if isinstance(coverage, Mapping) else {}
    pairs = sorted(_counts(d.get("agents")), key=lambda pair: pair[0])
    if not pairs:
        return _group("Agents", [("Agents", NOT_AVAILABLE)])
    rows: list[tuple[str, str]] = []
    for name, count in pairs[:MAX_DETAIL_ROWS]:
        how = covered.get(name)
        suffix = "" if how is None else f" ({esc(how)})"
        rows.append((f"Agent: {name}", f"{_number(count)}{suffix}"))
    if len(pairs) > MAX_DETAIL_ROWS:
        rows.append(("Agent: others", esc(_overflow(MAX_DETAIL_ROWS, len(pairs)))))
    return _group("Agents", rows)


def _measure_table(d: Mapping[str, object]) -> str:
    groups = [
        _simple_group("usage", d),
        _simple_group("retention", d),
        _simple_group("reach", d),
        _co_use_group(d),
        _simple_group("cost", d),
        _simple_group("context", d),
        _simple_group("latency", d),
        _simple_group("errors", d),
        _tools_and_models_group(d),
        _versions_group(d),
        _agents_group(d),
        _simple_group("installs", d),
    ]
    return _table("Measures of the skill in this window", _MEASURE_HEADERS, groups)


def _version_table(d: Mapping[str, object]) -> str:
    latest = d.get("latest_version")
    rows = _mappings(d.get("versions"))
    listed = [
        _row(
            [
                _text(row.get("version")),
                _number(row.get("invocations")),
                _number(row.get("users")),
                "yes" if latest is not None and row.get("version") == latest else "no",
            ]
        )
        for row in rows[:MAX_DETAIL_ROWS]
    ]
    if len(rows) > MAX_DETAIL_ROWS:
        listed.append(_message_row(len(_VERSION_HEADERS), _overflow(MAX_DETAIL_ROWS, len(rows))))
    if latest is not None and latest not in {row.get("version") for row in rows}:
        # a release nobody used in the window: no invocation, and a zero count is below the floor
        listed.append(_row([_text(latest), "0", esc(HIDDEN), "yes"]))
    if not listed:
        listed = [_message_row(len(_VERSION_HEADERS), "No versions are stored.")]
    return "<h2>Version split</h2>" + _plain_table(
        "Invocations and users by skill version", _VERSION_HEADERS, listed
    )


def _co_use_table(d: Mapping[str, object]) -> str:
    pairs = d.get("co_use")
    rows = _mappings(pairs)
    listed = [
        _row(
            [
                _text(row.get("skill")),
                _number(row.get("sessions_both")),
                _number(row.get("jaccard"), _TWO_DECIMAL_SPEC),
            ]
        )
        for row in rows[:MAX_DETAIL_ROWS]
    ]
    if len(rows) > MAX_DETAIL_ROWS:
        listed.append(_message_row(len(_CO_USE_HEADERS), _overflow(MAX_DETAIL_ROWS, len(rows))))
    if not listed:
        text = NOT_AVAILABLE if pairs is None else NONE_TEXT
        listed = [_message_row(len(_CO_USE_HEADERS), text)]
    return "<h2>Co-use</h2>" + _plain_table(
        "Skills used in the same sessions", _CO_USE_HEADERS, listed
    )


def _range_text(values: Sequence[int | float | None], spec: str) -> str:
    finite = [value for value in values if value is not None]
    if not finite:
        return NOT_AVAILABLE
    return f"{_number(min(finite), spec)} to {_number(max(finite), spec)}"


def _trend_section(skill: object, daily: Sequence[Mapping[str, object]]) -> str:
    entries = [entry if isinstance(entry, Mapping) else {} for entry in daily]
    first, last = (entries[0].get("day"), entries[-1].get("day")) if entries else (None, None)
    span = f", {first} to {last}" if isinstance(first, str) and isinstance(last, str) else ""
    rows: list[str] = []
    for series, key, spec in _SERIES:
        values = [_clean(entry.get(key)) for entry in entries]
        label = f"{series} for {_plain(skill)}{span}" if entries else f"{series}: no data"
        chart = sparkline(values, label=label)
        rows.append(
            f'<tr><th scope="row">{esc(series)}</th><td>{chart}</td>'
            f"<td>{_range_text(values, spec)}</td></tr>"
        )
    return "<h2>Daily trend</h2>" + _plain_table(
        "One value per day of the window; a day without data breaks the line",
        _TREND_HEADERS,
        rows,
    )


def _plain(value: object) -> str:
    """The text of a value for an accessible label (escaped later by `sparkline`)."""
    return NOT_AVAILABLE if value is None else str(value)


def _header(d: Mapping[str, object]) -> str:
    window = f"ending {_text(d.get('window_end'))} ({_number(d.get('window_days'))} days)"
    rows = [
        ("Skill", _text(d.get("skill_key"))),
        ("Window", window),
        ("Quality", _text(d.get("quality"))),
        ("Agent", _text(d.get("agent"))),
    ]
    return (
        "<dl>"
        + "".join(f"<dt>{esc(label)}</dt><dd>{value}</dd>" for label, value in rows)
        + "</dl>"
    )


def render_skill(
    payload: Mapping[str, object], daily: Sequence[Mapping[str, object]], *, generated_at: str
) -> str:
    """The page of one skill: header, the twelve measure groups, the version and co-use tables.

    `payload` is an `api.skill_measures_payload` and `daily` an `api.daily_series` (oldest day
    first). The page lists the groups usage, retention, reach, co-use, cost (estimated), context,
    latency, errors, tools and models, versions, agents (with coverage) and installs, the version
    split, the co-use pairs and three sparklines (invocations, estimated mean cost, error rate).
    A `generated_at` that is not a real `YYYY-MM-DD` date is a ValueError.
    """
    stamp = _stamp(generated_at)
    d = _floored(payload)
    skill = d.get("skill_key")
    notes = [
        f"Generated {esc(stamp)}.",
        esc(f"Cost figures are estimated. A user count below {MIN_GROUP} is shown as {HIDDEN}."),
    ]
    body = (
        f"<h1>{_text(skill)}</h1>"
        f'<nav aria-label="Pages"><a href="../{INDEX_FILE}">Skill leaderboard</a>'
        f'<a href="../{HEALTH_FILE}">Pipeline health</a></nav>'
        f"{_header(d)}<h2>Measures</h2>{_measure_table(d)}{_version_table(d)}{_co_use_table(d)}"
        f"{_trend_section(skill, daily)}"
        f"<footer>{''.join(f'<p>{line}</p>' for line in notes)}</footer>"
    )
    return layout(f"Skill {_plain(skill)}", body)

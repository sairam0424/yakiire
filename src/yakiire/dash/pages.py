"""The shared layout and the first two static pages of the dashboard (S05): index and health.

Stdlib templating only (`html.escape` and `str.join`; jinja2 is not a dependency). Every function
is a pure function of payload dicts (the shapes `dash.api` returns) and never of a connection, and
the output is deterministic: no clock is read, the only date is the explicit `generated_at`
argument, and every mapping is walked in sorted key order.

Hard bans on every page, enforced by the tests: no script, no `javascript:` URL, no absolute or
protocol-relative URL, no `xmlns`, no `src` attribute, no attribute whose name starts with `on`,
and no `href` except `index.html`, `health.html`, `skills/<page_name>` and `#by-<key>`. A
Content-Security-Policy meta tag (`default-src 'none'; style-src 'unsafe-inline'`) backs the bans
up in a browser.

Text from the database (skill keys, agents, versions, qualities and so on) reaches a page only
through `esc`, which is `printable` first (control codes and bidirectional overrides become visible
escapes) and `html.escape(..., quote=True)` second. A skill key becomes part of a link only when
`names.page_name` accepts it; a key it refuses is listed escaped and without a link. A hidden
count is the string `'<3'` in the payload and renders as `&lt;3`; a missing value (None) renders as
`n/a`, never as 0. Page text never carries the error text of a rollup run: only the whitelisted
fields are read from a payload.
"""

from __future__ import annotations

import html
import math
import re
from collections.abc import Mapping, Sequence
from datetime import date
from typing import Final

from yakiire.core.terminal import printable
from yakiire.dash.names import HEALTH_FILE, INDEX_FILE, page_name
from yakiire.dash.read import LEADER_KEYS
from yakiire.telemetry.invocations import REDACTED_NAMES
from yakiire.telemetry.measure_display import NOT_AVAILABLE

#: The policy of the meta tag: nothing may load, only the inline style of the page applies.
CONTENT_SECURITY_POLICY: Final[str] = "default-src 'none'; style-src 'unsafe-inline'"

_STYLE: Final[str] = (
    "body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;"
    "color:#1a1a1a;background:#fff}"
    "table{border-collapse:collapse;width:100%;margin:1rem 0}"
    "th,td{border-bottom:1px solid #ddd;padding:.4rem .6rem;text-align:left;"
    "overflow-wrap:anywhere}"
    "th{background:#f4f4f4}"
    "nav a{margin-right:1rem}"
    "dt{font-weight:600;margin-top:.6rem}"
    "dd{margin:0}"
    "footer{margin-top:2rem;color:#555;font-size:.9rem}"
    "@media (prefers-color-scheme:dark){body{color:#e8e8e8;background:#161616}"
    "th{background:#262626}th,td{border-color:#3a3a3a}footer{color:#aaa}"
    "a{color:#8ab4ff}}"
)

_DATE_PATTERN: Final[re.Pattern[str]] = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

# the label of each ranking in the navigation and the heading of its table
_NAV_LABELS: Final[Mapping[str, str]] = {
    "users": "Users",
    "usage": "Usage",
    "retention": "Retention",
    "cost": "Cost",
    "errors": "Errors",
}
_HEADINGS: Final[Mapping[str, str]] = {
    "users": "Ranked by users",
    "usage": "Ranked by usage",
    "retention": "Ranked by retention",
    "cost": "Ranked by estimated cost",
    "errors": "Ranked by error rate",
}
_INDEX_HEADERS: Final[tuple[str, ...]] = (
    "Skill",
    "Users",
    "Usage",
    "Retention",
    "Cost (estimated, mean micros)",
    "Errors (rate)",
    "Quality",
)
_COVERAGE_HEADERS: Final[tuple[str, ...]] = ("Agent", "Agent version", "Sessions")
_PERCENT_SPEC: Final[str] = ".1%"
_ONE_DECIMAL_SPEC: Final[str] = ".1f"
_EMPTY_ROW_TEXT: Final[str] = "No measured skills in this window."


def esc(value: object) -> str:
    """`value` as text that is safe inside an HTML element or a quoted attribute.

    `printable` runs first, so a control code, an escape sequence or a bidirectional override is
    shown as a visible escape; `html.escape(..., quote=True)` runs second.
    """
    return html.escape(printable(str(value)), quote=True)


def layout(title: str, body: str) -> str:
    """The page shell around `body` (already escaped by the caller); `title` is escaped here."""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{esc(CONTENT_SECURITY_POLICY)}">'
        f"<title>{esc(title)}</title><style>{_STYLE}</style></head>"
        f"<body>{body}</body></html>\n"
    )


def _check_date(generated_at: str) -> str:
    """`generated_at` when it is a real `YYYY-MM-DD` date; a ValueError otherwise."""
    if not isinstance(generated_at, str) or _DATE_PATTERN.fullmatch(generated_at) is None:
        raise ValueError("generated_at must be a YYYY-MM-DD date")
    date.fromisoformat(generated_at)
    return generated_at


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
    if isinstance(value, float) and not math.isfinite(value):
        return NOT_AVAILABLE
    return esc(format(value, spec))


def _table(caption: str, headers: Sequence[str], rows: Sequence[str]) -> str:
    """A table of already escaped row markup under a visible caption."""
    head = "".join(f'<th scope="col">{esc(name)}</th>' for name in headers)
    return (
        f"<table><caption>{esc(caption)}</caption>"
        f"<thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )


def _row(cells: Sequence[str]) -> str:
    return "<tr>" + "".join(f"<td>{cell}</td>" for cell in cells) + "</tr>"


def _facts(rows: Sequence[tuple[str, str]]) -> str:
    """A definition list of `(label, already escaped value)` pairs; the label is escaped here."""
    return (
        "<dl>"
        + "".join(f"<dt>{esc(label)}</dt><dd>{value}</dd>" for label, value in rows)
        + "</dl>"
    )


def _footer(*lines: str) -> str:
    return "<footer>" + "".join(f"<p>{line}</p>" for line in lines) + "</footer>"


def _skipped_line(skipped: int) -> str | None:
    if isinstance(skipped, bool) or not isinstance(skipped, int) or skipped <= 0:
        return None
    return f"{skipped} measured skills are not on any list"


def _skill_cell(skill_key: object) -> str:
    """The escaped key, linked to its page only when `page_name` accepts it."""
    label = _text(skill_key)
    if not isinstance(skill_key, str):
        return label
    try:
        href = page_name(skill_key)
    except ValueError:
        return label
    return f'<a href="{esc(href)}">{label}</a>'


def _index_row(entry: object) -> str | None:
    if not isinstance(entry, Mapping):
        return None
    return _row(
        [
            _skill_cell(entry.get("skill_key")),
            _number(entry.get("users")),
            _number(entry.get("invocations")),
            _number(entry.get("retention_rate"), _PERCENT_SPEC),
            _number(entry.get("cost_mean_micros"), _ONE_DECIMAL_SPEC),
            _number(entry.get("error_rate"), _PERCENT_SPEC),
            _text(entry.get("quality")),
        ]
    )


def _ranking_section(key: str, payload: Mapping[str, object] | None) -> str:
    entries = payload.get("skills") if payload is not None else None
    listed = entries if isinstance(entries, list | tuple) else ()
    rows = [row for row in (_index_row(entry) for entry in listed) if row is not None]
    if not rows:
        rows = [f'<tr><td colspan="{len(_INDEX_HEADERS)}">{esc(_EMPTY_ROW_TEXT)}</td></tr>']
    heading = esc(_HEADINGS[key])
    return (
        f'<section id="by-{key}"><h2>{heading}</h2>'
        f"{_table(_HEADINGS[key], _INDEX_HEADERS, rows)}</section>"
    )


def _window_line(payloads: Mapping[str, Mapping[str, object]]) -> str:
    """The window end and length of the first ranking that has a stored window."""
    for key in LEADER_KEYS:
        payload = payloads.get(key)
        if payload is not None and payload.get("window_end") is not None:
            end = _text(payload.get("window_end"))
            return f"Window ending {end} ({_number(payload.get('days'))} days)."
    return "No measured window is stored yet."


def render_index(
    payloads: Mapping[str, Mapping[str, object]], *, generated_at: str, skipped: int = 0
) -> str:
    """The index page: five ranked tables, one for each of `read.LEADER_KEYS`.

    `payloads` maps a ranking key to its `api.skills_payload`; a missing key shows an empty table.
    Static pages cannot sort without JavaScript, so each sort key is its own section
    (`id="by-<key>"`) with a navigation anchor. The footer states the window end and length of the
    first ranking that has one, `generated_at`, and (when `skipped` is above 0) how many measured
    skills are on no list. A `generated_at` that is not a real `YYYY-MM-DD` date is a ValueError.
    """
    stamp = _check_date(generated_at)
    links = "".join(f'<a href="#by-{key}">{esc(_NAV_LABELS[key])}</a>' for key in LEADER_KEYS)
    sections = "".join(_ranking_section(key, payloads.get(key)) for key in LEADER_KEYS)
    lines = [_window_line(payloads), f"Generated {esc(stamp)}."]
    skipped_line = _skipped_line(skipped)
    if skipped_line is not None:
        lines.append(esc(skipped_line))
    lines.append(f'<a href="{HEALTH_FILE}">Pipeline health</a>')
    body = (
        "<h1>Skill leaderboard</h1>"
        f'<nav aria-label="Rankings">{links}</nav>{sections}{_footer(*lines)}'
    )
    return layout("Skill leaderboard", body)


def _mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _ingest_section(payload: Mapping[str, object]) -> str:
    return "<h2>Ingest</h2>" + _facts(
        [
            (
                "Ingest lag (seconds since the newest batch)",
                _number(payload.get("ingest_lag_seconds"), _ONE_DECIMAL_SPEC),
            ),
            ("Batches", _number(payload.get("batches"))),
            ("Records accepted", _number(payload.get("records_accepted"))),
            ("Records duplicate", _number(payload.get("records_duplicate"))),
            ("Records rejected", _number(payload.get("records_rejected"))),
            ("Attributes dropped (total)", _number(payload.get("attrs_dropped_total"))),
        ]
    )


def _unattributed_section(payload: Mapping[str, object]) -> str:
    counts = _mapping(payload.get("unattributed"))
    names = sorted({*REDACTED_NAMES, *(str(name) for name in counts)})
    rows = [(f"Unattributed: {name}", _number(counts.get(name))) for name in names]
    return "<h2>Unattributed invocations</h2>" + _facts(rows)


def _coverage_section(payload: Mapping[str, object]) -> str:
    entries = payload.get("coverage")
    listed = entries if isinstance(entries, list | tuple) else ()
    rows = [
        _row(
            [
                _text(entry.get("agent")),
                _text(entry.get("agent_version")),
                _number(entry.get("sessions")),
            ]
        )
        for entry in listed
        if isinstance(entry, Mapping)
    ]
    if not rows:
        rows = [f'<tr><td colspan="{len(_COVERAGE_HEADERS)}">No sessions are stored.</td></tr>']
    return "<h2>Coverage</h2>" + _table(
        "Real sessions by agent and agent version (sessions, not users)", _COVERAGE_HEADERS, rows
    )


def _rollup_section(payload: Mapping[str, object]) -> str:
    rollup = payload.get("last_rollup")
    if not isinstance(rollup, Mapping):
        return "<h2>Last rollup</h2><p>No rollup has run.</p>"
    # only these four fields are read: a run's error text never reaches a page
    return "<h2>Last rollup</h2>" + _facts(
        [
            ("Status", _text(rollup.get("status"))),
            ("Started", _text(rollup.get("started_at"))),
            ("Finished", _text(rollup.get("finished_at"))),
            ("Sessions built", _number(rollup.get("sessions_built"))),
        ]
    )


def render_health(payload: Mapping[str, object], *, generated_at: str, skipped: int = 0) -> str:
    """The health page of an `api.health_payload`: ingest, unattributed counts, coverage, rollup.

    Shows the ingest lag, the batch and record totals, the dropped-attribute total, the custom
    skill and third-party unattributed counts, the real sessions by agent and version (labelled
    sessions), the last rollup (status and times, never an error text), the newest window end and
    how many measured skills are on no list. A hidden count is `&lt;3`, a missing value `n/a`.
    """
    stamp = _check_date(generated_at)
    window = _facts([("Newest window end", _text(payload.get("newest_window_end")))])
    skipped_count = skipped if isinstance(skipped, int) and not isinstance(skipped, bool) else 0
    lines = [
        f"Measured skills on no list: {esc(max(skipped_count, 0))}",
        f"Generated {esc(stamp)}.",
        f'<a href="{INDEX_FILE}">Skill leaderboard</a>',
    ]
    body = (
        "<h1>Pipeline health</h1>"
        f'<nav aria-label="Pages"><a href="{INDEX_FILE}">Skill leaderboard</a></nav>'
        f"{_ingest_section(payload)}{_unattributed_section(payload)}{_coverage_section(payload)}"
        f"{_rollup_section(payload)}<h2>Windows</h2>{window}{_footer(*lines)}"
    )
    return layout("Pipeline health", body)

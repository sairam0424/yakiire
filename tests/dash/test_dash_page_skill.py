"""S05 pipeline M3, unit U5b: the skill page with the twelve measure groups and three sparklines.

The pages are built from the real payload shapes (`api.skill_measures_payload` and
`api.daily_series` over the T5 database), and read back with `html.parser`: the groups, the version
split, the co-use pairs and the sparklines are looked at as parsed cells and attributes, never by
string search alone. Hand-made payloads cover the n/a rule and the odd shapes.
"""

from __future__ import annotations

import copy
import math
import sqlite3
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, cast

import pytest

from tests.dash import support
from tests.telemetry.pipeline.measure_support import ALPHA_EXPECTED
from yakiire.dash.api import daily_series, skill_measures_payload
from yakiire.dash.page_skill import render_skill
from yakiire.dash.pages import CONTENT_SECURITY_POLICY
from yakiire.dash.read import read_window
from yakiire.telemetry.measure_display import HIDDEN, NOT_AVAILABLE, present

GENERATED = "2026-12-01"
VOID_TAGS = frozenset({"meta", "br", "hr", "img", "input", "link"})
GROUP_TITLES = [
    "Usage",
    "Retention",
    "Reach",
    "Co-use",
    "Cost (estimated)",
    "Context",
    "Latency",
    "Errors",
    "Tools and models",
    "Versions",
    "Agents",
    "Installs",
]
MEASURES, VERSIONS, CO_USE, TREND = 0, 1, 2, 3
COST_KEYS = ("cost_mean_micros", "cost_p50_micros", "cost_p90_micros")
NOT_MEASURES = frozenset(
    {"schema", "skill_key", "window_end", "window_days", "agent", "team", "quality"}
)

Row = list[tuple[str, str]]


@dataclass
class Svg:
    label: str
    polylines: int = 0
    text: str = ""


class Page(HTMLParser):
    """What the tests look at: head, facts, footer, each table as rows of typed cells, the svgs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.problems: list[str] = []
        self.open_tags: list[str] = []
        self.metas: list[dict[str, str | None]] = []
        self.hrefs: list[str] = []
        self.title = ""
        self.h1 = ""
        self.facts: dict[str, str] = {}
        self.footer: list[str] = []
        self.tables: list[list[Row]] = []
        self.svgs: list[Svg] = []
        self._buffer: list[str] | None = None
        self._rows: list[Row] = []
        self._row: Row | None = None
        self._cell: list[str] | None = None
        self._kind = ""
        self._in_footer = False
        self._label = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag not in VOID_TAGS:
            self.open_tags.append(tag)
        if tag == "meta":
            self.metas.append(attributes)
        elif tag == "a":
            self.hrefs.append(attributes.get("href") or "")
        elif tag == "footer":
            self._in_footer = True
        elif tag == "table":
            self._rows = []
        elif tag == "tr":
            self._row = []
        elif tag in ("th", "td"):
            self._cell = []
            self._kind = "td" if tag == "td" else attributes.get("scope") or "th"
        elif tag == "svg":
            self.svgs.append(Svg(label=attributes.get("aria-label") or ""))
        elif tag == "polyline":
            self.svgs[-1].polylines += 1
        elif tag in ("title", "h1", "dt", "dd", "p", "text"):
            self._buffer = []

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._cell.append(data)
        if self._buffer is not None:
            self._buffer.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self.open_tags and self.open_tags[-1] == tag:
            self.open_tags.pop()
        else:
            self.problems.append(f"unbalanced </{tag}>")
        text = "".join(self._buffer or [])
        if tag == "footer":
            self._in_footer = False
        elif tag in ("th", "td") and self._row is not None:
            self._row.append((self._kind, "".join(self._cell or [])))
            self._cell = None
        elif tag == "tr":
            if self._row:
                self._rows.append(self._row)
            self._row = None
        elif tag == "table":
            self.tables.append(self._rows)
        elif tag == "title":
            self.title = text
        elif tag == "h1":
            self.h1 = text
        elif tag == "dt":
            self._label = text
        elif tag == "dd":
            self.facts[self._label] = text
        elif tag == "p" and self._in_footer:
            self.footer.append(text)
        elif tag == "text":
            self.svgs[-1].text = text
        if tag in ("title", "h1", "dt", "dd", "p", "text"):
            self._buffer = None


def parse(text: str) -> Page:
    """Parse `text`; a tag that is not closed in order is a failure."""
    page = Page()
    page.feed(text)
    page.close()
    assert page.problems == []
    assert page.open_tags == []
    return page


def groups(page: Page) -> dict[str, dict[str, str]]:
    """The measure table as `{group title: {row label: value}}` in page order."""
    found: dict[str, dict[str, str]] = {}
    current = ""
    for row in page.tables[MEASURES]:
        kinds = [kind for kind, _ in row]
        if kinds == ["rowgroup"]:
            current = row[0][1]
            found[current] = {}
        elif kinds == ["row", "td"]:
            found[current][row[0][1]] = row[1][1]
        else:
            assert kinds == ["col", "col"], kinds
    return found


def body_rows(page: Page, table: int) -> list[list[str]]:
    """The data rows of a table as lists of cell texts (the header row is left out)."""
    return [[text for _, text in row] for row in page.tables[table] if row[0][0] != "col"]


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


@pytest.fixture
def t5_conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    _, conn = support.make_db(tmp_path)
    try:
        yield conn
    finally:
        conn.close()


def _inputs(
    conn: sqlite3.Connection, key: str
) -> tuple[dict[str, object], list[dict[str, object]]]:
    payload = skill_measures_payload(conn, key)
    assert payload is not None
    return payload, daily_series(conn, key, window_end=str(payload["window_end"]))


def _render(payload: dict[str, object], daily: Sequence[dict[str, object]]) -> str:
    return render_skill(payload, daily, generated_at=GENERATED)


@pytest.fixture
def alpha(t5_conn: sqlite3.Connection) -> tuple[dict[str, object], list[dict[str, object]]]:
    return _inputs(t5_conn, "alpha")


@pytest.fixture
def alpha_page(alpha: tuple[dict[str, object], list[dict[str, object]]]) -> Page:
    return parse(_render(*alpha))


def test_the_alpha_page_lists_the_twelve_groups_in_order(alpha_page: Page) -> None:
    assert list(groups(alpha_page)) == GROUP_TITLES
    assert len(alpha_page.tables) == 4


def test_the_alpha_groups_show_the_public_values(alpha_page: Page) -> None:
    shown = groups(alpha_page)
    assert shown["Usage"] == {
        "Invocations": "5",
        "Agent invocations": "3",
        "User invocations": "1",
        "Nested invocations": "1",
        "Invocations excluding nested": "4",
        "Users": HIDDEN,
        "Sessions": "4",
    }
    assert shown["Retention"] == {"Retained users": HIDDEN, "Retention rate": HIDDEN}
    assert shown["Reach"] == {"Active users": "4", "Reach": HIDDEN}
    assert shown["Co-use"] == {"Co-used skills": "1"}
    assert shown["Context"] == {
        "Context added p50 (tokens)": "2400",
        "Context added mean (tokens)": "2400.0",
    }
    assert shown["Latency"] == {"Latency p50 (ms)": "3000", "Latency p90 (ms)": "5000"}
    assert shown["Errors"] == {
        "Invocations with an error": "2",
        "Error rate": "40.0%",
        "Errors total": "3",
    }
    assert shown["Versions"] == {
        "Latest version": "bbbb",
        "Share of invocations on the latest version": "60.0%",
    }
    assert shown["Agents"] == {"Agent: claude-code": "5 (hook)"}
    assert shown["Installs"] == {
        "Active installs": HIDDEN,
        "New installs": "3",
        "Removed installs": HIDDEN,
        "Adoption": HIDDEN,
    }


def test_the_tools_and_models_are_listed_by_count_then_name(alpha_page: Page) -> None:
    rows = list(groups(alpha_page)["Tools and models"].items())
    assert rows == [
        ("Tool: Read", "4"),
        ("Tool: Bash", "3"),
        ("Model: claude-haiku-5-5", "4"),
        ("Model: claude-sonnet-5-5", "1"),
    ]


def test_every_cost_is_labelled_estimated(alpha_page: Page) -> None:
    cost = groups(alpha_page)["Cost (estimated)"]
    assert cost == {
        "Mean cost (estimated, micros)": "300.0",
        "Median cost p50 (estimated, micros)": "300",
        "Cost p90 (estimated, micros)": "500",
    }
    assert all("estimated" in label for label in cost)
    assert "estimated" in body_rows(alpha_page, TREND)[1][0]
    assert "estimated" in alpha_page.svgs[1].label


def test_a_small_user_count_is_hidden_in_every_cell_and_never_shown_exactly(
    alpha: tuple[dict[str, object], list[dict[str, object]]], alpha_page: Page
) -> None:
    shown = groups(alpha_page)
    hidden_cells = [
        shown["Usage"]["Users"],
        shown["Retention"]["Retained users"],
        shown["Installs"]["Active installs"],
        shown["Installs"]["Removed installs"],
        *(row[2] for row in body_rows(alpha_page, VERSIONS)),
    ]
    assert hidden_cells == [HIDDEN] * 6
    text = _render(*alpha)
    assert "&lt;3" in text
    assert "<3" not in text
    assert [ALPHA_EXPECTED["users"], ALPHA_EXPECTED["retained_users"]] == [2, 1]


def test_the_version_split_marks_the_latest_version(alpha_page: Page) -> None:
    assert body_rows(alpha_page, VERSIONS) == [
        ["bbbb", "3", HIDDEN, "yes"],
        ["aaaa", "2", HIDDEN, "no"],
    ]


def test_the_co_use_table_lists_the_pairs(alpha_page: Page) -> None:
    assert body_rows(alpha_page, CO_USE) == [["beta", "3", "0.60"]]


def _runs(values: Sequence[object]) -> int:
    """The number of maximal runs of numbers in `values` (a None breaks a run)."""
    count, inside = 0, False
    for value in values:
        if value is not None and not inside:
            count += 1
        inside = value is not None
    return count


def test_three_sparklines_with_accessible_labels(
    alpha: tuple[dict[str, object], list[dict[str, object]]], alpha_page: Page
) -> None:
    _, daily = alpha
    span = f"alpha, {daily[0]['day']} to {daily[-1]['day']}"
    assert [svg.label for svg in alpha_page.svgs] == [
        f"Invocations per day for {span}",
        f"Mean cost per day (estimated, micros) for {span}",
        f"Error rate per day for {span}",
    ]
    columns = ("invocations", "cost_mean_micros", "error_rate")
    assert [svg.polylines for svg in alpha_page.svgs] == [
        _runs([entry[key] for entry in daily]) for key in columns
    ]
    assert all(svg.polylines >= 1 and svg.text == "" for svg in alpha_page.svgs)


def test_the_ranges_next_to_the_sparklines_are_the_daily_extremes(
    alpha: tuple[dict[str, object], list[dict[str, object]]], alpha_page: Page
) -> None:
    _, daily = alpha
    counts = [cast("int", entry["invocations"]) for entry in daily]
    costs = [
        cast("float", e["cost_mean_micros"]) for e in daily if e["cost_mean_micros"] is not None
    ]
    rates = [cast("float", e["error_rate"]) for e in daily if e["error_rate"] is not None]
    ranges = [row[2] for row in body_rows(alpha_page, TREND)]
    assert ranges == [
        f"{min(counts)} to {max(counts)}",
        f"{min(costs):.1f} to {max(costs):.1f}",
        f"{min(rates):.1%} to {max(rates):.1%}",
    ]


def test_a_none_mean_prints_na_and_never_zero(
    alpha: tuple[dict[str, object], list[dict[str, object]]],
) -> None:
    payload, daily = alpha
    page = parse(_render({**payload, **{key: None for key in COST_KEYS}}, daily))
    cost = groups(page)["Cost (estimated)"]
    assert list(cost.values()) == [NOT_AVAILABLE] * 3


def test_a_payload_of_none_shows_na_in_every_group_and_never_zero(
    alpha: tuple[dict[str, object], list[dict[str, object]]],
) -> None:
    payload, _ = alpha
    cleared = {key: (value if key in NOT_MEASURES else None) for key, value in payload.items()}
    page = parse(_render(cleared, []))
    shown = groups(page)
    assert list(shown) == GROUP_TITLES
    assert {value for rows in shown.values() for value in rows.values()} == {NOT_AVAILABLE}
    assert body_rows(page, VERSIONS) == [["No versions are stored."]]
    assert body_rows(page, CO_USE) == [[NOT_AVAILABLE]]


def test_an_empty_payload_still_gives_a_page() -> None:
    page = parse(render_skill({}, [], generated_at=GENERATED))
    assert page.h1 == page.facts["Skill"] == NOT_AVAILABLE
    assert page.title == f"Skill {NOT_AVAILABLE}"
    assert {value for rows in groups(page).values() for value in rows.values()} == {NOT_AVAILABLE}


def test_the_beta_page_has_no_adoption_and_no_latest_version(
    t5_conn: sqlite3.Connection,
) -> None:
    payload, daily = _inputs(t5_conn, "beta")
    assert payload["adoption"] is None
    page = parse(_render(payload, daily))
    shown = groups(page)
    assert shown["Installs"]["Adoption"] == NOT_AVAILABLE
    assert shown["Installs"]["Active installs"] == HIDDEN
    assert shown["Tools and models"]["Tools"] == NOT_AVAILABLE
    assert shown["Versions"] == {
        "Latest version": NOT_AVAILABLE,
        "Share of invocations on the latest version": NOT_AVAILABLE,
    }
    assert body_rows(page, VERSIONS) == [["cccc", "4", HIDDEN, "no"]]


def test_a_latest_version_without_an_invocation_is_listed_with_a_hidden_user_count() -> None:
    payload: dict[str, object] = {"versions": [], "latest_version": "v9", "share_on_latest": 0.0}
    text = render_skill(payload, [], generated_at=GENERATED)
    page = parse(text)
    assert body_rows(page, VERSIONS) == [["v9", "0", HIDDEN, "yes"]]
    assert groups(page)["Versions"]["Share of invocations on the latest version"] == "0.0%"
    # the hidden count of that row is escaped markup, never a raw `<3`
    assert "<td>0</td><td>&lt;3</td><td>yes</td></tr>" in text
    assert "<3" not in text


def test_a_version_without_a_name_is_never_the_latest_one_when_none_is_latest() -> None:
    payload: dict[str, object] = {
        "versions": [{"version": None, "invocations": 4, "users": 5}],
        "latest_version": None,
    }
    page = parse(render_skill(payload, [], generated_at=GENERATED))
    rows = body_rows(page, VERSIONS)
    assert len(rows) == 1
    assert rows[0][0] == NOT_AVAILABLE
    assert rows[0][3] == "no"


def test_an_empty_co_use_list_is_none_and_a_missing_one_is_na() -> None:
    empty = parse(render_skill({"co_use": []}, [], generated_at=GENERATED))
    assert groups(empty)["Co-use"] == {"Co-used skills": "none"}
    assert body_rows(empty, CO_USE) == [["none"]]


def test_an_owner_payload_is_floored_again(
    t5_conn: sqlite3.Connection, alpha: tuple[dict[str, object], list[dict[str, object]]]
) -> None:
    measures = read_window(t5_conn, "alpha", window_days=28, agent="*")
    assert measures is not None
    owner = present(measures, "owner")
    assert (owner["users"], owner["retained_users"], owner["installs_active"]) == (2, 1, 2)
    public, daily = alpha
    assert _render(owner, daily) == _render(public, daily)


def test_a_per_day_user_count_is_never_drawn(
    alpha: tuple[dict[str, object], list[dict[str, object]]], alpha_page: Page
) -> None:
    payload, daily = alpha
    with_users = [{**entry, "users": 9, "users_count": 9} for entry in daily]
    page = parse(_render(payload, with_users))
    assert len(page.svgs) == 3
    assert _render(payload, with_users) == _render(payload, daily)
    assert not any("user" in svg.label.lower() for svg in alpha_page.svgs)


def test_an_empty_daily_list_gives_three_na_sparklines(
    alpha: tuple[dict[str, object], list[dict[str, object]]],
) -> None:
    page = parse(_render(alpha[0], []))
    assert [(svg.polylines, svg.text) for svg in page.svgs] == [(0, NOT_AVAILABLE)] * 3
    assert all(svg.label.endswith(": no data") for svg in page.svgs)
    assert [row[2] for row in body_rows(page, TREND)] == [NOT_AVAILABLE] * 3


def test_daily_values_that_are_not_finite_numbers_draw_nothing(
    alpha: tuple[dict[str, object], list[dict[str, object]]],
) -> None:
    odd: list[dict[str, object]] = [
        {"day": "2026-11-01", "invocations": "x", "cost_mean_micros": math.nan, "error_rate": True},
        {"day": "2026-11-02", "invocations": math.inf, "cost_mean_micros": 10**400},
    ]
    page = parse(_render(alpha[0], odd))
    assert [(svg.polylines, svg.text) for svg in page.svgs] == [(0, NOT_AVAILABLE)] * 3
    assert [row[2] for row in body_rows(page, TREND)] == [NOT_AVAILABLE] * 3


def test_the_head_the_links_and_the_footer(
    alpha: tuple[dict[str, object], list[dict[str, object]]], alpha_page: Page
) -> None:
    payload, _ = alpha
    assert alpha_page.h1 == "alpha"
    assert alpha_page.title == "Skill alpha"
    assert alpha_page.facts == {
        "Skill": "alpha",
        "Window": f"ending {payload['window_end']} (28 days)",
        "Quality": "full",
        "Agent": "*",
    }
    assert alpha_page.hrefs == ["../index.html", "../health.html"]
    csp = [meta for meta in alpha_page.metas if meta.get("http-equiv") == "Content-Security-Policy"]
    assert [meta["content"] for meta in csp] == [CONTENT_SECURITY_POLICY]
    assert alpha_page.footer == [
        f"Generated {GENERATED}.",
        "Cost figures are estimated. A user count below 3 is shown as <3.",
    ]


def test_the_page_is_static_and_has_no_external_reference(
    t5_conn: sqlite3.Connection, alpha: tuple[dict[str, object], list[dict[str, object]]]
) -> None:
    for text in (_render(*alpha), _render(*_inputs(t5_conn, "beta"))):
        support.assert_static_html(text)
        assert parse(text).hrefs == ["../index.html", "../health.html"]
        assert text.count("\n") == 1


def test_the_page_is_deterministic_and_the_inputs_are_not_changed(
    alpha: tuple[dict[str, object], list[dict[str, object]]],
) -> None:
    payload, daily = alpha
    before = copy.deepcopy((payload, daily))
    first = _render(payload, daily)
    assert _render(copy.deepcopy(payload), copy.deepcopy(daily)) == first
    assert (payload, daily) == before


@pytest.mark.parametrize(
    "stamp",
    [
        "",
        "2026-13-01",
        "2026-12-1",
        "2026-02-30",
        " 2026-12-01",
        "2026-12-01\n",
        "2026-12-01T00:00Z",
    ],
)
def test_a_generated_at_that_is_not_a_day_is_refused(stamp: str) -> None:
    with pytest.raises(ValueError):
        render_skill({}, [], generated_at=stamp)
    with pytest.raises(ValueError):
        render_skill({}, [], generated_at=cast("Any", None))

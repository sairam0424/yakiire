"""S05 pipeline M3, unit U5b: hostile database text never becomes markup on the skill page.

Every field the skill page echoes (skill key, agent, quality, window, versions, tools, models,
agents, coverage, co-used skills, the day of a daily entry) carries each hostile string in turn.
The pages are read back with `html.parser`: only the tags and attributes of the template and of the
sparklines may appear, no raw control character survives, `printable` runs before `html.escape`
and the accessible label of every sparkline is escaped. Long lists are cut at `MAX_DETAIL_ROWS`.
This module does not run `assert_static_html` on these pages, because several hostile strings are
`http://` text that the page shows as escaped words.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, cast

import pytest

from tests.dash import support
from yakiire.core.terminal import printable
from yakiire.dash.page_skill import MAX_DETAIL_ROWS, render_skill
from yakiire.telemetry.measure_display import HIDDEN

GENERATED = "2026-12-01"
UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
ALLOWED_TAGS = frozenset(
    {
        "html",
        "head",
        "meta",
        "title",
        "style",
        "body",
        "h1",
        "h2",
        "nav",
        "a",
        "table",
        "caption",
        "thead",
        "tbody",
        "tr",
        "th",
        "td",
        "dl",
        "dt",
        "dd",
        "p",
        "footer",
        "svg",
        "polyline",
        "text",
    }
)
ALLOWED_ATTRIBUTES = frozenset(
    {
        "lang",
        "charset",
        "http-equiv",
        "content",
        "scope",
        "colspan",
        "href",
        "aria-label",
        "role",
        "viewbox",
        "width",
        "height",
        "points",
        "fill",
        "stroke",
        "stroke-width",
        "stroke-linejoin",
        "stroke-linecap",
        "x",
        "y",
        "text-anchor",
        "dominant-baseline",
        "font-size",
    }
)
FORBIDDEN_TAGS = ("script", "img", "iframe", "object", "embed")
LINKS = ["../index.html", "../health.html"]
HOSTILE: tuple[str, ...] = (
    "<script>alert(1)</script>",
    '"><img src=x onerror=1>',
    "\x1b[31mred\x1b[0m",
    "\x1b]0;owned\x07",
    "nul\x00byte",
    "\u202eevil\u202c",
    "line\nbreak\rhere\ttab",
    "'single' \"double\" `tick` & <amp>",
    "http://evil.example/x https://evil.example//y //evil.example",
    "javascript:alert(1)",
    "A" * 10_240,
    "\u2028\u2029sep",
    "back\\slash",
)
# every measure key of a payload that the page reads as a number
NUMBER_KEYS = (
    "invocations",
    "inv_agent",
    "inv_user",
    "inv_nested",
    "usage_excl_nested",
    "users",
    "sessions",
    "retained_users",
    "retention_rate",
    "active_users",
    "reach",
    "cost_mean_micros",
    "cost_p50_micros",
    "cost_p90_micros",
    "ctx_added_p50",
    "ctx_added_mean",
    "latency_p50_ms",
    "latency_p90_ms",
    "inv_with_error",
    "error_rate",
    "errors_total",
    "share_on_latest",
    "installs_active",
    "installs_new",
    "installs_removed",
    "adoption",
)


class Recorder(HTMLParser):
    """Records every tag and attribute, the text of each kind of element and the svg labels."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str, str | None]] = []
        self.texts: dict[str, list[str]] = {"title": [], "h1": [], "dd": [], "th": [], "td": []}
        self.hrefs: list[str] = []
        self.labels: list[str] = []
        self._target: tuple[str, list[str]] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        attributes = dict(attrs)
        for name, value in attrs:
            self.attributes.append((tag, name, value))
        if tag == "a":
            self.hrefs.append(attributes.get("href") or "")
        if tag == "svg":
            self.labels.append(attributes.get("aria-label") or "")
        if tag in self.texts:
            self._target = (tag, [])

    def handle_data(self, data: str) -> None:
        if self._target is not None:
            self._target[1].append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._target is not None and self._target[0] == tag:
            self.texts[tag].append("".join(self._target[1]))
            self._target = None


def record(text: str) -> Recorder:
    recorder = Recorder()
    recorder.feed(text)
    recorder.close()
    return recorder


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


def _hostile_payload(value: str) -> dict[str, object]:
    return {
        "schema": 1,
        "skill_key": value,
        "window_end": value,
        "window_days": value,
        "agent": value,
        "team": value,
        "quality": value,
        **{key: value for key in NUMBER_KEYS},
        "co_use": [{"skill": value, "sessions_both": value, "jaccard": value}],
        "tools": {value: 2},
        "models": {value: 1},
        "versions": [{"version": value, "invocations": value, "users": value}],
        "latest_version": value,
        "agents": {value: 3},
        "coverage": {value: value},
    }


def _hostile_daily(value: str) -> list[dict[str, object]]:
    return [
        {"day": value, "invocations": 1, "cost_mean_micros": 2.5, "error_rate": 0.25},
        {"day": value, "invocations": 3, "cost_mean_micros": None, "error_rate": 0.5},
    ]


def _hostile_page(value: str) -> str:
    return render_skill(_hostile_payload(value), _hostile_daily(value), generated_at=GENERATED)


def _assert_only_the_template(text: str) -> Recorder:
    recorder = record(text)
    assert set(recorder.tags) <= ALLOWED_TAGS
    for forbidden in FORBIDDEN_TAGS:
        assert forbidden not in recorder.tags
    for _tag, name, _value in recorder.attributes:
        assert name in ALLOWED_ATTRIBUTES
        assert not name.startswith("on")
        assert name not in ("src", "style", "xmlns")
    assert recorder.hrefs == LINKS
    return recorder


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_hostile_text_never_becomes_a_tag_or_an_attribute(value: str) -> None:
    _assert_only_the_template(_hostile_page(value))


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_no_raw_control_character_survives(value: str) -> None:
    text = _hostile_page(value)
    unsafe = [c for c in text if unicodedata.category(c) in UNSAFE_CATEGORIES and c not in "\n\t"]
    assert unsafe == []
    assert text.count("\n") == 1


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_printable_runs_before_the_escape_in_every_field(value: str) -> None:
    shown = printable(value)
    recorder = _assert_only_the_template(_hostile_page(value))
    assert recorder.texts["h1"] == [shown]
    assert recorder.texts["title"] == [f"Skill {shown}"]
    assert recorder.texts["dd"] == [shown, f"ending {shown} ({shown} days)", shown, shown]
    labels = recorder.texts["th"]
    assert f"Tool: {shown}" in labels
    assert f"Model: {shown}" in labels
    assert f"Agent: {shown}" in labels
    cells = recorder.texts["td"]
    # 25 measure rows, the latest version and its share, three version cells, three co-use cells
    assert cells.count(shown) == 25 + 2 + 3 + 3
    assert f"3 ({shown})" in cells


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_the_sparkline_labels_are_escaped(value: str) -> None:
    shown = printable(value)
    recorder = _assert_only_the_template(_hostile_page(value))
    assert len(recorder.labels) == 3
    for label in recorder.labels:
        assert label.count(shown) == 3  # the skill and the first and the last day
    text = _hostile_page(value)
    assert text.count("<svg ") == 3
    assert "\x1b" not in text


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_a_hostile_latest_version_nobody_used_is_escaped_in_the_zero_use_row(value: str) -> None:
    # `versions` is empty, so the latest release takes the zero-use row, a branch that the
    # all-fields payload above never reaches (there the latest version is also a listed one)
    shown = printable(value)
    payload: dict[str, object] = {"versions": [], "latest_version": value}
    text = render_skill(payload, [], generated_at=GENERATED)
    recorder = _assert_only_the_template(text)
    cells = recorder.texts["td"]
    assert [shown, "0", HIDDEN, "yes"] in [cells[i : i + 4] for i in range(len(cells) - 3)]
    assert "<3" not in text
    assert "<td>0</td><td>&lt;3</td><td>yes</td></tr>" in text
    assert "\x1b" not in text


def test_the_visible_escapes_are_in_the_page_text() -> None:
    text = _hostile_page("\x1b[31mred\x1b[0m")
    assert "\\x1b[31mred\\x1b[0m" in text
    assert "\x1b" not in text
    assert "\\u202e" in _hostile_page("\u202eevil")


def test_a_ten_kilobyte_value_is_kept_whole_and_the_page_stays_well_formed() -> None:
    value = "K" * 10_240
    text = _hostile_page(value)
    recorder = _assert_only_the_template(text)
    assert recorder.texts["h1"] == [value]
    assert text.count("<table>") == text.count("</table>") == 4
    assert text.count("<tbody>") == text.count("</tbody>")


def test_long_lists_are_cut_and_the_rest_is_counted() -> None:
    extra = 10
    total = MAX_DETAIL_ROWS + extra
    names = [f"n{index:03d}" for index in range(total)]
    payload: dict[str, object] = {
        "co_use": [{"skill": name, "sessions_both": 9, "jaccard": 0.5} for name in names],
        "tools": {name: index + 1 for index, name in enumerate(names)},
        "models": {name: index + 1 for index, name in enumerate(names)},
        "versions": [{"version": name, "invocations": 1, "users": 1} for name in names],
        "agents": {name: 1 for name in names},
    }
    recorder = record(render_skill(payload, [], generated_at=GENERATED))
    labels, cells = recorder.texts["th"], recorder.texts["td"]
    for prefix in ("Tool", "Model", "Agent"):
        listed = [label for label in labels if label.startswith(f"{prefix}: n")]
        assert len(listed) == MAX_DETAIL_ROWS
        assert f"{prefix}: others" in labels
    assert cells.count(f"{extra} more not shown") == 5  # tools, models, agents, versions, co-use
    # tools and models keep the highest counts (n010 up); agents tie, so the first names stay
    for prefix, last_cut, first_kept in (("Tool", "n009", "n010"), ("Model", "n009", "n010")):
        assert f"{prefix}: {last_cut}" not in labels
        assert f"{prefix}: {first_kept}" in labels
    assert "Agent: n049" in labels
    assert "Agent: n050" not in labels
    # versions and co-use keep the order they came in
    assert cells.count("n049") == 2
    assert "n050" not in cells


def test_odd_shapes_in_a_payload_never_break_the_page() -> None:
    odd = cast(
        "Mapping[str, object]",
        {
            "skill_key": 7,
            "window_days": [1],
            "co_use": ["x", 3, None, {"skill": None}],
            "tools": ["not", "a", "mapping"],
            "models": {"m": True, "n": "3", "o": 2.5},
            "versions": ["x", {"version": None, "users": None}],
            "latest_version": 5,
            "agents": {"a": 1},
            "coverage": "text",
        },
    )
    daily = cast("Any", [None, "x", 3, {"day": 7, "invocations": [1]}])
    recorder = _assert_only_the_template(render_skill(odd, daily, generated_at=GENERATED))
    assert recorder.texts["h1"] == ["7"]
    assert len(recorder.labels) == 3


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_a_hostile_generated_at_is_refused(value: str) -> None:
    with pytest.raises(ValueError):
        render_skill({}, [], generated_at=value)

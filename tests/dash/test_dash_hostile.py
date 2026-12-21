"""S05 pipeline M3, unit U5a: hostile database text never becomes markup on a page.

Every field a page echoes (skill key, quality, agent, version, status and the date of a window)
carries each hostile string in turn. The pages are read back with `html.parser`: only the tags and
attributes of the template may appear, no raw control character survives, `printable` is applied
before `html.escape`, and a key that `page_name` refuses gets no link. This module deliberately
does not run `assert_static_html` on these pages, because several hostile strings are `http://`
text that the page shows as escaped words.
"""

from __future__ import annotations

import unicodedata
from html.parser import HTMLParser
from pathlib import Path

import pytest

from tests.dash import support
from yakiire.core.terminal import printable
from yakiire.dash.pages import layout, render_health, render_index
from yakiire.dash.read import LEADER_KEYS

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
        "section",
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
    }
)
ALLOWED_ATTRIBUTES = frozenset(
    {"lang", "charset", "http-equiv", "content", "scope", "id", "href", "colspan", "aria-label"}
)
FORBIDDEN_TAGS = ("script", "img", "iframe", "object", "embed")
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


class Recorder(HTMLParser):
    """Records every tag and attribute and the text of the cells, the title and the facts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str, str | None]] = []
        self.cells: list[str] = []
        self.cell_links: list[list[str]] = []
        self.dd: list[str] = []
        self.title = ""
        self._target: list[str] | None = None
        self._links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        for name, value in attrs:
            self.attributes.append((tag, name, value))
        if tag == "a" and self._target is not None:
            self._links.append(dict(attrs).get("href") or "")
        if tag in ("td", "title", "dd"):
            self._target = []
            self._links = []

    def handle_data(self, data: str) -> None:
        if self._target is not None:
            self._target.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._target is None or tag not in ("td", "title", "dd"):
            return
        text = "".join(self._target)
        if tag == "td":
            self.cells.append(text)
            self.cell_links.append(self._links)
        elif tag == "dd":
            self.dd.append(text)
        else:
            self.title = text
        self._target = None


def record(text: str) -> Recorder:
    recorder = Recorder()
    recorder.feed(text)
    recorder.close()
    return recorder


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


def _hostile_index(value: str) -> str:
    skill = {
        "rank": 1,
        "skill_key": value,
        "quality": value,
        "agent": value,
        "team": value,
        "version": value,
        "invocations": 3,
        "users": "<3",
        "retention_rate": "<3",
        "cost_mean_micros": 1.5,
        "error_rate": 0.1,
    }
    one = {"schema": 1, "days": 28, "window_end": value, "skills": [skill]}
    return render_index({key: {**one, "by": key} for key in LEADER_KEYS}, generated_at=GENERATED)


def _hostile_health(value: str) -> str:
    payload: dict[str, object] = {
        "ingest_lag_seconds": 1.0,
        "unattributed": {value: 1},
        "coverage": [{"agent": value, "agent_version": value, "sessions": 2}],
        "last_rollup": {
            "status": value,
            "started_at": value,
            "finished_at": value,
            "sessions_built": 1,
            "error": value,
        },
        "newest_window_end": value,
    }
    return render_health(payload, generated_at=GENERATED, skipped=1)


def _assert_only_the_template(text: str) -> Recorder:
    recorder = record(text)
    assert set(recorder.tags) <= ALLOWED_TAGS
    for forbidden in FORBIDDEN_TAGS:
        assert forbidden not in recorder.tags
    for _tag, name, _value in recorder.attributes:
        assert name in ALLOWED_ATTRIBUTES
        assert not name.startswith("on")
        assert name != "src"
    return recorder


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_hostile_text_never_becomes_a_tag_or_an_attribute(value: str) -> None:
    _assert_only_the_template(_hostile_index(value))
    _assert_only_the_template(_hostile_health(value))


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_no_raw_control_character_survives(value: str) -> None:
    for text in (_hostile_index(value), _hostile_health(value), layout(value, "")):
        unsafe = [
            c for c in text if unicodedata.category(c) in UNSAFE_CATEGORIES and c not in "\n\t"
        ]
        assert unsafe == []
        assert text.count("\n") == 1


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_printable_runs_before_the_escape(value: str) -> None:
    index = _assert_only_the_template(_hostile_index(value))
    expected = printable(value)
    assert expected in index.cells
    assert index.cells.count(expected) >= 2 * len(LEADER_KEYS)
    health = _assert_only_the_template(_hostile_health(value))
    assert health.dd.count(expected) >= 1
    assert health.cells.count(expected) >= 2


def test_the_visible_escapes_are_in_the_page_text() -> None:
    text = _hostile_index("\x1b[31mred\x1b[0m")
    assert "\\x1b[31mred\\x1b[0m" in text
    assert "\x1b" not in text
    assert "\\u202e" in _hostile_index("\u202eevil")


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_a_hostile_key_gets_no_link(value: str) -> None:
    recorder = _assert_only_the_template(_hostile_index(value))
    hrefs = [href for _tag, name, href in recorder.attributes if name == "href"]
    assert set(hrefs) == {f"#by-{key}" for key in LEADER_KEYS} | {"health.html"}
    assert recorder.cell_links
    assert all(links == [] for links in recorder.cell_links)


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_the_title_is_escaped(value: str) -> None:
    text = layout(value, "<p>x</p>")
    recorder = _assert_only_the_template(text)
    assert recorder.title == printable(value)
    assert "<script" not in text.lower()
    assert text.count("<title>") == 1


def test_a_ten_kilobyte_key_is_kept_whole_and_the_page_stays_well_formed() -> None:
    value = "K" * 10_240
    text = _hostile_index(value)
    recorder = _assert_only_the_template(text)
    assert value in recorder.cells
    assert text.count("<table>") == len(LEADER_KEYS)
    assert text.count("</table>") == len(LEADER_KEYS)


@pytest.mark.parametrize("value", HOSTILE, ids=range(len(HOSTILE)))
def test_a_hostile_generated_at_is_refused(value: str) -> None:
    with pytest.raises(ValueError):
        render_index({}, generated_at=value)
    with pytest.raises(ValueError):
        render_health({}, generated_at=value)

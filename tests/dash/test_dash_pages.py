"""S05 pipeline M3, unit U5a: the layout, `esc`, the index page and the health page.

The index tests read the T5 database through the shipped `api.skills_payload`, so the page is
built from the real payload shape; the health tests use hand-written payloads whose every value is
distinct, so each fact on the page can only come from its own field. Pages are read back with
`html.parser`, never with string search alone.
"""

from __future__ import annotations

import copy
import sqlite3
from collections.abc import Iterator
from html.parser import HTMLParser
from pathlib import Path
from typing import NamedTuple

import pytest

from tests.dash import support
from yakiire.dash.api import health_payload, skills_payload
from yakiire.dash.names import PAGE_NAME_PATTERN
from yakiire.dash.pages import CONTENT_SECURITY_POLICY, esc, layout, render_health, render_index
from yakiire.dash.read import LEADER_KEYS

GENERATED = "2026-12-01"
NOW = "2026-11-27T00:00:00.000Z"
VOID_TAGS = frozenset({"meta", "br", "hr", "img", "input", "link"})
EMPTY_SKILLS_TEXT = "No measured skills in this window."


class Cell(NamedTuple):
    text: str
    links: tuple[str, ...]


class Page(HTMLParser):
    """What the tests look at: sections, anchors, table cells, facts, footer, meta and balance."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.problems: list[str] = []
        self.open_tags: list[str] = []
        self.title = ""
        self.metas: list[dict[str, str | None]] = []
        self.hrefs: list[str] = []
        self.nav_hrefs: list[str] = []
        self.section_ids: list[str] = []
        self.headers: dict[str, list[str]] = {}
        self.rows: dict[str, list[list[Cell]]] = {}
        self.facts: dict[str, str] = {}
        self.footer: list[str] = []
        self._section = ""
        self._in_nav = False
        self._in_footer = False
        self._row: list[Cell] | None = None
        self._cell: list[str] | None = None
        self._cell_links: list[str] = []
        self._buffer: list[str] | None = None
        self._label = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag not in VOID_TAGS:
            self.open_tags.append(tag)
        if tag == "meta":
            self.metas.append(attributes)
        elif tag == "section":
            self._section = attributes.get("id") or ""
            self.section_ids.append(self._section)
        elif tag == "nav":
            self._in_nav = True
        elif tag == "footer":
            self._in_footer = True
        elif tag == "a":
            href = attributes.get("href") or ""
            self.hrefs.append(href)
            self._cell_links.append(href)
            if self._in_nav:
                self.nav_hrefs.append(href)
        elif tag == "tr":
            self._row = []
        elif tag in ("td", "th"):
            self._cell = []
            self._cell_links = []
        elif tag in ("title", "dt", "dd", "p"):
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
        scope = self._section or "page"
        if tag == "nav":
            self._in_nav = False
        elif tag == "footer":
            self._in_footer = False
        elif tag == "section":
            self._section = ""
        elif tag == "th":
            self.headers.setdefault(scope, []).append("".join(self._cell or []))
            self._cell = None
        elif tag == "td" and self._row is not None:
            self._row.append(Cell("".join(self._cell or []), tuple(self._cell_links)))
            self._cell = None
        elif tag == "tr":
            if self._row:
                self.rows.setdefault(scope, []).append(self._row)
            self._row = None
        elif tag == "title":
            self.title = text
        elif tag == "dt":
            self._label = text
        elif tag == "dd":
            self.facts[self._label] = text
        elif tag == "p" and self._in_footer:
            self.footer.append(text)
        if tag in ("title", "dt", "dd", "p"):
            self._buffer = None


def parse(text: str) -> Page:
    """Parse `text`; a tag that is not closed in order is a failure."""
    page = Page()
    page.feed(text)
    page.close()
    assert page.problems == []
    assert page.open_tags == []
    return page


def fact(page: Page, fragment: str) -> str:
    """The value of the one fact whose label holds `fragment`."""
    found = [value for label, value in page.facts.items() if fragment.lower() in label.lower()]
    assert len(found) == 1, f"{fragment!r}: {found}"
    return found[0]


def skill_row(page: Page, section: str, key: str) -> list[Cell]:
    found = [row for row in page.rows[section] if row[0].text == key]
    assert len(found) == 1, f"{key!r} in {section}"
    return found[0]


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


@pytest.fixture
def t5_payloads(t5_conn: sqlite3.Connection) -> dict[str, dict[str, object]]:
    return {key: skills_payload(t5_conn, by=key) for key in LEADER_KEYS}


@pytest.fixture
def t5_health(t5_conn: sqlite3.Connection) -> dict[str, object]:
    return health_payload(t5_conn, now=NOW)


def _skill(key: str, **fields: object) -> dict[str, object]:
    base: dict[str, object] = {
        "rank": 1,
        "skill_key": key,
        "quality": "full",
        "invocations": 9,
        "users": 5,
        "retention_rate": 0.5,
        "cost_mean_micros": 12.5,
        "error_rate": 0.25,
    }
    return {**base, **fields}


def _payloads_of(*skills: dict[str, object]) -> dict[str, dict[str, object]]:
    one = {"schema": 1, "days": 28, "window_end": "2026-11-26", "skills": list(skills)}
    return {key: {**one, "by": key} for key in LEADER_KEYS}


HEALTH: dict[str, object] = {
    "schema": 1,
    "ingest_lag_seconds": 12.5,
    "batches": 7,
    "records_accepted": 41,
    "records_duplicate": 3,
    "records_rejected": 2,
    "attrs_dropped_total": 5,
    "unattributed": {"third-party": 13, "custom_skill": 11},
    "coverage": [
        {"agent": "claude-code", "agent_version": "2.1.0", "sessions": 17},
        {"agent": "claude-code", "agent_version": None, "sessions": 19},
    ],
    "last_rollup": {
        "status": "ok",
        "started_at": "2026-11-26T11:00:00.000Z",
        "finished_at": "2026-11-26T11:00:05.000Z",
        "sessions_built": 23,
        "error": "boom /Users/someone/secret/path",
    },
    "newest_window_end": "2026-11-26",
    "error": "top level boom /private/path",
}


def test_the_index_has_five_sections_and_five_anchors(
    t5_payloads: dict[str, dict[str, object]],
) -> None:
    page = parse(render_index(t5_payloads, generated_at=GENERATED))
    assert page.section_ids == [f"by-{key}" for key in LEADER_KEYS]
    assert page.nav_hrefs == [f"#by-{key}" for key in LEADER_KEYS]
    assert set(page.section_ids) == {"by-users", "by-usage", "by-retention", "by-cost", "by-errors"}


def test_the_index_columns_and_the_cost_label(t5_payloads: dict[str, dict[str, object]]) -> None:
    page = parse(render_index(t5_payloads, generated_at=GENERATED))
    for key in LEADER_KEYS:
        headers = page.headers[f"by-{key}"]
        assert [h.split(" ")[0] for h in headers] == [
            "Skill",
            "Users",
            "Usage",
            "Retention",
            "Cost",
            "Errors",
            "Quality",
        ]
        assert "estimated" in headers[4]


def test_alpha_and_beta_show_a_hidden_users_count(
    t5_payloads: dict[str, dict[str, object]],
) -> None:
    text = render_index(t5_payloads, generated_at=GENERATED)
    page = parse(text)
    assert "&lt;3" in text
    for key in LEADER_KEYS:
        alpha = skill_row(page, f"by-{key}", "alpha")
        beta = skill_row(page, f"by-{key}", "beta")
        assert alpha[1].text == "<3"
        assert "2" not in alpha[1].text
        assert beta[1].text == "<3"
        assert alpha[3].text == "<3"


def test_alpha_and_beta_rows_hold_their_stored_measures(
    t5_payloads: dict[str, dict[str, object]],
) -> None:
    page = parse(render_index(t5_payloads, generated_at=GENERATED))
    alpha = skill_row(page, "by-users", "alpha")
    beta = skill_row(page, "by-users", "beta")
    # invocations, mean cost in micros, error rate and quality of the T5 table
    assert [cell.text for cell in alpha[2:]] == ["5", "<3", "300.0", "40.0%", "full"]
    assert [cell.text for cell in beta[2:]] == ["4", "<3", "67.5", "0.0%", "full"]


def test_the_page_carries_the_content_security_policy(
    t5_payloads: dict[str, dict[str, object]], t5_health: dict[str, object]
) -> None:
    pages = [
        render_index(t5_payloads, generated_at=GENERATED),
        render_health(t5_health, generated_at=GENERATED),
    ]
    for text in pages:
        metas = [m for m in parse(text).metas if m.get("http-equiv") == "Content-Security-Policy"]
        assert [m.get("content") for m in metas] == [
            "default-src 'none'; style-src 'unsafe-inline'"
        ]
    assert CONTENT_SECURITY_POLICY == "default-src 'none'; style-src 'unsafe-inline'"


def test_every_link_is_relative(
    t5_payloads: dict[str, dict[str, object]], t5_health: dict[str, object]
) -> None:
    index = parse(render_index(t5_payloads, generated_at=GENERATED))
    health = parse(render_health(t5_health, generated_at=GENERATED))
    allowed_anchors = {f"#by-{key}" for key in LEADER_KEYS}
    for href in index.hrefs:
        assert href in allowed_anchors | {"health.html"} or PAGE_NAME_PATTERN.fullmatch(href)
    assert set(health.hrefs) == {"index.html"}
    skill_links = {href for href in index.hrefs if href.startswith("skills/")}
    assert skill_links == {"skills/alpha.html", "skills/beta.html"}


def test_every_page_is_static_and_well_formed(
    t5_payloads: dict[str, dict[str, object]], t5_health: dict[str, object]
) -> None:
    texts = [
        render_index(t5_payloads, generated_at=GENERATED),
        render_index({}, generated_at=GENERATED),
        render_health(t5_health, generated_at=GENERATED),
        render_health(HEALTH, generated_at=GENERATED, skipped=2),
        render_health({}, generated_at=GENERATED),
        layout("title", "<p>body</p>"),
    ]
    for text in texts:
        support.assert_static_html(text)
        parse(text)
        assert "//" not in text
        assert "xmlns" not in text
        assert " src=" not in text
        assert text.startswith("<!doctype html><html lang=")
        assert text.endswith("</html>\n")


def test_health_shows_every_field(t5_health: dict[str, object]) -> None:
    page = parse(render_health(HEALTH, generated_at=GENERATED, skipped=4))
    assert fact(page, "ingest lag") == "12.5"
    assert fact(page, "batches") == "7"
    assert fact(page, "accepted") == "41"
    assert fact(page, "duplicate") == "3"
    assert fact(page, "rejected") == "2"
    assert fact(page, "dropped") == "5"
    assert fact(page, "custom_skill") == "11"
    assert fact(page, "third-party") == "13"
    assert fact(page, "Status") == "ok"
    assert fact(page, "Started") == "2026-11-26T11:00:00.000Z"
    assert fact(page, "Finished") == "2026-11-26T11:00:05.000Z"
    assert fact(page, "Sessions built") == "23"
    assert fact(page, "newest window end") == "2026-11-26"
    assert [[c.text for c in row] for row in page.rows["page"]] == [
        ["claude-code", "2.1.0", "17"],
        ["claude-code", "n/a", "19"],
    ]
    assert page.headers["page"] == ["Agent", "Agent version", "Sessions"]
    assert "Measured skills on no list: 4" in page.footer
    real = parse(render_health(t5_health, generated_at=GENERATED))
    assert fact(real, "ingest lag") == "n/a"
    assert fact(real, "batches") == "0"


def test_health_labels_coverage_as_sessions() -> None:
    text = render_health(HEALTH, generated_at=GENERATED)
    assert "sessions, not users" in text


def test_health_never_shows_an_error_text() -> None:
    text = render_health(HEALTH, generated_at=GENERATED)
    assert "boom" not in text
    assert "/Users/someone" not in text
    assert "/private/path" not in text


def test_health_shows_missing_values_as_na() -> None:
    bare: dict[str, object] = {
        "ingest_lag_seconds": None,
        "unattributed": {},
        "coverage": [],
        "last_rollup": None,
        "newest_window_end": None,
    }
    page = parse(render_health(bare, generated_at=GENERATED))
    assert fact(page, "ingest lag") == "n/a"
    assert fact(page, "batches") == "n/a"
    assert fact(page, "custom_skill") == "n/a"
    assert fact(page, "third-party") == "n/a"
    assert fact(page, "newest window end") == "n/a"
    assert [[c.text for c in row] for row in page.rows["page"]] == [["No sessions are stored."]]
    assert "No rollup has run." in render_health(bare, generated_at=GENERATED)


def test_a_hidden_count_in_health_renders_as_the_floor() -> None:
    payload: dict[str, object] = {**HEALTH, "unattributed": {"custom_skill": "<3"}}
    text = render_health(payload, generated_at=GENERATED)
    assert fact(parse(text), "custom_skill") == "<3"
    assert "&lt;3" in text


def test_the_footer_states_the_window_the_date_and_the_skipped_count(
    t5_payloads: dict[str, dict[str, object]],
) -> None:
    plain = parse(render_index(t5_payloads, generated_at=GENERATED)).footer
    assert any("2026-11-26" in line and "28 days" in line for line in plain)
    assert any(GENERATED in line for line in plain)
    assert not any("not on any list" in line for line in plain)
    skipped = parse(render_index(t5_payloads, generated_at=GENERATED, skipped=3)).footer
    assert "3 measured skills are not on any list" in skipped
    zero = parse(render_index(t5_payloads, generated_at=GENERATED, skipped=0)).footer
    assert not any("not on any list" in line for line in zero)


def test_an_empty_index_has_five_empty_tables() -> None:
    page = parse(render_index({}, generated_at=GENERATED))
    for key in LEADER_KEYS:
        assert [[c.text for c in row] for row in page.rows[f"by-{key}"]] == [[EMPTY_SKILLS_TEXT]]
    assert any("No measured window" in line for line in page.footer)


def test_the_output_is_deterministic(
    t5_payloads: dict[str, dict[str, object]], t5_health: dict[str, object]
) -> None:
    first = render_index(t5_payloads, generated_at=GENERATED, skipped=1)
    assert first == render_index(t5_payloads, generated_at=GENERATED, skipped=1)
    reordered = dict(reversed(list(t5_payloads.items())))
    assert first == render_index(reordered, generated_at=GENERATED, skipped=1)
    unattributed = {"third-party": 1, "custom_skill": 2}
    left = render_health({**HEALTH, "unattributed": unattributed}, generated_at=GENERATED)
    flipped = dict(reversed(list(unattributed.items())))
    assert left == render_health({**HEALTH, "unattributed": flipped}, generated_at=GENERATED)
    assert render_health(t5_health, generated_at=GENERATED) == render_health(
        t5_health, generated_at=GENERATED
    )


def test_a_key_that_fails_page_name_has_no_link() -> None:
    payloads = _payloads_of(
        _skill("alpha"),
        _skill("plugin:skill"),
        _skill("bad key/../x"),
        _skill("x" * 65),
        _skill("alpha\n"),
    )
    page = parse(render_index(payloads, generated_at=GENERATED))
    rows = {row[0].text: row[0] for row in page.rows["by-users"]}
    assert rows["alpha"].links == ("skills/alpha.html",)
    assert rows["plugin:skill"].links == ("skills/plugin~skill.html",)
    assert rows["bad key/../x"].links == ()
    assert rows["x" * 65].links == ()
    assert rows["alpha\\n"].links == ()
    linked = {"skills/alpha.html", "skills/plugin~skill.html", "health.html"}
    assert all(href in linked or href.startswith("#by-") for href in page.hrefs)


def test_a_missing_cost_is_na_and_never_zero() -> None:
    missing = {k: v for k, v in _skill("missing-cost").items() if k != "cost_mean_micros"}
    payloads = _payloads_of(
        _skill("none-cost", cost_mean_micros=None),
        _skill("zero-cost", cost_mean_micros=0.0),
        missing,
    )
    page = parse(render_index(payloads, generated_at=GENERATED))
    cells = {row[0].text: row[4].text for row in page.rows["by-users"]}
    assert cells == {"none-cost": "n/a", "zero-cost": "0.0", "missing-cost": "n/a"}


def test_rendering_does_not_change_its_input(t5_payloads: dict[str, dict[str, object]]) -> None:
    before = copy.deepcopy(t5_payloads)
    render_index(t5_payloads, generated_at=GENERATED, skipped=2)
    assert t5_payloads == before
    health = copy.deepcopy(HEALTH)
    render_health(HEALTH, generated_at=GENERATED)
    assert health == HEALTH


def test_esc_escapes_markup_and_control_codes() -> None:
    assert esc("<b>&\"'") == "&lt;b&gt;&amp;&quot;&#x27;"
    assert esc("\x1b[31m") == "\\x1b[31m"
    assert esc("a\x00b") == "a\\x00b"
    assert esc("\u202e") == "\\u202e"
    assert esc("a\nb") == "a\\nb"
    assert esc(5) == "5"
    assert esc("<3") == "&lt;3"


def test_layout_escapes_the_title_and_keeps_the_body() -> None:
    text = layout('<i>t</i> & "q"', "<p>body</p>")
    page = parse(text)
    assert page.title == '<i>t</i> & "q"'
    assert "<title>&lt;i&gt;t&lt;/i&gt; &amp; &quot;q&quot;</title>" in text
    assert text.count("<p>body</p>") == 1
    assert '<meta charset="utf-8">' in text


@pytest.mark.parametrize(
    "bad", ["2026-13-01", "2026-12-1", "today", "", "２０２６-12-01", "2026-02-30"]
)
def test_generated_at_must_be_a_real_date(bad: str) -> None:
    with pytest.raises(ValueError):
        render_index({}, generated_at=bad)
    with pytest.raises(ValueError):
        render_health({}, generated_at=bad)

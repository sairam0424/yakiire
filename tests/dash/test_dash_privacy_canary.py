"""S05 pipeline M3, unit U7: the privacy canary over the whole built site, through `dash build`.

The T5 database gets three kinds of needles that must never reach a page: the user keys (renamed
to distinctive values so a short key cannot match by chance), a raw user reference that was stored
by mistake in a session row, and a prompt text that was stored by mistake in an invocation row.
The control scan of the database folder proves the needles really are on disk and the scanner
finds them; the scan of the output tree then finds none (every page, the marker and any leftover).

The second half pins the floor of measure_display on the public pages: alpha has 2 users, 1
retained user and 2 active installs, so the Users, Retained users and Active installs cells show
the hidden count `<3` and never the number, on the ranked tables, on the skill page and in the
per-version table.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from html.parser import HTMLParser
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner

from tests.dash import build_support as bs
from tests.dash import support
from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.measure_support import insert_invocation, insert_session
from yakiire.dash import cli
from yakiire.dash.cli import dash_app

RAW_USER_REF: Final[str] = "raw-user-ref-canary-5a9c3e"
PROMPT_TEXT: Final[str] = "prompt-text-canary-b71d04 please summarise the private file"
KEY_PREFIX: Final[str] = "uk-canary-5f0e-"
USER_KEYS: Final[tuple[str, ...]] = tuple(f"{KEY_PREFIX}U{n}" for n in range(1, 5))
NEEDLES: Final[tuple[bytes, ...]] = tuple(
    text.encode() for text in (RAW_USER_REF, PROMPT_TEXT, *USER_KEYS)
)
HIDDEN: Final[str] = "<3"
FLOORED_LABELS: Final[frozenset[str]] = frozenset({"Users", "Retained users", "Active installs"})
SMALL_COUNTS: Final[frozenset[str]] = frozenset({"1", "2"})
KEY_TABLES: Final[tuple[str, ...]] = ("tel_invocation", "tel_session", "tel_install_event")
EXIT_OK: Final[int] = 0

runner = CliRunner()


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)
    monkeypatch.setattr(cli, "_now", lambda: bs.NOW)


def _plant_needles(conn: sqlite3.Connection) -> None:
    for table in KEY_TABLES:
        conn.execute(f"UPDATE {table} SET user_key = ? || user_key", (KEY_PREFIX,))
    conn.commit()
    insert_session(conn, "S-RAW", RAW_USER_REF, "2026-11-26")
    insert_invocation(
        conn,
        "i-prompt",
        skill_key="alpha",
        user_key=USER_KEYS[0],
        session_id="S-RAW",
        day="2026-11-26",
        owner_model=PROMPT_TEXT,
    )


def _home_with_needles(root: Path) -> Path:
    home = root / "home"
    home.mkdir()
    conn = support.make_db(home)[1]
    try:
        _plant_needles(conn)
    finally:
        conn.close()
    return home


def _build(root: Path) -> tuple[Path, Path]:
    home = _home_with_needles(root)
    out = root / "site"
    result = runner.invoke(dash_app, ["build", "--out", str(out), "--home", str(home)])
    assert (result.exit_code, result.stderr) == (EXIT_OK, "")
    return home, out


class _Rows(HTMLParser):
    """The rows of every table: a list of (tag, scope, text) per cell."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.rows: list[list[tuple[str, str, str]]] = []
        self._row: list[tuple[str, str, str]] | None = None
        self._cell: tuple[str, str] | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "tr":
            self._row = []
        elif tag in ("th", "td") and self._row is not None:
            self._cell = (tag, dict(attrs).get("scope") or "")
            self._text = []

    def handle_data(self, data: str) -> None:
        if self._cell is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("th", "td") and self._cell is not None and self._row is not None:
            self._row.append((self._cell[0], self._cell[1], "".join(self._text).strip()))
            self._cell = None
        elif tag == "tr" and self._row is not None:
            self.rows.append(self._row)
            self._row = None


def labelled_cells(page: str) -> list[tuple[str, str]]:
    """(label, value) of every cell of every table: the column header, or the row header."""
    parser = _Rows()
    parser.feed(page)
    parser.close()
    pairs: list[tuple[str, str]] = []
    header: list[str] = []
    for row in parser.rows:
        if row and all(kind == "th" and scope == "col" for kind, scope, _text in row):
            header = [text for _kind, _scope, text in row]
        elif len(row) == 2 and row[0][0] == "th" and row[1][0] == "td":
            pairs.append((row[0][2], row[1][2]))
        elif header and all(kind == "td" for kind, _scope, _text in row):
            pairs.extend(zip(header, (text for _kind, _scope, text in row), strict=False))
    return pairs


def floored_values(page: str) -> list[str]:
    return [value for label, value in labelled_cells(page) if label in FLOORED_LABELS]


def _pages(out: Path) -> Iterator[tuple[str, str]]:
    for name in sorted(bs.contents(out)):
        if name.endswith(".html"):
            yield name, (out / name).read_text(encoding="utf-8")


# --- the needles ---------------------------------------------------------------------------------


def test_the_control_scan_finds_every_kind_of_needle_in_the_database_folder(tmp_path: Path) -> None:
    home, _out = _build(tmp_path)
    found = scan_tree(home, NEEDLES)
    assert [path.name for path in found] == ["yakiire.db"]
    data = (home / "yakiire.db").read_bytes()
    assert all(needle in data for needle in NEEDLES)


def test_no_byte_of_the_built_site_holds_a_needle(tmp_path: Path) -> None:
    _home, out = _build(tmp_path)
    assert bs.layout(out) == bs.T5_LAYOUT
    assert scan_tree(out, NEEDLES) == []


def test_the_scan_of_the_site_would_see_a_needle_if_one_were_there(tmp_path: Path) -> None:
    _home, out = _build(tmp_path)
    (out / "index.html").write_bytes((out / "index.html").read_bytes() + USER_KEYS[1].encode())
    assert [path.name for path in scan_tree(out, NEEDLES)] == ["index.html"]


def test_a_rebuild_over_the_same_folder_leaves_no_needle_either(tmp_path: Path) -> None:
    home, out = _build(tmp_path)
    again = runner.invoke(dash_app, ["build", "--out", str(out), "--home", str(home)])
    assert again.exit_code == EXIT_OK
    assert scan_tree(out, NEEDLES) == []


# --- the floor of the user counts ----------------------------------------------------------------


def test_the_cell_reader_finds_the_floored_labels_on_the_pages(tmp_path: Path) -> None:
    _home, out = _build(tmp_path)
    pages = dict(_pages(out))
    assert floored_values(pages["index.html"]) != []
    labels = {label for label, _value in labelled_cells(pages["skills/alpha.html"])}
    assert labels >= FLOORED_LABELS


def test_the_cell_reader_sees_a_small_count_in_a_synthetic_page() -> None:
    page = (
        '<table><thead><tr><th scope="col">Skill</th><th scope="col">Users</th></tr></thead>'
        "<tr><td>alpha</td><td>2</td></tr></table>"
        '<table><tr><th scope="row">Retained users</th><td>1</td></tr></table>'
    )
    assert floored_values(page) == ["2", "1"]


def test_the_ranked_tables_show_the_hidden_count_in_the_users_column(tmp_path: Path) -> None:
    _home, out = _build(tmp_path)
    values = floored_values((out / "index.html").read_text(encoding="utf-8"))
    assert values
    assert set(values) == {HIDDEN}


def test_the_alpha_page_shows_the_hidden_count_for_users_retained_and_installs(
    tmp_path: Path,
) -> None:
    _home, out = _build(tmp_path)
    page = (out / "skills" / "alpha.html").read_text(encoding="utf-8")
    shown = {label: value for label, value in labelled_cells(page) if label in FLOORED_LABELS}
    assert shown["Users"] == HIDDEN
    assert shown["Retained users"] == HIDDEN
    assert shown["Active installs"] == HIDDEN


def test_no_page_shows_a_small_count_in_a_users_retained_or_installs_cell(tmp_path: Path) -> None:
    _home, out = _build(tmp_path)
    leaks = {
        name: [value for value in floored_values(page) if value in SMALL_COUNTS]
        for name, page in _pages(out)
    }
    assert {name: values for name, values in leaks.items() if values} == {}

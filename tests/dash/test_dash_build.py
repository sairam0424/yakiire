"""S05 pipeline M3, unit U6: `build_site` writes the frozen layout and refuses what is not ours.

The pages come from the T5 database through the shipped payload functions. Folders are looked at
as they are on disk: the exact set of files, their modes under three umasks, the marker, a rebuild
byte for byte, and what a rebuild removes (only the validated names of the old marker). The
refusals (a foreign folder, a link, a file, a missing parent) are checked against a snapshot of
the folder taken before and after, folder times included.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.dash import build_support as bs
from tests.dash import support
from yakiire.core.errors import ConfigError
from yakiire.dash import build
from yakiire.dash.build import MARKER_SCHEMA, BuildSummary, build_site
from yakiire.dash.names import MARKER_NAME
from yakiire.telemetry.store import open_store

PAGES: Final[list[str]] = [
    "health.html",
    "index.html",
    "skills/alpha.html",
    "skills/beta.html",
]
_HREF_PATTERN: Final[re.Pattern[str]] = re.compile(r'href="([^"]*)"')
_COPY_SQL: Final[str] = (
    "INSERT INTO tel_measure_window (id, window_end, window_days, skill_key, agent, team,"
    " measures_json, quality, built_at) SELECT ? || id, window_end, window_days, ?, agent, team,"
    " measures_json, quality, built_at FROM tel_measure_window WHERE skill_key = 'alpha'"
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


def _built(tmp_path: Path, name: str = "site") -> tuple[Path, Path, BuildSummary]:
    db = bs.make_t5_path(tmp_path)
    out = tmp_path / name
    with bs.reader(db) as conn:
        summary = build_site(conn, out, now=bs.NOW)
    return db, out, summary


def _copy_alpha_as(db: Path, keys: list[str]) -> None:
    with bs.writer(db) as conn:
        for index, key in enumerate(keys):
            conn.execute(_COPY_SQL, (f"copy{index}-", key))
        conn.commit()


def _drop_beta(db: Path) -> None:
    with bs.writer(db) as conn:
        conn.execute("DELETE FROM tel_measure_window WHERE skill_key = 'beta'")
        conn.execute("DELETE FROM tel_measure_daily WHERE skill_key = 'beta'")
        conn.commit()


def test_a_new_folder_gets_the_frozen_layout(tmp_path: Path) -> None:
    _db, out, summary = _built(tmp_path)

    assert summary == BuildSummary(out=str(out), pages=4, skills=2, skipped=0, removed=0)
    assert bs.layout(out) == bs.T5_LAYOUT
    marker = json.loads((out / MARKER_NAME).read_text(encoding="utf-8"))
    assert marker == {"schema": 1, "tool": "yakiire dash", "files": PAGES}
    assert MARKER_SCHEMA == 1


def test_every_page_is_static_and_names_its_subject(tmp_path: Path) -> None:
    _db, out, _summary = _built(tmp_path)

    for name in PAGES:
        support.assert_static_html((out / name).read_text(encoding="utf-8"))
    assert "alpha" in (out / "skills/alpha.html").read_text(encoding="utf-8")
    assert "beta" in (out / "skills/beta.html").read_text(encoding="utf-8")
    assert "Pipeline health" in (out / "health.html").read_text(encoding="utf-8")


def test_an_existing_empty_folder_is_filled(tmp_path: Path) -> None:
    db = bs.make_t5_path(tmp_path)
    out = tmp_path / "site"
    out.mkdir()

    with bs.reader(db) as conn:
        summary = build_site(conn, out, now=bs.NOW)

    assert summary.pages == 4
    assert bs.layout(out) == bs.T5_LAYOUT


def test_a_rebuild_into_a_marked_folder_is_byte_identical(tmp_path: Path) -> None:
    db, out, first = _built(tmp_path)
    before = bs.contents(out)

    with bs.reader(db) as conn:
        second = build_site(conn, out, now=bs.NOW)

    assert second == first
    assert bs.contents(out) == before


def test_the_date_on_every_page_is_the_date_of_now(tmp_path: Path) -> None:
    db, out, _summary = _built(tmp_path)
    with bs.reader(db) as conn:
        build_site(conn, out, now=bs.LATER)

    for name in PAGES:
        text = (out / name).read_text(encoding="utf-8")
        assert "Generated 2031-02-03." in text
        assert "2026-11-27" not in text


@pytest.mark.parametrize("mask", [0o000, 0o022, 0o077])
def test_files_are_0644_and_folders_0755_under_the_umask(tmp_path: Path, mask: int) -> None:
    db = bs.make_t5_path(tmp_path)
    out = tmp_path / "site"
    previous = os.umask(mask)
    try:
        with bs.reader(db) as conn:
            build_site(conn, out, now=bs.NOW)
    finally:
        os.umask(previous)

    for folder in (out, out / "skills"):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o755 & ~mask
    for name in bs.T5_LAYOUT:
        assert stat.S_IMODE((out / name).stat().st_mode) == 0o644 & ~mask, name


def test_a_rebuild_removes_only_the_pages_of_the_old_marker(tmp_path: Path) -> None:
    db, out, _first = _built(tmp_path)
    (out / "skills/gamma.html").write_text("mine", encoding="utf-8")
    (out / "README.txt").write_text("notes", encoding="utf-8")
    _drop_beta(db)

    with bs.reader(db) as conn:
        summary = build_site(conn, out, now=bs.NOW)

    assert summary == BuildSummary(out=str(out), pages=3, skills=1, skipped=0, removed=1)
    assert not (out / "skills/beta.html").exists()
    assert (out / "skills/gamma.html").read_text(encoding="utf-8") == "mine"
    assert (out / "README.txt").read_text(encoding="utf-8") == "notes"
    assert bs.marker_files(out) == ["health.html", "index.html", "skills/alpha.html"]


def _readme(out: Path) -> None:
    (out / "README.md").write_text("not a dashboard", encoding="utf-8")


def _marker_text(text: str, *, name: str = MARKER_NAME) -> Callable[[Path], None]:
    def make(out: Path) -> None:
        (out / "keep.txt").write_text("keep", encoding="utf-8")
        (out / name).write_text(text, encoding="utf-8")

    return make


def _marker_dir(out: Path) -> None:
    (out / MARKER_NAME).mkdir()


def _marker_link(out: Path) -> None:
    elsewhere = out.parent / "elsewhere.json"
    elsewhere.write_text('{"schema": 1, "files": []}', encoding="utf-8")
    (out / MARKER_NAME).symlink_to(elsewhere)


def _marker_too_long(out: Path) -> None:
    padding = "x" * (1 << 20)
    (out / MARKER_NAME).write_text(f'{{"schema": 1, "files": [], "pad": "{padding}"}}')


FOREIGN: Final[dict[str, Callable[[Path], None]]] = {
    "a readme": _readme,
    "schema 2": _marker_text('{"schema": 2, "files": []}'),
    "schema true": _marker_text('{"schema": true, "files": []}'),
    "invalid json": _marker_text("{not json"),
    "a list": _marker_text("[]"),
    "no files key": _marker_text('{"schema": 1}'),
    "files not a list": _marker_text('{"schema": 1, "files": "index.html"}'),
    "a folder named like the marker": _marker_dir,
    "a link named like the marker": _marker_link,
    "a marker over the size limit": _marker_too_long,
}


@pytest.mark.parametrize("case", sorted(FOREIGN))
def test_a_foreign_folder_is_refused_and_left_untouched(tmp_path: Path, case: str) -> None:
    db = bs.make_t5_path(tmp_path)
    out = tmp_path / "site"
    out.mkdir()
    FOREIGN[case](out)
    before = bs.snapshot(tmp_path, skip=[tmp_path / "db"], dir_times=True)

    with bs.reader(db) as conn, pytest.raises(ConfigError) as caught:
        build_site(conn, out, now=bs.NOW)

    assert str(out) in str(caught.value)
    assert bs.snapshot(tmp_path, skip=[tmp_path / "db"], dir_times=True) == before


def test_an_output_that_is_a_file_is_refused(tmp_path: Path) -> None:
    db = bs.make_t5_path(tmp_path)
    out = tmp_path / "site"
    out.write_text("a file", encoding="utf-8")

    with bs.reader(db) as conn, pytest.raises(ConfigError):
        build_site(conn, out, now=bs.NOW)

    assert out.read_text(encoding="utf-8") == "a file"


@pytest.mark.parametrize("target", ["folder", "nothing"])
def test_an_output_that_is_a_link_is_refused(tmp_path: Path, target: str) -> None:
    db = bs.make_t5_path(tmp_path)
    victim = tmp_path / "victim"
    if target == "folder":
        victim.mkdir()
    out = tmp_path / "site"
    out.symlink_to(victim)

    with bs.reader(db) as conn, pytest.raises(ConfigError):
        build_site(conn, out, now=bs.NOW)

    assert out.is_symlink()
    assert (list(victim.iterdir()) if victim.exists() else []) == []


def test_a_missing_parent_is_refused_and_not_created(tmp_path: Path) -> None:
    db = bs.make_t5_path(tmp_path)
    out = tmp_path / "missing" / "site"

    with bs.reader(db) as conn, pytest.raises(ConfigError):
        build_site(conn, out, now=bs.NOW)

    assert not (tmp_path / "missing").exists()


def test_a_parent_that_is_a_file_is_refused(tmp_path: Path) -> None:
    db = bs.make_t5_path(tmp_path)
    (tmp_path / "parent").write_text("a file", encoding="utf-8")

    with bs.reader(db) as conn, pytest.raises(ConfigError):
        build_site(conn, tmp_path / "parent" / "site", now=bs.NOW)


_HOSTILE_KEYS: Final[list[str]] = ["../../evil", "a/b", "line\nbreak", "k" * 65, "alpha\n"]


def test_a_hostile_skill_key_gets_no_page_and_is_counted(tmp_path: Path) -> None:
    db = bs.make_t5_path(tmp_path)
    _copy_alpha_as(db, _HOSTILE_KEYS)
    out = tmp_path / "site"

    with bs.reader(db) as conn:
        summary = build_site(conn, out, now=bs.NOW)

    assert summary == BuildSummary(out=str(out), pages=4, skills=2, skipped=5, removed=0)
    assert bs.layout(out) == bs.T5_LAYOUT
    index = (out / "index.html").read_text(encoding="utf-8")
    assert "5 measured skills are not on any list" in index
    allowed = {"index.html", "health.html", "skills/alpha.html", "skills/beta.html"}
    for href in _HREF_PATTERN.findall(index):
        assert href in allowed or href.startswith("#by-"), href
    assert "Measured skills on no list: 5" in (out / "health.html").read_text(encoding="utf-8")


def test_a_skill_outside_every_list_gets_no_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = bs.make_t5_path(tmp_path)
    _copy_alpha_as(db, ["s1", "s2"])
    with bs.reader(db) as conn:
        full = build_site(conn, tmp_path / "full", now=bs.NOW)
    monkeypatch.setattr(build, "LIST_LIMIT", 1)
    out = tmp_path / "short"

    with bs.reader(db) as conn:
        short = build_site(conn, out, now=bs.NOW)

    assert (full.skills, full.skipped) == (4, 0)
    assert short.skills + short.skipped == 4
    assert short.skipped >= 2
    assert short.pages == 2 + short.skills
    assert not (out / "skills/s1.html").exists()
    index = (out / "index.html").read_text(encoding="utf-8")
    assert f"{short.skipped} measured skills are not on any list" in index


def test_a_database_without_windows_builds_the_two_pages(tmp_path: Path) -> None:
    out = tmp_path / "site"
    empty = open_store(tmp_path / "empty.db")
    try:
        summary = build_site(empty, out, now=bs.NOW)
    finally:
        empty.close()

    assert summary == BuildSummary(out=str(out), pages=2, skills=0, skipped=0, removed=0)
    assert bs.layout(out) == [MARKER_NAME, "health.html", "index.html"]
    assert not (out / "skills").exists()
    assert "No measured skills in this window." in (out / "index.html").read_text(encoding="utf-8")


def test_the_week_window_builds_too(tmp_path: Path) -> None:
    db = bs.make_t5_path(tmp_path)
    out = tmp_path / "site"

    with bs.reader(db) as conn:
        summary = build_site(conn, out, now=bs.NOW, days=7)

    assert summary.pages == 2 + summary.skills
    assert (out / "index.html").is_file()


@pytest.mark.parametrize(
    ("days", "now"), [(3, bs.NOW), (28, "not a date"), (28, "2026-13-45T00:00:00.000Z")]
)
def test_a_bad_argument_fails_before_the_folder_is_made(
    tmp_path: Path, days: int, now: str
) -> None:
    db = bs.make_t5_path(tmp_path)
    out = tmp_path / "site"

    with bs.reader(db) as conn, pytest.raises(ValueError):
        build_site(conn, out, now=now, days=days)

    assert not out.exists()


def test_a_system_without_folder_relative_calls_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = bs.make_t5_path(tmp_path)
    monkeypatch.setattr(build, "_SAFE_CALLS_READY", False)
    out = tmp_path / "site"

    with bs.reader(db) as conn, pytest.raises(ConfigError):
        build_site(conn, out, now=bs.NOW)

    assert not out.exists()

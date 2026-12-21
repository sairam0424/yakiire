"""S05 pipeline M3, unit U6: the build writer against a folder prepared by an adversary.

Each test plants something hostile (a link at a temporary name, a swapped output folder, a link
named `skills`, an old marker that lists paths outside the folder) next to a victim file or folder
and then checks that the victim is byte for byte what it was. The failure tests inject an error
into `os.rename` and check what is left behind: no temporary file, a marker that is still ours, and
no page that a later build cannot remove.
"""

from __future__ import annotations

import errno
import itertools
import json
import os
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import pytest

from tests.dash import build_support as bs
from tests.dash import support
from tests.telemetry.pipeline.canary import scan_tree
from tests.telemetry.pipeline.measure_support import BUILT_AT, insert_invocation, insert_session
from yakiire.core.errors import ConfigError
from yakiire.dash import build
from yakiire.dash.build import BuildSummary, build_site
from yakiire.dash.names import MARKER_NAME
from yakiire.telemetry.rollup import refresh_measures

NEW_NAMES: Final[list[str]] = ["health.html", "index.html", "skills/alpha.html"]
CANARY_USER: Final[str] = "canary-user-5d41402abc4b2a76b9719d911017c592"


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


def _first_build(tmp_path: Path) -> tuple[Path, Path]:
    db = bs.make_t5_path(tmp_path)
    out = tmp_path / "site"
    with bs.reader(db) as conn:
        build_site(conn, out, now=bs.NOW)
    return db, out


def _rebuild(db: Path, out: Path) -> BuildSummary:
    with bs.reader(db) as conn:
        return build_site(conn, out, now=bs.NOW)


def _drop_beta(db: Path) -> None:
    with bs.writer(db) as conn:
        conn.execute("DELETE FROM tel_measure_window WHERE skill_key = 'beta'")
        conn.execute("DELETE FROM tel_measure_daily WHERE skill_key = 'beta'")
        conn.commit()


def _temp_files(out: Path) -> list[str]:
    return [name for name in bs.layout(out) if Path(name).name.startswith(".tmp-")]


def _suffixes(planted: list[str]) -> Callable[[], str]:
    names = itertools.chain(planted, (f"{n:08x}" for n in itertools.count(0x100)))
    return lambda: next(names)


# --- a link planted at a temporary name ---


@pytest.mark.parametrize("dangling", [False, True])
def test_a_link_at_the_temporary_name_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dangling: bool
) -> None:
    db, out = _first_build(tmp_path)
    victim = tmp_path / "victim.txt"
    if not dangling:
        victim.write_text("precious", encoding="utf-8")
    (out / ".tmp-deadbeef").symlink_to(victim)
    monkeypatch.setattr(build, "_temp_suffix", _suffixes(["deadbeef"]))

    summary = _rebuild(db, out)

    assert summary.pages == 4
    assert (out / ".tmp-deadbeef").is_symlink()
    if dangling:
        assert not victim.exists()
    else:
        assert victim.read_text(encoding="utf-8") == "precious"
    assert [n for n in _temp_files(out) if n != ".tmp-deadbeef"] == []


def test_five_taken_temporary_names_fail_and_leave_every_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, out = _first_build(tmp_path)
    before = bs.contents(out)
    taken = [f"{n:08x}" for n in range(5)]
    for index, suffix in enumerate(taken):
        victim = tmp_path / f"victim{index}.txt"
        victim.write_text(f"precious {index}", encoding="utf-8")
        (out / f".tmp-{suffix}").symlink_to(victim)
    monkeypatch.setattr(build, "_temp_suffix", _suffixes(taken))

    with pytest.raises(FileExistsError):
        _rebuild(db, out)

    for index in range(5):
        assert (tmp_path / f"victim{index}.txt").read_text() == f"precious {index}"
    assert {n: b for n, b in bs.contents(out).items() if not n.startswith(".tmp-")} == before


# --- the output folder swapped for a link after the check ---


@pytest.mark.parametrize("variant", ["empty folder", "filled folder"])
def test_an_output_swapped_for_a_link_before_the_open_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variant: str
) -> None:
    db, out = _first_build(tmp_path)
    victim = tmp_path / "victim-folder"
    victim.mkdir()
    if variant == "filled folder":
        (victim / "keep.txt").write_text("keep", encoding="utf-8")
    moved = tmp_path / "moved-site"
    before = bs.snapshot(victim, dir_times=True)
    real_open = os.open
    swaps: list[str] = []

    def swapping_open(
        path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        if dir_fd is None and Path(os.fsdecode(path)) == out and not swaps:
            swaps.append("done")
            out.rename(moved)
            out.symlink_to(victim, target_is_directory=True)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    with monkeypatch.context() as patched:
        patched.setattr(os, "open", swapping_open)
        with bs.reader(db) as conn, pytest.raises(ConfigError):
            build_site(conn, out, now=bs.NOW)

    assert swaps == ["done"]
    assert bs.snapshot(victim, dir_times=True) == before
    assert sorted(bs.contents(moved)) == bs.T5_LAYOUT


# --- skills as a link or a file ---


@pytest.mark.parametrize("kind", ["link", "file"])
def test_skills_as_a_link_or_a_file_is_refused_before_any_write(tmp_path: Path, kind: str) -> None:
    db, out = _first_build(tmp_path)
    shutil.rmtree(out / "skills")
    victim = tmp_path / "victim-folder"
    victim.mkdir()
    if kind == "link":
        (out / "skills").symlink_to(victim, target_is_directory=True)
    else:
        (out / "skills").write_text("a file", encoding="utf-8")
    before = bs.snapshot(out, dir_times=True)

    with bs.reader(db) as conn, pytest.raises(ConfigError):
        build_site(conn, out, now=bs.NOW)

    assert list(victim.iterdir()) == []
    assert bs.snapshot(out, dir_times=True) == before


# --- an old marker that lists paths outside the folder ---


def test_a_hostile_old_marker_cannot_reach_a_victim(tmp_path: Path) -> None:
    db = bs.make_t5_path(tmp_path)
    arena = tmp_path / "arena"
    arena.mkdir()
    out = arena / "site"
    (out / "skills" / "sub").mkdir(parents=True)
    (out / "sub").mkdir()
    victims = {
        arena / "victim.txt": "relative victim",
        tmp_path / "abs-victim.txt": "absolute victim",
        out / "skills" / "sub" / "x.html": "nested in skills",
        out / "sub" / "index.html": "nested in the root",
        out / "index.html\n": "a name with a newline",
        out / "skills" / "dirlike.html" / "inner.txt": "inside a folder",
    }
    for path, text in victims.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    (out / "skills" / "old.html").write_text("a stale page", encoding="utf-8")
    hostile: list[object] = [
        "../victim.txt",
        str(tmp_path / "abs-victim.txt"),
        "skills/../../victim.txt",
        "skills/sub/x.html",
        "sub/index.html",
        "index.html\n",
        "skills/../index.html",
        "skills/dirlike.html",
        "skills/old.html",
        "skills/old.html",
        "",
        ".",
        "..",
        "skills",
        "skills/",
        7,
        None,
        ["index.html"],
        {"a": 1},
    ]
    marker = {"schema": 1, "tool": "yakiire dash", "files": hostile}
    (out / MARKER_NAME).write_text(json.dumps(marker), encoding="utf-8")

    with bs.reader(db) as conn:
        summary = build_site(conn, out, now=bs.NOW)

    assert summary.removed == 1
    assert not (out / "skills" / "old.html").exists()
    for path, text in victims.items():
        assert path.read_text(encoding="utf-8") == text, path
    assert bs.marker_files(out) == [
        "health.html",
        "index.html",
        "skills/alpha.html",
        "skills/beta.html",
    ]


# --- a failure half way ---


def _failing_rename(target: str, *, nth: int = 1) -> tuple[Callable[..., None], list[str]]:
    real = os.rename
    seen: list[str] = []

    def rename(src: Any, dst: Any, **kwargs: Any) -> None:
        if dst == target:
            seen.append(str(dst))
            if len(seen) == nth:
                raise OSError(errno.EIO, "injected rename failure")
        real(src, dst, **kwargs)

    return rename, seen


def test_a_failed_first_rename_leaves_the_old_marker_and_no_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, out = _first_build(tmp_path)
    before = bs.contents(out)
    rename, seen = _failing_rename(MARKER_NAME)

    with monkeypatch.context() as patched:
        patched.setattr(os, "rename", rename)
        with pytest.raises(OSError, match="injected"):
            _rebuild(db, out)

    assert seen == [MARKER_NAME]
    assert bs.contents(out) == before
    assert _temp_files(out) == []


def test_a_failed_page_rename_leaves_the_old_page_whole_and_no_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, out = _first_build(tmp_path)
    before = bs.contents(out)
    rename, _seen = _failing_rename("index.html")

    with monkeypatch.context() as patched:
        patched.setattr(os, "rename", rename)
        with bs.reader(db) as conn, pytest.raises(OSError, match="injected"):
            build_site(conn, out, now=bs.LATER)

    after = bs.contents(out)
    assert after["index.html"] == before["index.html"]
    assert after["health.html"] != before["health.html"]
    assert _temp_files(out) == []
    document = json.loads(after[MARKER_NAME])
    assert document["schema"] == 1
    assert document["files"] == [
        "health.html",
        "index.html",
        "skills/alpha.html",
        "skills/beta.html",
    ]


def test_an_interrupted_first_build_stays_ours(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = bs.make_t5_path(tmp_path)
    out = tmp_path / "site"
    rename, _seen = _failing_rename("index.html")

    with monkeypatch.context() as patched:
        patched.setattr(os, "rename", rename)
        with bs.reader(db) as conn, pytest.raises(OSError, match="injected"):
            build_site(conn, out, now=bs.NOW)

    assert _temp_files(out) == []
    assert bs.marker_files(out) == [
        "health.html",
        "index.html",
        "skills/alpha.html",
        "skills/beta.html",
    ]
    assert _rebuild(db, out).pages == 4
    assert bs.layout(out) == bs.T5_LAYOUT


def test_an_interrupted_build_never_orphans_a_stale_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, out = _first_build(tmp_path)
    _drop_beta(db)
    rename, _seen = _failing_rename("health.html")

    with monkeypatch.context() as patched:
        patched.setattr(os, "rename", rename)
        with pytest.raises(OSError, match="injected"):
            _rebuild(db, out)

    # the interrupted build removed nothing, yet the marker still lists the stale page
    assert (out / "skills/beta.html").is_file()
    assert "skills/beta.html" in bs.marker_files(out)

    summary = _rebuild(db, out)

    assert summary == BuildSummary(out=str(out), pages=3, skills=1, skipped=0, removed=1)
    assert not (out / "skills/beta.html").exists()
    assert bs.marker_files(out) == NEW_NAMES
    assert bs.layout(out) == [MARKER_NAME, "health.html", "index.html", "skills/alpha.html"]


# --- nothing outside the folder, nothing of the database ---


def test_a_build_writes_nowhere_but_the_output_folder(tmp_path: Path) -> None:
    db = bs.make_t5_path(tmp_path)
    arena = tmp_path / "arena"
    arena.mkdir()
    out = arena / "site"
    out.mkdir()
    skip = [out, tmp_path / "db"]
    home = Path(os.environ["HOME"])
    before_tree = bs.snapshot(tmp_path, skip=skip, dir_times=True)
    before_home = bs.snapshot(home, dir_times=True)

    with bs.reader(db) as conn:
        build_site(conn, out, now=bs.NOW)
    _drop_beta(db)
    with bs.reader(db) as conn:
        build_site(conn, out, now=bs.NOW)

    assert bs.snapshot(tmp_path, skip=skip, dir_times=True) == before_tree
    assert bs.snapshot(home, dir_times=True) == before_home
    assert not home.exists()


def test_the_output_holds_no_user_key_of_the_database(tmp_path: Path) -> None:
    folder = tmp_path / "db"
    folder.mkdir()
    db, conn = support.make_db(folder)
    try:
        insert_session(conn, "S-canary", CANARY_USER, "2026-11-25")
        insert_invocation(
            conn,
            "i-canary",
            skill_key="alpha",
            user_key=CANARY_USER,
            session_id="S-canary",
            day="2026-11-25",
            cost_inv_micros=10,
            latency_ms=5,
            error_count=0,
            ctx_added_tokens=1,
            skill_version="1.0.0",
        )
        refresh_measures(conn, touched_days={"2026-11-25"}, now=BUILT_AT)
        keys = {
            str(row[0])
            for row in conn.execute(
                "SELECT user_key FROM tel_session UNION SELECT user_key FROM tel_invocation"
            )
            if row[0] is not None
        }
        out = tmp_path / "site"
        build_site(conn, out, now=bs.NOW)
    finally:
        conn.close()
    needles = [key.encode("utf-8") for key in sorted(keys)]

    assert CANARY_USER in keys
    assert bs.layout(out) == bs.T5_LAYOUT
    assert scan_tree(out, needles) == []
    probe = tmp_path / "probe"
    probe.mkdir()
    (probe / "leak.txt").write_text(f"x {CANARY_USER} y", encoding="utf-8")
    assert scan_tree(probe, needles) == [probe / "leak.txt"]
    assert db.is_file()

"""S05 pipeline M3, unit U2: the shared helpers of tests/dash (bind, make_db, static check)."""

from __future__ import annotations

import os
import socket
from pathlib import Path

import pytest

from tests.dash import support
from yakiire.dash.svg import sparkline
from yakiire.telemetry.measures import get_measures

CLEAN_PAGE = (
    '<!doctype html><html><head><meta charset="utf-8"><title>Skills</title></head>'
    '<body><a href="skills/alpha.html">alpha</a><img src="img/dot.png" alt="">'
    "<p>ratio 3 // 4 and a link text</p></body></html>"
)


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


def test_bind_moves_home_config_and_cwd(tmp_path: Path) -> None:
    assert os.environ["HOME"] == str(tmp_path / "no-home")
    assert os.environ["CLAUDE_CONFIG_DIR"] == str(tmp_path / "no-config")
    assert "YAKIIRE_HOME" not in os.environ
    assert Path.cwd().resolve() == tmp_path.resolve()


def test_bind_unsets_yakiire_home_and_is_undone_with_its_patch(tmp_path: Path) -> None:
    inner = tmp_path / "inner"
    inner.mkdir()
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("YAKIIRE_HOME", str(tmp_path / "elsewhere"))
        support.bind(inner, patch)
        assert "YAKIIRE_HOME" not in os.environ
        assert os.environ["HOME"] == str(inner / "no-home")
        assert Path.cwd().resolve() == inner.resolve()
    assert "YAKIIRE_HOME" not in os.environ
    assert os.environ["HOME"] == str(tmp_path / "no-home")
    assert Path.cwd().resolve() == tmp_path.resolve()


def test_bind_makes_connect_raise() -> None:
    with socket.socket() as sock, pytest.raises(AssertionError, match="network is forbidden"):
        sock.connect(("127.0.0.1", 9))


def test_bind_makes_name_lookup_raise() -> None:
    with pytest.raises(AssertionError, match="network is forbidden in tests/dash"):
        socket.getaddrinfo("localhost", 80)


def test_make_db_holds_alpha_and_beta_windows(tmp_path: Path) -> None:
    path, conn = support.make_db(tmp_path)
    try:
        assert path == tmp_path / "yakiire.db"
        assert path.is_file()
        assert get_measures(conn, "alpha") is not None
        assert get_measures(conn, "beta") is not None
        skills = {row[0] for row in conn.execute("SELECT skill_key FROM tel_measure_window")}
        assert skills == {"alpha", "beta"}
        assert conn.execute("SELECT count(*) FROM tel_measure_daily").fetchone()[0] > 0
    finally:
        conn.close()


def test_a_clean_page_passes() -> None:
    support.assert_static_html(CLEAN_PAGE)


def test_a_sparkline_is_a_static_fragment() -> None:
    support.assert_static_html(sparkline([1, 2, 3], label="alpha"))


@pytest.mark.parametrize(
    ("text", "phrase"),
    [
        ("<p>x</p><script>alert(1)</script>", "<script"),
        ("<SCRIPT src=x></SCRIPT>", "<script"),
        ('<a href="javascript:void(0)">x</a>', "javascript:"),
        ('<a href="JavaScript:void(0)">x</a>', "javascript:"),
        ('<a href="http://example.org/">x</a>', "http://"),
        ('<a href="HTTP://example.org/">x</a>', "http://"),
        ('<a href="https://example.org/">x</a>', "https://"),
        ('<a href="//example.org/x">x</a>', "protocol-relative"),
        ("<a href=//example.org/x>x</a>", "protocol-relative"),
        ('<p style="background:url(//example.org/x)">x</p>', "protocol-relative"),
        ('<img src="/abs/path.png">', "src"),
        ('<img src="data:image/png;base64,AAAA">', "src"),
        ("<img src='ftp:file.png'>", "src"),
        ('<img src="x.png" onerror="boom()">', "event handler"),
        ('<body ONLOAD="boom()">x</body>', "event handler"),
        ('<svg><circle onclick="boom()"/></svg>', "event handler"),
    ],
)
def test_each_forbidden_construct_fails(text: str, phrase: str) -> None:
    with pytest.raises(AssertionError, match=phrase):
        support.assert_static_html(text)


def test_a_relative_src_and_a_words_that_start_with_on_are_fine() -> None:
    support.assert_static_html(
        '<img src="skills/a.png" alt="onset"><p title="only">once</p><a href="x.html">on</a>'
    )

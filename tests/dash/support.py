"""Shared helpers of the dashboard tests (S05 M3): isolation, the T5 database, a static-page check.

No conftest exists anywhere, so every `tests/dash/test_*.py` binds the isolation itself with an
autouse fixture (`test_dash_isolation_binding` checks that they all do):

    @pytest.fixture(autouse=True)
    def _bound(tmp_path, monkeypatch):
        support.bind(tmp_path, monkeypatch)
"""

from __future__ import annotations

import re
import socket
import sqlite3
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Final, NoReturn

import pytest

from tests.telemetry.pipeline.support import isolate
from tests.telemetry.pipeline.t5_support import make_t5_db

NETWORK_FORBIDDEN: Final[str] = "network is forbidden in tests/dash"
DB_FILE_NAME: Final[str] = "yakiire.db"

_URL_SCHEME_PATTERN: Final[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9+.-]*:")
_PROTOCOL_RELATIVE_PATTERN: Final[re.Pattern[str]] = re.compile(r"""[=(]\s*["']?\s*//""")
_FORBIDDEN_TEXT: Final[tuple[str, ...]] = ("<script", "javascript:", "http://", "https://")


def _forbid_network(*_args: Any, **_kwargs: Any) -> NoReturn:
    raise AssertionError(NETWORK_FORBIDDEN)


def bind(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate the test from the machine: no real home, no real config, no network.

    Does what `tests.telemetry.pipeline.support.isolate` does (HOME and CLAUDE_CONFIG_DIR at
    nothing, YAKIIRE_HOME unset, the working folder is `root`) and makes `socket.socket.connect`
    and `socket.getaddrinfo` raise AssertionError.
    """
    isolate(root, monkeypatch)
    monkeypatch.setattr(socket.socket, "connect", _forbid_network)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)


def make_db(root: Path) -> tuple[Path, sqlite3.Connection]:
    """The T5 database at `root/yakiire.db` with its stored windows; the caller closes it."""
    path = root / DB_FILE_NAME
    return path, make_t5_db(path)


class _TagScan(HTMLParser):
    """Collects attribute problems of a page: an `on...` handler, a `src` that leaves the page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.problems: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            lowered = name.lower()
            if lowered.startswith("on"):
                self.problems.append(f"an event handler attribute: {lowered}")
            if lowered == "src" and _leaves_the_page(value or ""):
                self.problems.append("a src that is not a relative path")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


def _leaves_the_page(value: str) -> bool:
    """True for a value with a scheme or one that starts with a slash (so also `//host`)."""
    stripped = value.strip().lower()
    return stripped.startswith("/") or _URL_SCHEME_PATTERN.match(stripped) is not None


def assert_static_html(text: str) -> None:
    """Fail unless `text` is a page without script, link to another site or event handler.

    Forbidden: `<script`, `javascript:`, any `http://` or `https://`, a protocol-relative `//`
    URL, a `src` attribute whose value is not a relative path and any attribute whose name starts
    with `on`.
    """
    lowered = text.lower()
    for needle in _FORBIDDEN_TEXT:
        if needle in lowered:
            raise AssertionError(f"the page holds {needle!r}")
    if _PROTOCOL_RELATIVE_PATTERN.search(lowered) is not None:
        raise AssertionError("the page holds a protocol-relative // URL")
    scan = _TagScan()
    scan.feed(text)
    scan.close()
    if scan.problems:
        raise AssertionError(f"the page holds {scan.problems[0]}")

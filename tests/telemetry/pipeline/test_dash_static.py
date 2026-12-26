"""What `dash serve` answers: a site read once into memory, over real sockets on 127.0.0.1.

The server is the real `receiver.LocalServer` with the real router of `dash_static`; requests are
written byte for byte, so that no client library cleans a path before it is sent.
"""

from __future__ import annotations

import os
import posixpath
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Final
from urllib.parse import urldefrag, urljoin, urlsplit

import pytest

from tests.dash import build_support
from tests.telemetry.pipeline.support import isolate
from yakiire.core.errors import ConfigError
from yakiire.dash.build import build_site
from yakiire.telemetry import dash_static
from yakiire.telemetry.receiver import LocalServer

LOOPBACK: Final = "127.0.0.1"
TIMEOUT: Final = 5.0
SECRET: Final = b"do-not-serve-this-marker"
INDEX: Final = b'<a href="health.html">h</a><a href="skills/alpha.html">a</a>'
HEALTH: Final = b"<p>health</p>"
ALPHA: Final = b'<a href="../index.html">back</a>'
CSP: Final = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    isolate(tmp_path, monkeypatch)


@dataclass(frozen=True)
class Served:
    server: LocalServer
    prefix: str
    log: list[str] = field(default_factory=list)

    @property
    def port(self) -> int:
        return self.server.server_port


@dataclass(frozen=True)
class Answer:
    status: int
    headers: dict[str, str]
    body: bytes
    raw: bytes


def write_site(root: Path) -> Path:
    site = root / "site"
    (site / "skills").mkdir(parents=True)
    (site / "index.html").write_bytes(INDEX)
    (site / "health.html").write_bytes(HEALTH)
    (site / "skills" / "alpha.html").write_bytes(ALPHA)
    return site


@contextmanager
def serving(site: Path) -> Iterator[Served]:
    prefix = dash_static.new_prefix()
    routes = dash_static.site_routes(dash_static.load_site(site), prefix)
    log: list[str] = []
    server = LocalServer(
        dash_static.make_router(routes, lambda: server.server_port), port=0, report=log.append
    )
    thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    try:
        yield Served(server, prefix, log)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(TIMEOUT)


def fetch(
    served: Served,
    target: str,
    *,
    method: str = "GET",
    host: str | None = None,
    headers: tuple[str, ...] = (),
) -> Answer:
    named = f"{LOOPBACK}:{served.port}" if host is None else host
    head = "\r\n".join([f"{method} {target} HTTP/1.1", f"Host: {named}", *headers, "", ""])
    data = bytearray()
    with socket.create_connection((LOOPBACK, served.port), timeout=TIMEOUT) as conn:
        conn.sendall(head.encode("ascii"))
        while chunk := conn.recv(65536):
            data += chunk
    raw = bytes(data)
    top, _, body = raw.partition(b"\r\n\r\n")
    status_line, *lines = top.decode("latin-1").split("\r\n")
    fields = dict(line.split(": ", 1) for line in lines)
    return Answer(int(status_line.split(" ")[1]), fields, body, raw)


def test_each_page_of_the_site_is_served_below_the_prefix(tmp_path: Path) -> None:
    with serving(write_site(tmp_path)) as served:
        p = served.prefix
        for target, body in (
            (f"/{p}/", INDEX),
            (f"/{p}/index.html", INDEX),
            (f"/{p}/health.html", HEALTH),
            (f"/{p}/skills/alpha.html", ALPHA),
        ):
            answer = fetch(served, target)
            assert (answer.status, answer.body) == (200, body), target


def test_traversal_links_dot_files_and_other_names_are_404_and_no_secret_leaves(
    tmp_path: Path,
) -> None:
    secret = tmp_path / "secret"
    secret.write_bytes(SECRET)
    site = write_site(tmp_path)
    (site / "skills" / "leak.html").symlink_to(secret)
    for name in (
        ".yakiire-dash.json",
        "notes.txt",
        "other.html",
        "skills/.hidden.html",
        "skills/bad name.html",
        "skills/x.htm",
    ):
        (site / name).write_bytes(SECRET)
    (site / "skills" / "folder.html").mkdir()
    os.mkfifo(site / "skills" / "pipe.html")
    with serving(site) as served:
        p = served.prefix
        targets = (
            "/../secret",
            f"/{p}/../secret",
            f"/{p}/%2e%2e/secret",
            f"/{p}/..%2fsecret",
            f"/{p}/skills/../../secret",
            "//etc/passwd",
            f"/{p}//etc/passwd",
            f"/{p}/{secret}",
            f"/{p}/skills",
            f"/{p}/skills/",
            f"/{p}/skills/leak.html",
            f"/{p}/skills/.hidden.html",
            f"/{p}/.yakiire-dash.json",
            f"/{p}/notes.txt",
            f"/{p}/other.html",
            f"/{p}/skills/bad%20name.html",
            f"/{p}/skills/x.htm",
            f"/{p}/skills/folder.html",
            f"/{p}/skills/pipe.html",
            f"/{p}/skills/%61lpha.html",
            f"/{p}/index.html?page=1",
            f"/{p}/index.html#top",
        )
        for target in targets:
            answer = fetch(served, target)
            assert answer.status == 404, target
            assert SECRET not in answer.raw, target


def test_a_linked_skills_folder_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "alpha.html").write_bytes(SECRET)
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_bytes(INDEX)
    (site / "skills").symlink_to(outside, target_is_directory=True)
    with serving(site) as served:
        assert fetch(served, f"/{served.prefix}/").status == 200
        answer = fetch(served, f"/{served.prefix}/skills/alpha.html")
    assert answer.status == 404
    assert SECRET not in answer.raw


def test_a_path_without_the_prefix_or_its_slash_is_404(tmp_path: Path) -> None:
    with serving(write_site(tmp_path)) as served:
        p = served.prefix
        other = dash_static.new_prefix()
        for target in ("/", "/index.html", "/skills/alpha.html", f"/{p}", f"/{p}x/", f"/{other}/"):
            assert fetch(served, target).status == 404, target


def test_every_run_takes_a_new_prefix_that_nobody_can_guess() -> None:
    prefixes = {dash_static.new_prefix() for _ in range(64)}
    assert len(prefixes) == 64
    for prefix in prefixes:
        assert len(prefix) >= 32  # 192 bits in URL characters
        assert prefix.replace("-", "").replace("_", "").isalnum()


def test_a_wrong_host_or_a_page_of_the_web_is_403(tmp_path: Path) -> None:
    with serving(write_site(tmp_path)) as served:
        target = f"/{served.prefix}/"
        for host in ("example.test", LOOPBACK, f"{LOOPBACK}:{served.port + 1}"):
            answer = fetch(served, target, host=host)
            assert answer.status == 403, host
            assert INDEX not in answer.raw
        for header in ("Origin: null", "Sec-Fetch-Site: cross-site"):
            assert fetch(served, target, headers=(header,)).status == 403, header
        assert fetch(served, target, host=f"localhost:{served.port}").status == 200


def test_only_get_and_head_are_served(tmp_path: Path) -> None:
    with serving(write_site(tmp_path)) as served:
        target = f"/{served.prefix}/"
        for method in ("POST", "PUT", "TRACE", "DELETE", "OPTIONS", "PATCH"):
            answer = fetch(served, target, method=method)
            assert answer.status == 405, method
            assert answer.headers["Allow"] == "GET, HEAD"
            assert INDEX not in answer.raw
        head = fetch(served, target, method="HEAD")
    assert (head.status, head.body) == (200, b"")
    assert head.headers["Content-Length"] == str(len(INDEX))


def test_every_answer_carries_the_security_headers_and_closes(tmp_path: Path) -> None:
    with serving(write_site(tmp_path)) as served:
        target = f"/{served.prefix}/"
        answers = (
            fetch(served, target),
            fetch(served, "/nothing"),
            fetch(served, target, method="POST"),
            fetch(served, target, host="example.test"),
        )
    assert [answer.status for answer in answers] == [200, 404, 405, 403]
    for answer in answers:
        assert answer.headers["Content-Security-Policy"] == CSP
        assert answer.headers["X-Content-Type-Options"] == "nosniff"
        assert answer.headers["Cache-Control"] == "no-store"
        assert answer.headers["Referrer-Policy"] == "no-referrer"
        assert answer.headers["Content-Type"] == "text/html; charset=utf-8"
        assert answer.headers["Content-Length"] == str(len(answer.body))
        assert answer.headers["Connection"] == "close"


def test_the_log_names_the_route_by_a_fixed_word(tmp_path: Path) -> None:
    with serving(write_site(tmp_path)) as served:
        fetch(served, f"/{served.prefix}/skills/alpha.html")
        fetch(served, "/nothing-of-this-is-logged")
    assert sorted(served.log) == ["GET dash 200", "GET dash 404"]


def test_the_site_is_read_once_at_start(tmp_path: Path) -> None:
    site = write_site(tmp_path)
    with serving(site) as served:
        (site / "skills" / "late.html").write_bytes(SECRET)
        (site / "index.html").write_bytes(SECRET)
        (site / "health.html").unlink()
        p = served.prefix
        assert fetch(served, f"/{p}/skills/late.html").status == 404
        assert fetch(served, f"/{p}/").body == INDEX
        assert fetch(served, f"/{p}/health.html").body == HEALTH


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.found.extend(value for name, value in attrs if name == "href" and value is not None)


def hrefs(page: bytes) -> list[str]:
    scan = _Links()
    scan.feed(page.decode("utf-8"))
    scan.close()
    return scan.found


def test_every_relative_link_of_a_built_site_resolves_to_a_served_page(tmp_path: Path) -> None:
    database = build_support.make_t5_path(tmp_path)
    out = tmp_path / "site"
    with build_support.reader(database) as conn:
        build_site(conn, out, now=build_support.NOW, days=28)
    prefix = dash_static.new_prefix()
    routes = dash_static.site_routes(dash_static.load_site(out), prefix)
    base = f"/{prefix}/"
    built = {name for name in build_support.layout(out) if name.endswith(".html")}
    assert set(routes) == {base} | {posixpath.join(base, name) for name in built}
    checked: dict[str, int] = {}
    for path, page in routes.items():
        links = [urljoin(f"https://host.invalid{path}", href) for href in hrefs(page)]
        for link in links:
            assert urlsplit(urldefrag(link).url).path in routes, (path, link)
        checked[path.removeprefix(base)] = len(links)
    assert checked[""] > 1
    assert checked["skills/alpha.html"] > 1


@pytest.mark.parametrize("shape", ["missing", "file", "empty", "linked folder", "linked index"])
def test_a_folder_that_cannot_be_served_is_refused(tmp_path: Path, shape: str) -> None:
    real = write_site(tmp_path)
    folder = tmp_path / "other"
    if shape == "file":
        folder.write_bytes(INDEX)
    elif shape == "empty":
        folder.mkdir()
    elif shape == "linked folder":
        folder.symlink_to(real, target_is_directory=True)
    elif shape == "linked index":
        folder.mkdir()
        (folder / "index.html").symlink_to(real / "index.html")
    with pytest.raises(ConfigError):
        dash_static.load_site(folder)


def test_a_pipe_in_place_of_the_index_is_refused_without_waiting(tmp_path: Path) -> None:
    folder = tmp_path / "site"
    folder.mkdir()
    os.mkfifo(folder / "index.html")
    with pytest.raises(ConfigError):
        dash_static.load_site(folder)


def test_a_site_over_the_memory_bound_is_refused_and_one_at_it_is_read(tmp_path: Path) -> None:
    site = write_site(tmp_path)
    total = len(INDEX) + len(HEALTH) + len(ALPHA)
    assert len(dash_static.load_site(site, max_bytes=total)) == 3
    with pytest.raises(ConfigError):
        dash_static.load_site(site, max_bytes=total - 1)


def test_the_message_of_a_refusal_shows_a_hostile_folder_name_escaped(tmp_path: Path) -> None:
    with pytest.raises(ConfigError) as refused:
        dash_static.load_site(tmp_path / "a\x1b[2Jb")
    assert "\x1b" not in str(refused.value)


def test_a_path_with_extra_leading_slashes_is_404(tmp_path: Path) -> None:
    with serving(write_site(tmp_path)) as served:
        for target in (f"//{served.prefix}/index.html", f"///{served.prefix}/"):
            answer = fetch(served, target)
            assert answer.status == 404, target.count("/")
            assert INDEX not in answer.raw


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads what has no mode bits")
@pytest.mark.parametrize("locked", ["health.html", "skills", "skills/alpha.html"])
def test_a_page_or_folder_that_may_not_be_read_is_refused(tmp_path: Path, locked: str) -> None:
    site = write_site(tmp_path)
    target = site / locked
    mode = target.stat().st_mode
    target.chmod(0)
    try:
        with pytest.raises(ConfigError):
            dash_static.load_site(site)
    finally:
        target.chmod(mode)

"""The content of the dashboard server: a built site held in memory, and its answers (S05-9).

`load_site` reads `index.html`, `health.html` and the skill pages once, through folder descriptors:
regular files only, no link followed, no dot file, only the names a build writes
(`names.PAGE_NAME_PATTERN`). A request then touches no file and nothing is ever listed.

A request target is looked up as it was sent, in a dictionary of the served paths: it is never
percent-decoded, split or joined to a folder, so no spelling of it can reach a file. Every served
path starts with a random prefix, new on each run, because a browser cannot send a bearer header.

The order is: Host and Origin (`receiver_guard`), path (404), method (405). Every answer carries the
same headers and closes the connection, so a body that was not read is never taken for a request.

No networking import and no socket, so a status code is a plain int. Nothing here is loaded by
`import yakiire`.
"""

from __future__ import annotations

import errno
import os
import secrets
import stat
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from yakiire.core.errors import ConfigError
from yakiire.core.terminal import printable
from yakiire.dash.names import HEALTH_FILE, INDEX_FILE, PAGE_NAME_PATTERN, SKILLS_DIR
from yakiire.telemetry.receiver_guard import RequestHeaders, RequestRefused, check_caller
from yakiire.telemetry.receiver_routes import Reply

if TYPE_CHECKING:
    from yakiire.telemetry.receiver import Router
    from yakiire.telemetry.receiver_body import BodyStream

__all__ = [
    "DASH_ROUTE",
    "MAX_SITE_BYTES",
    "load_site",
    "make_router",
    "new_prefix",
    "site_routes",
]

#: The fixed word a log line holds in place of the path, which holds the prefix.
DASH_ROUTE: Final[str] = "dash"
#: The bytes of all pages together that are read into memory.
MAX_SITE_BYTES: Final[int] = 64 * 1024 * 1024
_PREFIX_BYTES: Final[int] = 24
#: Why a page or the skill folder is left out: nothing there, a link, or not a folder.
_ABSENT: Final[frozenset[int]] = frozenset({errno.ENOENT, errno.ELOOP, errno.ENOTDIR})

_STATUS_OK: Final[int] = 200
_STATUS_NOT_FOUND: Final[int] = 404
_STATUS_METHOD_NOT_ALLOWED: Final[int] = 405
_METHODS: Final[tuple[str, ...]] = ("GET", "HEAD")
_HEADERS: Final[tuple[tuple[str, str], ...]] = (
    ("Content-Type", "text/html; charset=utf-8"),
    (
        "Content-Security-Policy",
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Cache-Control", "no-store"),
    ("Referrer-Policy", "no-referrer"),
    ("Connection", "close"),
)
_REFUSED_PAGE: Final[bytes] = b"<!doctype html><title>not served</title><p>Not served.</p>"

_DIR_FLAGS: Final[int] = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
# Non-blocking, so a named pipe in place of a page cannot stall the start.
_PAGE_FLAGS: Final[int] = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


@contextmanager
def _folder(path: str | Path, parent: int | None = None) -> Iterator[int]:
    """A descriptor of the folder `path`; OSError for anything else, a link included."""
    descriptor = os.open(path, _DIR_FLAGS, dir_fd=parent)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _read_page(folder: int, leaf: str, limit: int) -> bytes | None:
    """At most `limit` bytes of the regular file `leaf`; None when there is no such file.

    OSError for an entry that is there and cannot be opened or read.
    """
    try:
        descriptor = os.open(leaf, _PAGE_FLAGS, dir_fd=folder)
    except OSError as error:
        if error.errno in _ABSENT:
            return None
        raise
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return None
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            return handle.read(limit)
    finally:
        os.close(descriptor)


def _candidates(root: int) -> Iterator[tuple[int, str, str]]:
    """`(folder, leaf, name)` of each file that may be a page of the site below `root`."""
    yield root, INDEX_FILE, INDEX_FILE
    yield root, HEALTH_FILE, HEALTH_FILE
    try:
        opened = os.open(SKILLS_DIR, _DIR_FLAGS, dir_fd=root)
    except OSError as error:
        if error.errno in _ABSENT:  # no skill page
            return
        raise
    try:
        for leaf in sorted(os.listdir(opened)):
            yield opened, leaf, f"{SKILLS_DIR}/{leaf}"
    finally:
        os.close(opened)


def load_site(folder: Path, *, max_bytes: int = MAX_SITE_BYTES) -> Mapping[str, bytes]:
    """The pages of the built site in `folder`, by name, such as `skills/alpha.html`.

    ConfigError when `folder` is not a folder (a link to one included), holds no `index.html` that
    is a regular file, holds more than `max_bytes` of pages, or holds a page or a skill folder
    that may not be read: none is left out in silence.
    """
    shown = printable(str(folder))
    pages: dict[str, bytes] = {}
    left = max_bytes
    try:
        with _folder(folder) as root:
            for directory, leaf, name in _candidates(root):
                # A skill key starts with a letter or digit, so no page of a build is a dot file.
                if leaf.startswith(".") or PAGE_NAME_PATTERN.fullmatch(name) is None:
                    continue
                data = _read_page(directory, leaf, left + 1)
                if data is None:
                    continue
                left -= len(data)
                if left < 0:
                    raise ConfigError(f"{shown}: the pages are over {max_bytes} bytes together")
                pages[name] = data
    except OSError:
        raise ConfigError(
            f"{shown}: cannot be read as a folder with readable pages (a link is refused)"
        ) from None
    if INDEX_FILE not in pages:
        raise ConfigError(
            f"{shown}: no {INDEX_FILE} to serve (write the site with `dash build --out` first)"
        )
    return MappingProxyType(pages)


def new_prefix() -> str:
    """A path segment nobody can guess."""
    return secrets.token_urlsafe(_PREFIX_BYTES)


def site_routes(pages: Mapping[str, bytes], prefix: str) -> Mapping[str, bytes]:
    """Each served request path, below `prefix`; the index also at `/<prefix>/`."""
    below = {f"/{prefix}/{name}": data for name, data in pages.items()}
    return MappingProxyType({**below, f"/{prefix}/": pages[INDEX_FILE]})


def _reply(status: int, body: bytes, *extra: tuple[str, str]) -> Reply:
    headers = (*_HEADERS, ("Content-Length", str(len(body))), *extra)
    return Reply(status, headers, body, DASH_ROUTE)


def _answer(
    method: str,
    target: str,
    headers: RequestHeaders,
    *,
    routes: Mapping[str, bytes],
    port: int,
) -> Reply:
    try:
        check_caller(headers, port)
    except RequestRefused as refused:
        return _reply(refused.status, _REFUSED_PAGE)
    page = routes.get(target)
    if page is None:
        return _reply(_STATUS_NOT_FOUND, _REFUSED_PAGE)
    if method not in _METHODS:
        return _reply(_STATUS_METHOD_NOT_ALLOWED, _REFUSED_PAGE, ("Allow", ", ".join(_METHODS)))
    return _reply(_STATUS_OK, page)


def make_router(routes: Mapping[str, bytes], bound_port: Callable[[], int]) -> Router:
    """The router of a `receiver.LocalServer` over `routes`.

    `bound_port` gives the port the Host header has to name; it is read on each request, because a
    server that takes a free port knows it only after it has its router.
    """

    def route(method: str, target: str, headers: RequestHeaders, body: BodyStream) -> Reply:
        return _answer(method, target, headers, routes=routes, port=bound_port())

    return route

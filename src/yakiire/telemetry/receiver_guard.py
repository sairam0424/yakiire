"""Request guards of the local telemetry servers (S05 2.4; S05-3, S05-6, S05-10, S05-11).

The bind host, the token files, the bearer check, the Host and Origin checks and the media type,
shared by the receiver, its read API and the dashboard server. Nothing here opens a connection or
imports a networking module, so a status code is a plain int constant.

A refused request raises `RequestRefused`. Its message is written here and never holds text taken
from the request, so a server may log or answer it as it is.

Only the two loopback literals may be bound, so there is no remote mode without encryption; `::1`
is left out on purpose, which keeps every server on IPv4.

Standard library, `core.errors`, `telemetry.fileio` and `telemetry.pipeline_types` only. Nothing
here is loaded by `import yakiire`.
"""

from __future__ import annotations

import contextlib
import hmac
import os
import secrets
from pathlib import Path
from typing import Final, Protocol

from yakiire.core.errors import ConfigError
from yakiire.telemetry.fileio import open_regular_file
from yakiire.telemetry.pipeline_types import TelemetryError

STATUS_BAD_REQUEST: Final[int] = 400
STATUS_UNAUTHORIZED: Final[int] = 401
STATUS_FORBIDDEN: Final[int] = 403
STATUS_LENGTH_REQUIRED: Final[int] = 411
STATUS_TOO_LARGE: Final[int] = 413
STATUS_UNSUPPORTED_MEDIA: Final[int] = 415

BIND_ADDRESS: Final[str] = "127.0.0.1"
_BIND_HOSTS: Final[tuple[str, ...]] = ("127.0.0.1", "localhost")

#: The ingest token: the file `yakiire telemetry token create` writes by default.
COLLECTOR_TOKEN_NAME: Final[str] = "collector.token"
#: The read token of the API.
API_TOKEN_NAME: Final[str] = "api.token"
_TOKEN_BYTES: Final[int] = 32
_MIN_TOKEN_CHARS: Final[int] = 32
_MAX_TOKEN_FILE_BYTES: Final[int] = 4096
_FILE_MODE: Final[int] = 0o600
_DIR_MODE: Final[int] = 0o700
_FORBIDDEN_MODE_BITS: Final[int] = 0o077

_JSON_MEDIA_TYPE: Final[str] = "application/json"


class RequestRefused(TelemetryError):
    """A request a server will not serve; `status` is the HTTP answer."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class RequestHeaders(Protocol):
    """What the guards need of a header collection; `email.message.Message` is one."""

    def get_all(self, name: str) -> list[str] | None:
        """Every value of header `name`, whatever its case, or None when there is none."""


def header_values(headers: RequestHeaders, name: str) -> list[str]:
    """Every value of header `name`, without the spaces and tabs around it."""
    # str(): a value that holds raw bytes comes back from `Message` as a Header object.
    return [str(value).strip(" \t") for value in headers.get_all(name) or []]


def resolve_bind_host(host: str) -> str:
    """The address to bind for `host`; ConfigError for anything but the two loopback literals."""
    if host not in _BIND_HOSTS:
        raise ConfigError("a server binds to 127.0.0.1 or localhost only")
    return BIND_ADDRESS


def load_token(path: Path) -> bytes:
    """The token in `path`, without its one trailing newline.

    ConfigError unless `path` is a regular file (no link) that gives no access to group or others
    and holds at least 32 visible ASCII characters. The message names the file and nothing else.
    """
    try:
        with open_regular_file(path, _MAX_TOKEN_FILE_BYTES) as handle:
            mode = os.fstat(handle.fileno()).st_mode
            data = handle.read(_MAX_TOKEN_FILE_BYTES + 1)
    except OSError:
        raise ConfigError(f"{path.name}: cannot be read as a small regular file") from None
    if mode & _FORBIDDEN_MODE_BITS:
        raise ConfigError(f"{path.name}: must not give any access to group or others")
    token = data.removesuffix(b"\n")
    if len(token) < _MIN_TOKEN_CHARS or not all(0x21 <= byte <= 0x7E for byte in token):
        raise ConfigError(f"{path.name}: must hold at least {_MIN_TOKEN_CHARS} visible characters")
    return token


def load_or_create_token(telemetry_dir: Path, name: str) -> bytes:
    """The token in `telemetry_dir/name`, created first when nothing is there.

    A new file has mode 0600 and a missing folder is made with mode 0700. Whatever is already at
    that name is never overwritten: it is loaded, or refused by `load_token`.
    """
    path = telemetry_dir / name
    _ensure_folder(telemetry_dir)
    _create_token(path)
    return load_token(path)


def _ensure_folder(folder: Path) -> None:
    try:
        os.makedirs(folder.parent, mode=_DIR_MODE, exist_ok=True)
        os.mkdir(folder, _DIR_MODE)
        os.chmod(folder, _DIR_MODE)  # the umask may have taken bits away
    except FileExistsError:
        return  # an existing folder is kept as it is
    except OSError:
        raise ConfigError(f"{folder.name}: the folder cannot be created") from None


def _create_token(path: Path) -> None:
    """Put a fresh token at `path` unless any entry, a link included, is already there.

    The token is written to a file of its own and linked to `path` once it is on disk, so the name
    never holds a part of a token, whatever stops this call. A link does not replace an entry.
    """
    if os.path.lexists(path):
        return  # nothing to write, also in a folder that takes no new file
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    data = (secrets.token_urlsafe(_TOKEN_BYTES) + "\n").encode("ascii")
    try:
        with os.fdopen(os.open(temporary, flags, _FILE_MODE), "wb") as handle:
            os.fchmod(handle.fileno(), _FILE_MODE)  # exactly 0600 under any umask
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path)
    except FileExistsError:
        return  # made by another start since the check above
    except OSError:
        raise ConfigError(f"{path.name}: cannot be created") from None
    finally:
        with contextlib.suppress(OSError):  # it must not hide what stopped the call
            temporary.unlink()


def check_bearer(headers: RequestHeaders, token: bytes) -> None:
    """401 unless the one Authorization header holds `token` as a bearer credential.

    No other place is read: not the query string, not a cookie.
    """
    values = header_values(headers, "Authorization")
    scheme, _, credential = values[0].partition(" ") if len(values) == 1 else ("", "", "")
    try:
        presented = credential.strip(" \t").encode("ascii")
    except UnicodeEncodeError:
        presented = b""
    if scheme.lower() != "bearer" or not presented or not hmac.compare_digest(presented, token):
        raise RequestRefused(STATUS_UNAUTHORIZED, "a valid token is required")


def check_caller(headers: RequestHeaders, port: int) -> None:
    """Refuse a request that was not made to this machine by a local program.

    Exactly one Host header (else 400) naming a loopback literal and the bound `port` (else 403);
    no Origin header, not even `null`, and no `Sec-Fetch-Site: cross-site` (403). This stops a
    web page from reaching the server, a page that rebinds its name to 127.0.0.1 included.
    """
    hosts = header_values(headers, "Host")
    if len(hosts) != 1:
        raise RequestRefused(STATUS_BAD_REQUEST, "exactly one Host header is required")
    if hosts[0] not in {f"{name}:{port}" for name in _BIND_HOSTS}:
        raise RequestRefused(STATUS_FORBIDDEN, "this Host is not served")
    if header_values(headers, "Origin"):
        raise RequestRefused(STATUS_FORBIDDEN, "browser requests are not served")
    sites = ",".join(header_values(headers, "Sec-Fetch-Site")).lower().split(",")
    if "cross-site" in (site.strip() for site in sites):
        raise RequestRefused(STATUS_FORBIDDEN, "cross-site requests are not served")


def check_media_type(headers: RequestHeaders) -> None:
    """415 unless the one Content-Type is JSON; its parameters are ignored."""
    values = header_values(headers, "Content-Type")
    media = values[0].split(";", 1)[0].strip().lower() if len(values) == 1 else ""
    if media != _JSON_MEDIA_TYPE:
        raise RequestRefused(STATUS_UNSUPPORTED_MEDIA, "the content type must be application/json")

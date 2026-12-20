"""Gateway token handling: the one place a bearer token is validated and found.

`resolve_token` takes the settings and an injected environment mapping. There is no home
parameter and no tilde handling, so a configured token file must be an absolute path. The token
comes from the environment variable named by `mcp.token_env` when that variable is non-empty,
else from the file named by `mcp.token_file`, else there is no token (PROPOSAL, spec S10 5.10
step 1 reads "else exit 2": an anonymous call is allowed when neither source is configured, and
the one-line reversal is the last branch of `resolve_token`).

A token file is read only at mode exactly 0600, at most `TOKEN_FILE_MAX_BYTES` long, as a regular
file that is not a link, through `core.safeio` (a descriptor-verified read). Every refusal is
`E_GATEWAY_NOT_CONFIGURED` (exit 2) whose details are `{"reason": <slug>}` only: no message, no
detail and no repr ever holds the token, the file body or the file path. The token reaches only
the client factory; this module starts no process and opens no connection.
"""

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final, Literal

from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes
from yakiire.install.errors import InstallError, install_error
from yakiire.install.mcp.gateway import McpSettings, require_gateway_url

__all__ = ["TOKEN_FILE_MAX_BYTES", "ResolvedToken", "bearer_header", "resolve_token"]

TOKEN_FILE_MAX_BYTES: Final = 4096
TOKEN_FILE_MODE: Final = 0o600
FIRST_BEARER_CHAR: Final = 0x21  # "!": the first printable ASCII character after the space
LAST_BEARER_CHAR: Final = 0x7E  # the last one before DEL

_CODE: Final = "E_GATEWAY_NOT_CONFIGURED"
_MESSAGES: Final[Mapping[str, str]] = {
    "bad_token": "the gateway token holds a character that cannot be sent in a header",
    "token_file_relative": "mcp.token_file must be an absolute path",
    "token_file_missing": "the gateway token file does not exist",
    "token_file_symlink": "the gateway token file is a symbolic link, which is not followed",
    "token_file_not_regular": "the gateway token file is not a regular file",
    "token_file_mode": "the gateway token file must have mode 0600",
    "token_file_oversize": "the gateway token file is larger than the size limit",
    "token_file_unreadable": "the gateway token file cannot be read",
    "token_file_changed": "the gateway token file changed while it was being read",
    "token_file_not_text": "the gateway token file is not valid UTF-8 text",
    "token_file_empty": "the gateway token file holds no token",
}
_FILE_REASONS: Final[Mapping[str, str]] = {
    "symlink": "token_file_symlink",
    "not_regular": "token_file_not_regular",
    "too_large": "token_file_oversize",
    "unreadable": "token_file_unreadable",
    "changed": "token_file_changed",
    "not_text": "token_file_not_text",
}


@dataclass(frozen=True, slots=True)
class ResolvedToken:
    """The token (or `None` when no source is configured) and where it came from. The token is
    left out of the repr so a log line or an assertion message never carries it."""

    token: str | None = field(repr=False)
    source: Literal["env", "file", "none"]


def _refusal(reason: str) -> InstallError:
    return install_error(_CODE, _MESSAGES[reason], {"reason": reason})


def _checked(token: str) -> str:
    """The token itself when it is a non-empty run of printable ASCII (0x21-0x7e), else the
    `bad_token` refusal: CR, LF, space, DEL and non-ASCII could split or forge a header."""
    if not token or not all(FIRST_BEARER_CHAR <= ord(char) <= LAST_BEARER_CHAR for char in token):
        raise _refusal("bad_token")
    return token


def bearer_header(token: str) -> dict[str, str]:
    """A fresh `Authorization` header for `token`; a token that is empty or holds anything but
    printable ASCII is `E_GATEWAY_NOT_CONFIGURED` with reason `bad_token`."""
    return {"Authorization": "Bearer " + _checked(token)}


def _first_line(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _refusal("token_file_not_text") from None
    if "\x00" in text:
        raise _refusal("token_file_not_text")
    line = text.split("\n", 1)[0].rstrip("\r ")
    if not line:
        raise _refusal("token_file_empty")
    return line


def _read_token_file(path: str) -> str:
    if not os.path.isabs(path):
        raise _refusal("token_file_relative")
    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        raise _refusal("token_file_missing") from None
    except (OSError, ValueError):
        raise _refusal("token_file_unreadable") from None
    if stat.S_ISLNK(info.st_mode):
        raise _refusal("token_file_symlink")
    if not stat.S_ISREG(info.st_mode):
        raise _refusal("token_file_not_regular")
    if stat.S_IMODE(info.st_mode) != TOKEN_FILE_MODE:
        raise _refusal("token_file_mode")
    if info.st_size > TOKEN_FILE_MAX_BYTES:
        raise _refusal("token_file_oversize")
    try:
        data = read_untrusted_bytes(
            path,
            max_bytes=TOKEN_FILE_MAX_BYTES,
            expect_size=info.st_size,
            expect_ino=info.st_ino,
        )
    except UnsafeFile as exc:
        raise _refusal(_FILE_REASONS.get(exc.reason, "token_file_unreadable")) from None
    return _checked(_first_line(data))


def resolve_token(settings: McpSettings, env: Mapping[str, str]) -> ResolvedToken:
    """The token for a network command. The gateway URL is checked first, so a command with no
    gateway never touches a token file. A non-empty environment value wins and a configured file
    is then not touched; an empty value falls through to the file."""
    require_gateway_url(settings)
    name = settings.token_env
    if name:
        value = env.get(name)
        if value:
            return ResolvedToken(_checked(value), "env")
    path = settings.token_file
    if path is not None:
        return ResolvedToken(_read_token_file(path), "file")
    return ResolvedToken(None, "none")

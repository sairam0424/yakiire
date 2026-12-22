"""Guards of the sync lane: marketplace URL, ref, sha and name grammars and the error scrub.

Everything here is text only. The module reads no environment variable, opens no socket and starts
no process: the engine hands the allow-local switch in as a bool and a URL is only checked here,
never fetched. A refusal names a reason slug and never echoes a URL, so a token typed into a URL
cannot reach a message, a log or a stored row.
"""

import ipaddress
import re
import string
from dataclasses import dataclass
from typing import Final, Literal

from yakiire.core.redact import MAX_INPUT_CHARS, OVERSIZE, redact_text
from yakiire.core.terminal import printable
from yakiire.install.errors import InstallError, install_error

__all__ = [
    "SCHEMES_ALLOWED",
    "SYNC_HOST_PATTERN",
    "SYNC_NAME_PATTERN",
    "SYNC_REF_PATTERN",
    "SYNC_SHA_PATTERN",
    "MarketplaceUrl",
    "check_marketplace_url",
    "check_name",
    "check_ref",
    "check_sha",
    "full_ref",
    "scrub_detail",
    "strip_userinfo",
]

SCHEMES_ALLOWED: Final[tuple[str, ...]] = ("https", "ssh")
LOCAL_SCHEME: Final = "file"
REFS_HEADS_PREFIX: Final = "refs/heads/"
MAX_URL_CHARS: Final = 2048
MAX_HOST_CHARS: Final = 253
MIN_PORT: Final = 1
MAX_PORT: Final = 65535
SHOWN_CHARS: Final = 40
DEFAULT_DETAIL_LIMIT: Final = 500
SCHEME_MARK: Final = "://"
SCHEME_CHARS: Final = frozenset(string.ascii_letters + string.digits + "+.-")
SCHEME_LETTERS: Final = frozenset(string.ascii_letters)
# the longest scheme the redactor's own URL rule takes (its first letter plus 31 more characters)
SCHEME_LOOKBACK: Final = 32

_LABEL: Final = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
SYNC_SHA_PATTERN: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{40}")
SYNC_REF_PATTERN: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9._/-]{1,100}")
SYNC_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
SYNC_HOST_PATTERN: Final[re.Pattern[str]] = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
SYNC_PORT_PATTERN: Final[re.Pattern[str]] = re.compile(r"[0-9]{1,5}")
SYNC_LOGIN_PATTERN: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,31}")
SYNC_IPV6_PATTERN: Final[re.Pattern[str]] = re.compile(r"\[([0-9A-Fa-f:.]{2,45})\]")
SYNC_AUTHORITY_PATTERN: Final[re.Pattern[str]] = re.compile(r"[^/\s]*")


@dataclass(frozen=True, slots=True)
class MarketplaceUrl:
    """A URL that passed the grammar: the text git is given, its scheme and its host."""

    text: str
    scheme: Literal["https", "ssh", "file"]
    host: str


def _refuse_url(reason: str) -> InstallError:
    """E_URL_SCHEME with a reason slug; the refused text is never part of the message."""
    return install_error(
        "E_URL_SCHEME",
        f"marketplace url refused ({reason}): use an https or ssh url",
        {"reason": reason},
    )


def _refuse_value(what: str, reason: str, value: object) -> InstallError:
    shown = scrub_detail(value if isinstance(value, str) else repr(type(value)), SHOWN_CHARS)
    return install_error(
        "E_MARKETPLACE_INVALID",
        f"marketplace {what} {shown!r} refused ({reason})",
        {"reason": reason},
    )


def _check_text(url: str) -> None:
    """Printable text only: no whitespace, control character, backslash or oversize string."""
    if not isinstance(url, str) or url == "":
        raise _refuse_url("empty")
    if len(url) > MAX_URL_CHARS:
        raise _refuse_url("too_long")
    for char in url:
        if char == "\\" or char.isspace() or not char.isprintable():
            raise _refuse_url("bad_characters")


def _check_local(url: str, path: str, *, allow_local: bool) -> MarketplaceUrl:
    """`file:///abs/path` or `/abs/path`: only when the caller opted in, and only absolute."""
    if not allow_local:
        raise _refuse_url("local_not_allowed")
    if not path.startswith("/") or path.strip("/") == "":
        raise _refuse_url("bad_local_path")
    if url.startswith(f"{LOCAL_SCHEME}://") and any(char in path for char in "%?#"):
        raise _refuse_url("bad_local_path")
    return MarketplaceUrl(text=url, scheme="file", host="")


def _split_host_port(hostport: str) -> tuple[str, str | None]:
    """`host`, `host:port`, `[v6]` or `[v6]:port` into the host text and the port text or None."""
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            raise _refuse_url("bad_host")
        rest = hostport[end + 1 :]
        if rest == "":
            return hostport, None
        if not rest.startswith(":"):
            raise _refuse_url("bad_host")
        return hostport[: end + 1], rest[1:]
    host, sep, port = hostport.partition(":")
    return host, (port if sep else None)


def _check_host(host: str) -> None:
    """A hostname of letter-digit labels (never a leading hyphen) or a bracketed IPv6 literal."""
    if host.startswith("["):
        match = SYNC_IPV6_PATTERN.fullmatch(host)
        if match is None:
            raise _refuse_url("bad_host")
        try:
            ipaddress.IPv6Address(match.group(1))
        except ValueError:
            raise _refuse_url("bad_host") from None
        return
    if len(host) > MAX_HOST_CHARS or SYNC_HOST_PATTERN.fullmatch(host) is None:
        raise _refuse_url("bad_host")


def _check_port(port: str | None) -> None:
    if port is None:
        return
    if SYNC_PORT_PATTERN.fullmatch(port) is None or not MIN_PORT <= int(port) <= MAX_PORT:
        raise _refuse_url("bad_port")


def _check_authority(scheme: str, authority: str) -> str:
    """The host of `[login@]host[:port]`; https takes no login, ssh a plain login name only."""
    if "%" in authority:
        raise _refuse_url("percent_in_authority")
    login, at, hostport = authority.rpartition("@")
    if at and scheme != "ssh":
        raise _refuse_url("userinfo")
    if at and SYNC_LOGIN_PATTERN.fullmatch(login) is None:
        raise _refuse_url("bad_login")
    host, port = _split_host_port(hostport)
    _check_host(host)
    _check_port(port)
    return host


def check_marketplace_url(url: str, *, allow_local: bool) -> MarketplaceUrl:
    """The URL if it is `https://host/path`, `ssh://[login@]host/path` or (allow_local) a local
    path; E_URL_SCHEME for anything else, with a reason slug and without the text itself."""
    _check_text(url)
    if url.startswith("-"):
        raise _refuse_url("leading_hyphen")
    if url.startswith("/"):
        return _check_local(url, url, allow_local=allow_local)
    scheme, sep, rest = url.partition("://")
    if not sep:
        raise _refuse_url("no_scheme")
    if scheme == LOCAL_SCHEME:
        return _check_local(url, rest, allow_local=allow_local)
    if scheme not in SCHEMES_ALLOWED:
        raise _refuse_url("bad_scheme")
    if "?" in rest or "#" in rest:
        raise _refuse_url("query_or_fragment")
    authority, slash, tail = rest.partition("/")
    host = _check_authority(scheme, authority)
    if not slash or tail.strip("/") == "":
        raise _refuse_url("empty_path")
    kind: Literal["https", "ssh"] = "https" if scheme == "https" else "ssh"
    return MarketplaceUrl(text=url, scheme=kind, host=host)


def check_ref(ref: str) -> str:
    """A branch name safe in a refspec: plain characters, no hyphen or slash first, no `..`."""
    if not isinstance(ref, str) or SYNC_REF_PATTERN.fullmatch(ref) is None:
        raise _refuse_value("ref", "bad_ref", ref)
    bad_edge = ref[0] in "-/" or ref[-1] in "/." or ref.endswith(".lock")
    bad_part = any(part.startswith(".") or part.endswith(".lock") for part in ref.split("/"))
    if bad_edge or bad_part or ".." in ref or "//" in ref:
        raise _refuse_value("ref", "bad_ref", ref)
    return ref


def full_ref(ref: str) -> str:
    """`refs/heads/<ref>`: every git call names the fully qualified branch."""
    return REFS_HEADS_PREFIX + check_ref(ref)


def check_sha(text: str) -> str:
    """Exactly 40 lowercase hex digits: nothing else is stored or passed to `git archive`."""
    if not isinstance(text, str) or SYNC_SHA_PATTERN.fullmatch(text) is None:
        raise _refuse_value("commit", "bad_sha", text)
    return text


def check_name(name: str) -> str:
    """A marketplace name that is one safe path component (no `..`, no leading dot or hyphen)."""
    if not isinstance(name, str) or SYNC_NAME_PATTERN.fullmatch(name) is None or ".." in name:
        raise _refuse_value("name", "bad_name", name)
    return name


def _has_scheme(text: str, mark: int, floor: int) -> bool:
    """True when the `://` at `mark` follows a URL scheme: ASCII letters, digits, `+`, `.` and `-`
    with at least one letter, seen at most SCHEME_LOOKBACK characters back and never before
    `floor` (the end of the last login that was cut out)."""
    start = mark
    stop = max(floor, mark - SCHEME_LOOKBACK)
    has_letter = False
    while start > stop and text[start - 1] in SCHEME_CHARS:
        start -= 1
        has_letter = has_letter or text[start] in SCHEME_LETTERS
    return has_letter


def strip_userinfo(text: str) -> str:
    """`scheme://user:secret@host` becomes `scheme://host`; an address without a scheme stays.

    One left-to-right pass: find `://`, take the authority up to the next `/` or whitespace, drop
    everything up to its last `@`. Each position is read a bounded number of times, so the time is
    linear in the text. The regular expression of `runner.strip_userinfo` retries its scheme scan at
    every offset of a long run of letters, which is quadratic (about 1 s at 30 KB, about 50 s at 200
    KB), and a remote chooses the text this function is given.
    """
    kept: list[str] = []
    copied = 0
    search = 0
    while True:
        mark = text.find(SCHEME_MARK, search)
        if mark < 0:
            break
        search = mark + 1
        authority_start = mark + len(SCHEME_MARK)
        authority = SYNC_AUTHORITY_PATTERN.match(text, authority_start)
        end = authority.end() if authority is not None else authority_start
        login_end = text.rfind("@", authority_start, end)
        if login_end < 0 or not _has_scheme(text, mark, copied):
            continue
        kept.append(text[copied:authority_start])
        copied = login_end + 1
        search = copied
    if copied == 0:
        return text
    kept.append(text[copied:])
    return "".join(kept)


def scrub_detail(text: str, limit: int = DEFAULT_DETAIL_LIMIT) -> str:
    """Text that may be shown or kept: login and password of a URL removed, secrets redacted,
    terminal controls made visible, then cut.

    A text above the redactor's input limit is replaced by its oversize marker before any pass, so
    the time stays bounded and nothing is sliced before it is redacted (a cut can split a secret).
    The cut comes last. `printable` maps each character on its own to one or more characters, so
    escaping only the first `limit` characters gives the first `limit` characters of escaping all.
    """
    cap = max(limit, 0)
    cleaned = OVERSIZE if len(text) > MAX_INPUT_CHARS else redact_text(strip_userinfo(text))
    return printable(cleaned[:cap])[:cap]

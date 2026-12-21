"""`mcp list` and `mcp search` logic over the `GatewayClient` protocol, and the client error map.

Nothing here talks to a network: the client is whatever the caller injects. Every exception a
client raises is mapped by `map_client_error` to one `InstallError` whose message and details
never hold the exception text (it may hold a token or a URL); only the exception type name of an
unexpected failure is kept. `CancelledError` and `KeyboardInterrupt` are not `Exception`, so the
`except Exception` here lets them through untouched.

A refusal of a bad argument is `E_GATEWAY_BAD_ARGS` (exit 2) with details `{"reason": <slug>}`,
raised before the client is called.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.install.errors import InstallError, install_error
from yakiire.install.mcp.gateway import GatewayClient, ToolInfo

__all__ = [
    "DEFAULT_SEARCH_LIMIT",
    "MAX_SEARCH_LIMIT",
    "MIN_SEARCH_LIMIT",
    "SearchPage",
    "map_client_error",
    "mcp_list",
    "mcp_search",
    "server_names",
]

DEFAULT_SEARCH_LIMIT: Final = 20
MIN_SEARCH_LIMIT: Final = 1
MAX_SEARCH_LIMIT: Final = 100
CURSOR_MAX_DIGITS: Final = 9


@dataclass(frozen=True, slots=True)
class SearchPage:
    items: tuple[ToolInfo, ...]
    next_cursor: str | None


def map_client_error(exc: Exception) -> InstallError:
    """The `InstallError` of anything a gateway client raised.

    An `InstallError` passes through. `TimeoutError` is tested before `OSError` because it is an
    `OSError` subclass; `ConnectionError` and every other `OSError` is a transport failure;
    anything else is `E_GATEWAY_INTERNAL` with the type name only.
    """
    if isinstance(exc, InstallError):
        return exc
    if isinstance(exc, TimeoutError):
        return install_error(
            "E_GATEWAY_TIMEOUT", "the gateway did not answer in time", {"reason": "client_timeout"}
        )
    if isinstance(exc, OSError):
        return install_error(
            "E_GATEWAY_TRANSPORT",
            "the gateway could not be reached",
            {"reason": "client_transport"},
        )
    return install_error(
        "E_GATEWAY_INTERNAL",
        "the gateway client failed",
        {"reason": "client_raised", "error_type": type(exc).__name__},
    )


async def mcp_list(client: GatewayClient, server: str | None) -> tuple[ToolInfo, ...]:
    """The tools of `server` (all servers when None), sorted by (server, name); duplicates stay."""
    return _sorted(await _fetch(client, server))


def server_names(tools: Sequence[ToolInfo]) -> tuple[str, ...]:
    """The distinct server names of `tools`, sorted."""
    return tuple(sorted({tool.server for tool in tools}))


async def mcp_search(
    client: GatewayClient,
    query: str,
    *,
    server: str | None = None,
    limit: int = DEFAULT_SEARCH_LIMIT,
    cursor: str | None = None,
) -> SearchPage:
    """One page of the tools whose `server/name description` holds every term of `query`.

    Terms are the casefolded whitespace-separated words of the query. The order is (server, name);
    `cursor` is the decimal offset of the page (the `next_cursor` of the page before), and the last
    page has `next_cursor` None.
    """
    terms = query.casefold().split()
    if not terms:
        raise _bad_args("empty_query", "the search query is empty")
    if isinstance(limit, bool) or not MIN_SEARCH_LIMIT <= limit <= MAX_SEARCH_LIMIT:
        raise _bad_args(
            "bad_limit", f"--limit must be between {MIN_SEARCH_LIMIT} and {MAX_SEARCH_LIMIT}"
        )
    offset = _offset_of(cursor)
    found = [tool for tool in _sorted(await _fetch(client, server)) if _matches(tool, terms)]
    end = offset + limit
    next_cursor = str(end) if end < len(found) else None
    return SearchPage(items=tuple(found[offset:end]), next_cursor=next_cursor)


def _bad_args(reason: str, message: str) -> InstallError:
    return install_error("E_GATEWAY_BAD_ARGS", message, {"reason": reason})


def _offset_of(cursor: str | None) -> int:
    if cursor is None:
        return 0
    if not (cursor.isascii() and cursor.isdecimal() and len(cursor) <= CURSOR_MAX_DIGITS):
        raise _bad_args("bad_cursor", "the cursor is not one a search printed")
    return int(cursor)


def _matches(tool: ToolInfo, terms: Sequence[str]) -> bool:
    haystack = f"{tool.server}/{tool.name} {tool.description}".casefold()
    return all(term in haystack for term in terms)


def _sorted(tools: Sequence[ToolInfo]) -> tuple[ToolInfo, ...]:
    return tuple(sorted(tools, key=lambda tool: (tool.server, tool.name)))


async def _fetch(client: GatewayClient, server: str | None) -> Sequence[ToolInfo]:
    failure: InstallError
    try:
        return await client.list_tools(server)
    except Exception as exc:
        failure = map_client_error(exc)
    raise failure

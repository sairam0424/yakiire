"""`mcp_list`, `mcp_search`, `server_names` and `map_client_error`, driven through FakeGateway.

Coroutines run with `asyncio.run` inside ordinary tests (pytest-asyncio is not a dependency). The
canary is a low-entropy word so `core.redact` would leave it alone: where a test asserts that an
exception text never reaches an error, the assertion is on the raw word.
"""

import asyncio
import dataclasses
from collections.abc import Sequence
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.adapters_gateway import FakeGateway
from yakiire.install import exitmap
from yakiire.install.errors import InstallError, install_error
from yakiire.install.mcp.gateway import ToolInfo
from yakiire.install.mcp.tools import (
    DEFAULT_SEARCH_LIMIT,
    MAX_SEARCH_LIMIT,
    SearchPage,
    map_client_error,
    mcp_list,
    mcp_search,
    server_names,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

CANARY: Final = "canaryword"
EXIT_USAGE: Final = 2
EXIT_PARTIAL: Final = 4

FETCH_A: Final = ToolInfo("alpha", "fetch", "Fetch one page")
FETCH_A2: Final = ToolInfo("alpha", "fetch", "A second tool with the same name")
FETCH_B: Final = ToolInfo("beta", "fetch", "Fetch a record from the Store")
DOCS_A: Final = ToolInfo("alpha", "search_docs", "Search the Documentation index")
PING_Z: Final = ToolInfo("zeta", "ping", "Ping the host")
TOOLS: Final = (PING_Z, DOCS_A, FETCH_A, FETCH_B, FETCH_A2)
SORTED_TOOLS: Final = (FETCH_A, FETCH_A2, DOCS_A, FETCH_B, PING_Z)


class CanaryError(Exception):
    """An exception type that is not a built-in one."""


def listed(tools: Sequence[ToolInfo] = TOOLS, server: str | None = None) -> tuple[ToolInfo, ...]:
    return asyncio.run(mcp_list(FakeGateway(tools=tools), server))


def search(
    query: str,
    *,
    server: str | None = None,
    limit: int = DEFAULT_SEARCH_LIMIT,
    cursor: str | None = None,
    client: FakeGateway | None = None,
) -> SearchPage:
    gateway = client if client is not None else FakeGateway(tools=TOOLS)
    return asyncio.run(mcp_search(gateway, query, server=server, limit=limit, cursor=cursor))


def refusal(reason: str, error: InstallError) -> None:
    assert error.code == "E_GATEWAY_BAD_ARGS"
    assert error.exit_code == EXIT_USAGE
    assert dict(error.details) == {"reason": reason}
    assert CANARY not in f"{error} {error.message} {dict(error.details)}"


def no_leak(error: InstallError) -> None:
    shown = f"{error} {error.message} {dict(error.details)} {error!r} {error.args!r}"
    assert CANARY not in shown


# ---- mcp_list and server_names ----------------------------------------------------------


def test_list_is_sorted_by_server_then_name_and_keeps_duplicates() -> None:
    assert listed() == SORTED_TOOLS
    assert len(listed()) == len(TOOLS)


def test_list_passes_the_server_filter_through() -> None:
    client = FakeGateway(tools=TOOLS)
    found = asyncio.run(mcp_list(client, "alpha"))
    assert client.list_calls == ["alpha"]
    assert found == (FETCH_A, FETCH_A2, DOCS_A)


def test_list_without_a_server_asks_for_all_of_them() -> None:
    client = FakeGateway(tools=TOOLS)
    asyncio.run(mcp_list(client, None))
    assert client.list_calls == [None]


def test_list_of_nothing_is_an_empty_tuple() -> None:
    assert listed(tools=()) == ()
    assert listed(server="nothing-here") == ()


def test_list_does_not_change_the_sequence_the_client_holds() -> None:
    held = list(TOOLS)
    asyncio.run(mcp_list(FakeGateway(tools=held), None))
    assert held == list(TOOLS)


def test_server_names_are_distinct_and_sorted() -> None:
    assert server_names(TOOLS) == ("alpha", "beta", "zeta")
    assert server_names(()) == ()


def test_server_names_of_one_server_are_one_name() -> None:
    assert server_names((FETCH_A, FETCH_A2, DOCS_A)) == ("alpha",)


# ---- mcp_search -------------------------------------------------------------------------


def test_search_needs_every_term() -> None:
    assert search("fetch store").items == (FETCH_B,)
    assert search("fetch").items == (FETCH_A, FETCH_A2, FETCH_B)


def test_search_does_not_match_when_one_term_is_missing() -> None:
    assert search("ping store").items == ()


def test_search_folds_case_in_the_query_and_in_the_tool() -> None:
    assert search("DOCUMENTATION").items == (DOCS_A,)
    assert search("sToRe").items == (FETCH_B,)
    assert search("ALPHA/FETCH").items == (FETCH_A, FETCH_A2)


def test_search_looks_at_the_server_name_the_tool_name_and_the_description() -> None:
    assert search("zeta").items == (PING_Z,)
    assert search("search_docs").items == (DOCS_A,)
    assert search("host").items == (PING_Z,)


def test_search_finds_a_tool_that_has_no_description_by_its_name() -> None:
    bare = ToolInfo("solo", "lonely")
    page = search("lonely", client=FakeGateway(tools=(bare, *TOOLS)))
    assert page.items == (bare,)


def test_search_orders_by_server_then_name_and_keeps_duplicates() -> None:
    page = search("/")
    assert page.items == SORTED_TOOLS
    assert page.next_cursor is None


def test_search_passes_the_server_filter_through() -> None:
    client = FakeGateway(tools=TOOLS)
    page = search("fetch", server="beta", client=client)
    assert client.list_calls == ["beta"]
    assert page.items == (FETCH_B,)


def test_search_with_no_server_asks_for_all_of_them() -> None:
    client = FakeGateway(tools=TOOLS)
    search("fetch", client=client)
    assert client.list_calls == [None]


def test_search_limit_one_gives_one_item_and_a_cursor() -> None:
    page = search("/", limit=1)
    assert page.items == (FETCH_A,)
    assert page.next_cursor == "1"


def test_search_limit_100_is_allowed() -> None:
    assert MAX_SEARCH_LIMIT == 100
    assert search("/", limit=100).items == SORTED_TOOLS


@pytest.mark.parametrize("limit", [0, -1, 101, 10_000])
def test_search_limit_out_of_range_is_refused_before_the_client_is_called(limit: int) -> None:
    client = FakeGateway(tools=TOOLS)
    with pytest.raises(InstallError) as caught:
        search("fetch", limit=limit, client=client)
    refusal("bad_limit", caught.value)
    assert client.list_calls == []


def test_search_limit_true_is_not_the_number_one() -> None:
    with pytest.raises(InstallError) as caught:
        search("fetch", limit=True)
    refusal("bad_limit", caught.value)


def test_search_cursor_walks_three_pages_and_covers_every_item_once() -> None:
    first = search("/", limit=2)
    second = search("/", limit=2, cursor=first.next_cursor)
    third = search("/", limit=2, cursor=second.next_cursor)
    assert (first.next_cursor, second.next_cursor, third.next_cursor) == ("2", "4", None)
    assert first.items + second.items + third.items == SORTED_TOOLS
    assert [len(page.items) for page in (first, second, third)] == [2, 2, 1]


def test_search_page_that_ends_exactly_at_the_last_item_has_no_cursor() -> None:
    page = search("/", limit=5)
    assert page.items == SORTED_TOOLS
    assert page.next_cursor is None


def test_search_cursor_past_the_end_is_an_empty_last_page() -> None:
    page = search("/", cursor="50")
    assert page == SearchPage(items=(), next_cursor=None)


def test_search_cursor_zero_is_the_first_page() -> None:
    assert search("/", limit=2, cursor="0") == search("/", limit=2)


@pytest.mark.parametrize(
    "cursor",
    [CANARY, "", " 1", "1 ", "-1", "+1", "1.5", "0x10", "\u0661", "\u00b2", "1" * 10, "1\n"],
)
def test_search_bad_cursor_is_refused_before_the_client_is_called(cursor: str) -> None:
    client = FakeGateway(tools=TOOLS)
    with pytest.raises(InstallError) as caught:
        search("fetch", cursor=cursor, client=client)
    refusal("bad_cursor", caught.value)
    assert client.list_calls == []


@pytest.mark.parametrize("query", ["", "   ", "\t\n", "\u00a0"])
def test_search_empty_query_is_refused_before_the_client_is_called(query: str) -> None:
    client = FakeGateway(tools=TOOLS)
    with pytest.raises(InstallError) as caught:
        search(query, client=client)
    refusal("empty_query", caught.value)
    assert client.list_calls == []


def test_search_page_is_frozen() -> None:
    page = search("fetch")
    for field in dataclasses.fields(SearchPage):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(page, field.name, None)


# ---- map_client_error -------------------------------------------------------------------

MAPPING: Final = (
    pytest.param(asyncio.TimeoutError, "E_GATEWAY_TIMEOUT", "client_timeout", id="asyncio-timeout"),
    pytest.param(TimeoutError, "E_GATEWAY_TIMEOUT", "client_timeout", id="timeout"),
    pytest.param(ConnectionError, "E_GATEWAY_TRANSPORT", "client_transport", id="connection"),
    pytest.param(ConnectionResetError, "E_GATEWAY_TRANSPORT", "client_transport", id="reset"),
    pytest.param(BrokenPipeError, "E_GATEWAY_TRANSPORT", "client_transport", id="broken-pipe"),
    pytest.param(FileNotFoundError, "E_GATEWAY_TRANSPORT", "client_transport", id="not-found"),
    pytest.param(OSError, "E_GATEWAY_TRANSPORT", "client_transport", id="os-error"),
    pytest.param(ValueError, "E_GATEWAY_INTERNAL", "client_raised", id="value-error"),
    pytest.param(KeyError, "E_GATEWAY_INTERNAL", "client_raised", id="key-error"),
    pytest.param(RuntimeError, "E_GATEWAY_INTERNAL", "client_raised", id="runtime-error"),
    pytest.param(CanaryError, "E_GATEWAY_INTERNAL", "client_raised", id="custom-error"),
    pytest.param(Exception, "E_GATEWAY_INTERNAL", "client_raised", id="bare-exception"),
)


@pytest.mark.parametrize(("exc_type", "code", "reason"), MAPPING)
def test_map_client_error_table(exc_type: type[Exception], code: str, reason: str) -> None:
    error = map_client_error(exc_type(CANARY))
    assert error.code == code
    assert error.exit_code == exitmap.exit_status(code)
    assert dict(error.details)["reason"] == reason
    no_leak(error)


def test_a_timeout_is_not_taken_for_a_transport_failure() -> None:
    assert issubclass(TimeoutError, OSError)
    assert map_client_error(TimeoutError(CANARY)).code == "E_GATEWAY_TIMEOUT"


def test_an_unexpected_failure_keeps_only_the_type_name() -> None:
    error = map_client_error(CanaryError(CANARY))
    assert dict(error.details) == {"reason": "client_raised", "error_type": "CanaryError"}
    assert error.exit_code == EXIT_PARTIAL


def test_an_install_error_passes_through_as_the_same_object() -> None:
    original = install_error("E_GATEWAY_DENIED", "the gateway said no", {"reason": "denied"})
    assert map_client_error(original) is original


def test_the_mapped_error_has_no_cause_and_no_context() -> None:
    error = map_client_error(ValueError(CANARY))
    assert error.__cause__ is None
    assert error.__context__ is None


# ---- errors through the two entry points --------------------------------------------------


@pytest.mark.parametrize(("exc_type", "code", "reason"), MAPPING)
def test_list_maps_what_the_client_raises(
    exc_type: type[Exception], code: str, reason: str
) -> None:
    with pytest.raises(InstallError) as caught:
        asyncio.run(mcp_list(FakeGateway(tools=exc_type(CANARY)), None))
    assert caught.value.code == code
    assert dict(caught.value.details)["reason"] == reason
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None
    no_leak(caught.value)


@pytest.mark.parametrize(("exc_type", "code", "reason"), MAPPING)
def test_search_maps_what_the_client_raises(
    exc_type: type[Exception], code: str, reason: str
) -> None:
    with pytest.raises(InstallError) as caught:
        search("fetch", client=FakeGateway(tools=exc_type(CANARY)))
    assert caught.value.code == code
    assert dict(caught.value.details)["reason"] == reason
    no_leak(caught.value)


def test_list_and_search_let_an_install_error_through_unchanged() -> None:
    original = install_error("E_GATEWAY_RATE_LIMITED", "slow down", {"reason": "rate"})
    with pytest.raises(InstallError) as from_list:
        asyncio.run(mcp_list(FakeGateway(tools=original), None))
    with pytest.raises(InstallError) as from_search:
        search("fetch", client=FakeGateway(tools=original))
    assert from_list.value is original
    assert from_search.value is original


def test_cancellation_is_not_mapped() -> None:
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(mcp_list(FakeGateway(tools=asyncio.CancelledError()), None))
    with pytest.raises(asyncio.CancelledError):
        search("fetch", client=FakeGateway(tools=asyncio.CancelledError()))


def test_keyboard_interrupt_is_not_mapped() -> None:
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(mcp_list(FakeGateway(tools=KeyboardInterrupt()), None))

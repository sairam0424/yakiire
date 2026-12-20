"""FakeGateway: a scripted `GatewayClient` that records every call and starts nothing.

`tools` is what `list_tools` returns (filtered by the server asked for, as a real gateway does) or
an exception to raise. `results` is the queue `call_tool` answers from, one entry per call: a
`ToolResult` to return or an exception to raise. A call with the queue empty fails loudly, so a
test never passes on an answer nobody scripted. `hang=True` makes `call_tool` wait forever (it is
cancelled by `asyncio.wait_for`), for the timeout paths.

`FakeGatewayFactory` is the `GatewayClientFactory` that hands out one client and records every
`(url, token)` it was asked for (its repr never shows a token). `RecordingEvents` is the
`CallEvents` that records the keywords of every `mcp_call` exactly as passed, so an extra keyword
shows up in `calls`.

`ToolResult.content_json` is the JSON text of one object with an optional `content` list and an
optional `structuredContent` value (a PROPOSAL of this lane: the seam leaves the text open, and
the gateway client wave must emit this shape).
"""

import asyncio
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from yakiire.install.seam import GatewayClient, ToolInfo, ToolResult


@dataclass(frozen=True, slots=True)
class CallRecord:
    server: str
    tool: str
    args: Mapping[str, object]
    timeout_s: float


class FakeGateway:
    """The scripted client. `list_calls` and `calls` are what it was asked, in order."""

    def __init__(
        self,
        *,
        tools: Sequence[ToolInfo] | BaseException = (),
        results: Sequence[ToolResult | BaseException] = (),
        hang: bool = False,
    ) -> None:
        self._tools = tools
        self._results = list(results)
        self._hang = hang
        self.list_calls: list[str | None] = []
        self.calls: list[CallRecord] = []

    async def list_tools(self, server: str | None) -> Sequence[ToolInfo]:
        self.list_calls.append(server)
        if isinstance(self._tools, BaseException):
            raise self._tools
        return [tool for tool in self._tools if server is None or tool.server == server]

    async def call_tool(
        self, server: str, tool: str, args: Mapping[str, object], timeout_s: float
    ) -> ToolResult:
        self.calls.append(CallRecord(server, tool, dict(args), timeout_s))
        if self._hang:
            await asyncio.Event().wait()
        if not self._results:
            raise AssertionError("FakeGateway.call_tool was called with no scripted result left")
        scripted = self._results.pop(0)
        if isinstance(scripted, BaseException):
            raise scripted
        return scripted


def tool_result(
    *,
    structured: object = None,
    text: str | Sequence[str] | None = None,
    is_error: bool = False,
) -> ToolResult:
    """A `ToolResult` whose `content_json` is the JSON text of `{"content": [...],
    "structuredContent": ...}`; `structuredContent` is absent when `structured` is None."""
    texts = [text] if isinstance(text, str) else list(text or ())
    document: dict[str, object] = {"content": [{"type": "text", "text": item} for item in texts]}
    if structured is not None:
        document["structuredContent"] = structured
    return ToolResult(
        is_error=is_error,
        content_json=json.dumps(document, ensure_ascii=False, separators=(",", ":")),
    )


class FakeGatewayFactory:
    """A `GatewayClientFactory` over one fixed client; `calls` is every `(url, token)` it got."""

    def __init__(self, client: GatewayClient) -> None:
        self._client = client
        self.calls: list[tuple[str, str | None]] = []

    def __call__(self, url: str, token: str | None) -> GatewayClient:
        self.calls.append((url, token))
        return self._client

    def __repr__(self) -> str:
        return f"FakeGatewayFactory(calls={len(self.calls)})"


class RecordingEvents:
    """A `CallEvents` that records the keywords of each call as they were passed.

    `probe` runs inside the call (a test uses it to look at the disk at that moment) and its
    answers are kept in `probed`. `error` is raised after the call is recorded.
    """

    def __init__(
        self, *, probe: Callable[[], object] | None = None, error: Exception | None = None
    ) -> None:
        self.calls: list[dict[str, object]] = []
        self.probed: list[object] = []
        self._probe = probe
        self._error = error

    def mcp_call(self, **keywords: object) -> str:
        self.calls.append(dict(keywords))
        if self._probe is not None:
            self.probed.append(self._probe())
        if self._error is not None:
            raise self._error
        return "evt_fake"

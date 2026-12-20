"""`mcp call`: one tool call through the gateway, its result kept in a private file.

The client is whatever the caller injects (`GatewayClient`), so nothing here talks to a network or
starts a process. `mcp_call` checks its inputs, calls the tool with a time limit, turns the answer
into one canonical JSON document, writes it once (`resultfile.write_result`) and returns a small
summary: where the file is, its size and digest, the shape of the result and a short redacted
preview. The result itself goes to the file, never to the terminal, the audit event or an error.

`ToolResult.content_json` is the JSON text of one object with an optional `content` list and an
optional `structuredContent` value (PROPOSAL: the seam leaves the text unspecified; the gateway
client wave must emit this shape). A body that is not such an object is `E_GATEWAY_UPSTREAM`
(reason `bad_result_body`); the file document holds `{server, tool, isError, content,
structuredContent}` with an absent member as `null`.

`run_mcp_call` is the full order of a network command after the arguments are parsed: the
`--direct` check, the gateway URL, the token, the inputs, then the client factory, then the state
folder, then the call. Every refusal comes before the factory exists, so a refused command never
builds a client. The token reaches only the factory: it is in no exception, event, file, summary
or argv.

PROPOSALS (each a one-line reversal): `ok` is `not isError`; the result file is capped at
`RESULT_MAX_BYTES` (32 MiB); the timeout is capped at `TIMEOUT_MAX_S` (600 s); the shape source
is `structuredContent`, else the first text content parsed as JSON when it parses, else that text
(a result with neither falls back to the `content` list); a failure to write the file is
`E_GATEWAY_INTERNAL` (reason `result_write_failed`).
"""

import asyncio
import json
import math
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

from yakiire.core.canonical_json import canonical_json
from yakiire.core.ids import new_ulid
from yakiire.install.errors import InstallError, install_error
from yakiire.install.mcp.args import ARGS_MAX_BYTES
from yakiire.install.mcp.gateway import (
    GatewayClient,
    GatewayClientFactory,
    McpSettings,
    check_direct,
    require_gateway_url,
)
from yakiire.install.mcp.resultfile import default_result_path, write_result
from yakiire.install.mcp.summary import (
    DEFAULT_PREVIEW_CHARS,
    Shape,
    preview_of,
    select_path,
    shape_of,
)
from yakiire.install.mcp.token import resolve_token
from yakiire.install.mcp.tools import map_client_error
from yakiire.install.roots import Roots

__all__ = [
    "NAME_MAX_CHARS",
    "RESULT_MAX_BYTES",
    "TIMEOUT_MAX_S",
    "CallEvents",
    "McpCallSummary",
    "mcp_call",
    "run_mcp_call",
    "state_dir_of",
]

RESULT_MAX_BYTES: Final = 32 * 1024 * 1024
NAME_MAX_CHARS: Final = 128
TIMEOUT_MAX_S: Final = 600.0
_MS_PER_S: Final = 1000
_REFUSED_CATEGORIES: Final = frozenset({"Cc", "Cs"})  # control characters, lone surrogates


class CallEvents(Protocol):
    """The one audit call a finished tool call makes: no argument, result, path or token."""

    def mcp_call(
        self, *, server: str, tool: str, ok: bool, size_bytes: int, duration_ms: int, actor: str
    ) -> str: ...


@dataclass(frozen=True, slots=True)
class McpCallSummary:
    ok: bool
    is_error: bool
    file: Path
    bytes: int
    sha256: str
    shape: Shape
    preview: str
    truncated: bool

    def to_json(self) -> dict[str, object]:
        """The summary as the CLI prints it: these keys, in this order."""
        return {
            "ok": self.ok,
            "isError": self.is_error,
            "file": str(self.file),
            "bytes": self.bytes,
            "sha256": self.sha256,
            "shape": self.shape.to_json(),
            "preview": self.preview,
            "truncated": self.truncated,
        }


def _bad_args(reason: str, message: str) -> InstallError:
    return install_error("E_GATEWAY_BAD_ARGS", message, {"reason": reason})


def _bad_body() -> InstallError:
    return install_error(
        "E_GATEWAY_UPSTREAM",
        "the gateway returned a result that is not a tool result object",
        {"reason": "bad_result_body"},
    )


def state_dir_of(roots: Roots) -> Path:
    """The state folder the result files live under, or `E_GATEWAY_NOT_CONFIGURED`."""
    if roots.state_home is None:
        raise install_error(
            "E_GATEWAY_NOT_CONFIGURED",
            "no state folder is available to keep the result file",
            {"reason": "no_state_dir"},
        )
    return roots.state_home


def _check_names(server: str, tool: str) -> None:
    for name in (server, tool):
        refused = any(unicodedata.category(char) in _REFUSED_CATEGORIES for char in name)
        if not 1 <= len(name) <= NAME_MAX_CHARS or refused:
            raise _bad_args(
                "bad_name",
                "the server and tool names must be 1 to 128 characters without control characters",
            )


def _check_payload(args: Mapping[str, object], preview_chars: int, timeout_s: float) -> None:
    try:
        size = len(canonical_json(args))
    except (TypeError, ValueError, RecursionError):
        raise _bad_args("args_not_json", "the arguments cannot be written as JSON") from None
    if size > ARGS_MAX_BYTES:
        raise _bad_args("args_too_large", "the arguments are larger than the 1 MiB limit")
    if not 0 < timeout_s <= TIMEOUT_MAX_S:
        raise _bad_args("bad_timeout", "the timeout must be above 0 and at most 600 seconds")
    preview_of("", preview_chars)  # refuses a bad preview length before the tool is called


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("duplicate key")
        found[key] = value
    return found


def _reject_constant(_name: str) -> object:
    raise ValueError("non-finite number")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def _strict_loads(text: str) -> object:
    return json.loads(
        text,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_constant,
        parse_float=_finite_float,
    )


def _parse_body(content_json: str) -> tuple[list[object] | None, object | None]:
    """`content` (a list or None) and `structuredContent` (None when absent) of the body."""
    try:
        body = _strict_loads(content_json)
    except (ValueError, RecursionError):
        raise _bad_body() from None
    if not isinstance(body, dict):
        raise _bad_body()
    content = body.get("content")
    if content is not None and not isinstance(content, list):
        raise _bad_body()
    return content, body.get("structuredContent")


def _document(
    server: str, tool: str, is_error: bool, content: list[object] | None, structured: object | None
) -> bytes:
    """The file bytes: canonical JSON of the five members, under the size limit."""
    document = {
        "server": server,
        "tool": tool,
        "isError": is_error,
        "content": content,
        "structuredContent": structured,
    }
    try:
        data = canonical_json(document)
    except (TypeError, ValueError, RecursionError):
        raise _bad_body() from None
    if len(data) > RESULT_MAX_BYTES:
        raise install_error(
            "E_GATEWAY_TOO_LARGE",
            "the tool result is larger than the 32 MiB limit and was not kept",
            {"reason": "result_too_large"},
        )
    return data


def _first_text(content: list[object] | None) -> str | None:
    for item in content or ():
        if isinstance(item, dict) and item.get("type") == "text":
            text = item.get("text")
            if isinstance(text, str):
                return text
    return None


def _shape_source(content: list[object] | None, structured: object | None) -> object:
    if structured is not None:
        return structured
    text = _first_text(content)
    if text is None:
        return content
    try:
        return _strict_loads(text)
    except (ValueError, RecursionError):
        return text


def _preview(
    source: object, content: list[object] | None, select: str | None, chars: int
) -> tuple[str, bool]:
    if select is not None:
        shown = select_path(source, select)
    else:
        text = _first_text(content)
        shown = source if text is None else text
    try:
        # preview_of encodes lazily, so a huge structured-only result is not written out twice
        return preview_of(shown, chars)
    except RecursionError:
        # The result is nested deeper than the pure-Python encoder can walk, though the parser and
        # the file encoder took it. The call went through and its file and audit event exist, so
        # it must still return: an empty preview, flagged as cut. (`shape_of` never recurses.)
        return "", True


def _write(path: Path, data: bytes) -> tuple[int, str]:
    try:
        written = write_result(path, data)
    except OSError:
        raise install_error(
            "E_GATEWAY_INTERNAL",
            "the result file could not be written",
            {"reason": "result_write_failed"},
        ) from None
    return written.size_bytes, written.sha256


async def mcp_call(
    cfg: McpSettings,
    client: GatewayClient,
    server: str,
    tool: str,
    args: Mapping[str, object],
    out: Path | None,
    preview_chars: int = DEFAULT_PREVIEW_CHARS,
    select: str | None = None,
    *,
    state_dir: Path,
    events: CallEvents | None = None,
    timeout_s: float = 60.0,
    actor: str = "user",
    clock: Callable[[], float] = time.monotonic,
    ulid: Callable[[], str] = new_ulid,
) -> McpCallSummary:
    """Call `tool` on `server`, keep the result in a file and summarise it.

    The file is `out` (which must not exist) or `<state_dir>/runs/mcp/<ulid>.json`. An `isError`
    result is kept and returned normally (`ok` is False); the CLI turns it into exit status 1.
    `events.mcp_call` runs once, right after the file exists. A `--select` path that is not in the
    result is refused after that, so the file and the event stay.
    """
    _check_names(server, tool)
    require_gateway_url(cfg)
    _check_payload(args, preview_chars, timeout_s)
    started = clock()
    failure: InstallError | None = None
    try:
        result = await asyncio.wait_for(client.call_tool(server, tool, args, timeout_s), timeout_s)
    except Exception as exc:  # CancelledError and KeyboardInterrupt are not Exception
        failure = map_client_error(exc)
    if failure is not None:
        raise failure  # raised outside the handler: no cause or context holds the client's text
    duration_ms = max(0, int((clock() - started) * _MS_PER_S))
    content, structured = _parse_body(result.content_json)
    data = _document(server, tool, result.is_error, content, structured)
    path = out if out is not None else default_result_path(state_dir, ulid())
    size_bytes, sha256 = _write(path, data)
    if events is not None:
        events.mcp_call(
            server=server,
            tool=tool,
            ok=not result.is_error,
            size_bytes=size_bytes,
            duration_ms=duration_ms,
            actor=actor,
        )
    source = _shape_source(content, structured)
    preview, truncated = _preview(source, content, select, preview_chars)
    return McpCallSummary(
        ok=not result.is_error,
        is_error=result.is_error,
        file=path,
        bytes=size_bytes,
        sha256=sha256,
        shape=shape_of(source),
        preview=preview,
        truncated=truncated,
    )


async def run_mcp_call(
    settings: McpSettings,
    factory: GatewayClientFactory,
    env: Mapping[str, str],
    server: str,
    tool: str,
    args: Mapping[str, object],
    *,
    state_dir: Callable[[], Path],
    out: Path | None = None,
    preview_chars: int = DEFAULT_PREVIEW_CHARS,
    select: str | None = None,
    timeout_s: float = 60.0,
    direct: bool = False,
    events: CallEvents | None = None,
    actor: str = "user",
) -> McpCallSummary:
    """The whole network command: refusals first, then the client, then the call.

    Order: `check_direct`, `require_gateway_url`, `resolve_token`, the input checks, then
    `factory(url, token)`, then `state_dir()`, then `mcp_call`. A refusal leaves the factory and
    `state_dir` uncalled. The token goes to the factory and nowhere else.
    """
    check_direct(settings, direct)
    url = require_gateway_url(settings)
    resolved = resolve_token(settings, env)
    _check_names(server, tool)
    _check_payload(args, preview_chars, timeout_s)
    client = factory(url, resolved.token)
    return await mcp_call(
        settings,
        client,
        server,
        tool,
        args,
        out,
        preview_chars,
        select,
        state_dir=state_dir(),
        events=events,
        timeout_s=timeout_s,
        actor=actor,
    )

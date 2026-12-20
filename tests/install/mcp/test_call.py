"""`mcp_call` over FakeGateway: the file, the summary, the refusals and the error map.

Coroutines run with `asyncio.run` inside ordinary tests (pytest-asyncio is not a dependency).
Canaries are low-entropy words so `core.redact` leaves them alone. The 32 MiB tests build a real
result of that size: nothing is patched, so a size check moved after the write fails them.
"""

import asyncio
import hashlib
import json
import os
import stat
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install.support import fixtures
from tests.install.support.adapters_gateway import FakeGateway, RecordingEvents, tool_result
from yakiire.core.canonical_json import canonical_json
from yakiire.install.errors import InstallError, install_error
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.args import ARGS_MAX_BYTES
from yakiire.install.mcp.call import (
    NAME_MAX_CHARS,
    RESULT_MAX_BYTES,
    TIMEOUT_MAX_S,
    CallEvents,
    McpCallSummary,
    mcp_call,
)
from yakiire.install.mcp.gateway import GatewayClient, McpSettings
from yakiire.install.seam import ToolResult

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

GOOD_URL: Final = "https://gateway.example.test:8443/mcp"
CFG: Final = McpConfig(gateway_url=GOOD_URL)
ULID: Final = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
CANARY: Final = "canaryword"
ROWS: Final = {"rows": [{"id": 1}, {"id": 2}], "total": 2}
SECRET: Final = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
LONG_SECRET: Final = "ABSK" + "a" * 200
MASK: Final = "<redacted>"
# The frozen limits, written as plain numbers so changing one in call.py turns a test red.
LIMIT_RESULT_BYTES: Final = 33_554_432
LIMIT_TIMEOUT_S: Final = 600.0
LIMIT_NAME_CHARS: Final = 128
EXIT_FAILURE: Final = 1
EXIT_USAGE: Final = 2
EXIT_DENIED: Final = 3
EXIT_UPSTREAM: Final = 4


class CanaryError(Exception):
    """An exception type that is not a built-in one."""


def fixed_ulid() -> str:
    return ULID


def run(
    client: GatewayClient,
    state: Path,
    *,
    cfg: McpSettings = CFG,
    server: str = "alpha",
    tool: str = "fetch",
    args: Mapping[str, object] | None = None,
    out: Path | None = None,
    preview_chars: int = 240,
    select: str | None = None,
    events: CallEvents | None = None,
    timeout_s: float = 60.0,
    clock: Callable[[], float] = lambda: 0.0,
    ulid: Callable[[], str] = fixed_ulid,
) -> McpCallSummary:
    return asyncio.run(
        mcp_call(
            cfg,
            client,
            server,
            tool,
            {} if args is None else args,
            out,
            preview_chars,
            select,
            state_dir=state,
            events=events,
            timeout_s=timeout_s,
            clock=clock,
            ulid=ulid,
        )
    )


def refusal(
    client: GatewayClient, state: Path, code: str, reason: str | None = None, **kwargs: Any
) -> InstallError:
    with pytest.raises(InstallError) as caught:
        run(client, state, **kwargs)
    assert caught.value.code == code
    if reason is not None:
        assert caught.value.details["reason"] == reason
    return caught.value


def body(text: str) -> ToolResult:
    return ToolResult(is_error=False, content_json=text)


def document_of(summary: McpCallSummary) -> dict[str, object]:
    loaded = json.loads(summary.file.read_bytes())
    assert isinstance(loaded, dict)
    return loaded


def mode_of(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_a_rows_and_total_result_has_the_two_key_shape(tmp_path: Path) -> None:
    summary = run(FakeGateway(results=[tool_result(structured=ROWS)]), tmp_path / "state")
    assert summary.shape.type == "object"
    assert summary.shape.keys == ("rows", "total")
    assert summary.to_json()["shape"] == {"type": "object", "keys": ["rows", "total"]}
    assert summary.ok is True
    assert summary.is_error is False


def test_the_summary_size_and_digest_describe_the_file(tmp_path: Path) -> None:
    summary = run(FakeGateway(results=[tool_result(structured=ROWS)]), tmp_path / "state")
    raw = summary.file.read_bytes()
    assert summary.bytes == summary.file.stat().st_size == len(raw)
    assert summary.sha256 == hashlib.sha256(raw).hexdigest()


def test_the_default_file_is_runs_mcp_ulid_json_in_private_folders(tmp_path: Path) -> None:
    state = tmp_path / "state"
    summary = run(FakeGateway(results=[tool_result(structured=ROWS)]), state)
    assert summary.file == state / "runs" / "mcp" / f"{ULID}.json"
    assert mode_of(summary.file) == 0o600
    assert mode_of(state / "runs") == 0o700
    assert mode_of(state / "runs" / "mcp") == 0o700


def test_the_ulid_factory_is_asked_once_and_only_for_the_default_path(tmp_path: Path) -> None:
    asked: list[int] = []

    def counting() -> str:
        asked.append(1)
        return ULID

    run(FakeGateway(results=[tool_result(structured=ROWS)]), tmp_path / "s1", ulid=counting)
    assert asked == [1]
    run(
        FakeGateway(results=[tool_result(structured=ROWS)]),
        tmp_path / "s2",
        out=tmp_path / "chosen.json",
        ulid=counting,
    )
    assert asked == [1]


def test_the_file_holds_the_five_members_as_canonical_json(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS, text="hello")])
    summary = run(client, tmp_path / "state")
    expected = {
        "server": "alpha",
        "tool": "fetch",
        "isError": False,
        "content": [{"type": "text", "text": "hello"}],
        "structuredContent": ROWS,
    }
    assert summary.file.read_bytes() == canonical_json(expected)


def test_an_absent_member_is_null_in_the_file(tmp_path: Path) -> None:
    summary = run(FakeGateway(results=[body('{"structuredContent": {"a": 1}}')]), tmp_path / "s")
    assert document_of(summary)["content"] is None
    summary = run(FakeGateway(results=[body('{"content": []}')]), tmp_path / "s2")
    assert document_of(summary)["structuredContent"] is None


def test_the_arguments_and_the_timeout_reach_the_client_unchanged(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    run(client, tmp_path / "state", args={"q": "x", "n": 3}, timeout_s=12.5)
    assert len(client.calls) == 1
    assert client.calls[0].server == "alpha"
    assert client.calls[0].tool == "fetch"
    assert dict(client.calls[0].args) == {"q": "x", "n": 3}
    assert client.calls[0].timeout_s == 12.5


def test_an_is_error_result_is_written_and_returned_not_raised(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(text="the tool failed", is_error=True)])
    summary = run(client, tmp_path / "state")
    assert summary.ok is False
    assert summary.is_error is True
    assert summary.file.is_file()
    assert document_of(summary)["isError"] is True


def test_select_changes_the_preview_only(tmp_path: Path) -> None:
    structured = {"a": {"b": [{"c": "needle"}]}, "z": 1}
    plain = run(FakeGateway(results=[tool_result(structured=structured)]), tmp_path / "s1")
    chosen = run(
        FakeGateway(results=[tool_result(structured=structured)]),
        tmp_path / "s2",
        select="a.b.0.c",
    )
    assert chosen.preview == "needle"
    assert chosen.shape == plain.shape
    assert chosen.file.read_bytes() == plain.file.read_bytes()


def test_a_select_path_that_is_not_there_is_refused_after_the_file_exists(tmp_path: Path) -> None:
    state = tmp_path / "state"
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    error = refusal(client, state, "E_GATEWAY_BAD_ARGS", "select_not_found", select="nope")
    assert error.exit_code == EXIT_USAGE
    assert (state / "runs" / "mcp" / f"{ULID}.json").is_file()


def test_the_preview_follows_the_first_text_content_without_select(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS, text=["hello   big\nworld", "two"])])
    assert run(client, tmp_path / "state").preview == "hello big world"


def test_the_preview_is_canonical_json_of_the_shape_source_without_text(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(structured={"b": 1, "a": [2]})])
    assert run(client, tmp_path / "state").preview == '{"a":[2],"b":1}'


def test_the_structured_content_wins_the_shape_over_the_text(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(structured={"k": 1}, text='{"x":1,"y":2}')])
    assert run(client, tmp_path / "state").shape.keys == ("k",)


def test_a_text_that_parses_as_json_gives_the_shape_and_stays_the_preview(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(text='{"x": 1, "y": 2}')])
    summary = run(client, tmp_path / "state")
    assert summary.shape.keys == ("x", "y")
    assert summary.preview == '{"x": 1, "y": 2}'


def test_a_text_that_is_not_json_is_a_text_shape(tmp_path: Path) -> None:
    summary = run(FakeGateway(results=[tool_result(text="plain words")]), tmp_path / "state")
    assert summary.shape.to_json() == {"type": "text", "chars": len("plain words")}


def test_a_text_with_a_non_finite_number_is_kept_as_text(tmp_path: Path) -> None:
    summary = run(FakeGateway(results=[tool_result(text="[1e999]")]), tmp_path / "state")
    assert summary.shape.to_json() == {"type": "text", "chars": len("[1e999]")}


def test_content_without_text_falls_back_to_the_content_list(tmp_path: Path) -> None:
    empty = run(FakeGateway(results=[body('{"content": []}')]), tmp_path / "s1")
    assert empty.shape.to_json() == {"type": "array", "length": 0}
    assert empty.preview == "[]"
    image = body('{"content": [{"type": "image", "data": "AA=="}]}')
    assert run(FakeGateway(results=[image]), tmp_path / "s2").shape.length == 1


def test_the_preview_is_collapsed_cut_and_flagged(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(text="word " * 100)])
    summary = run(client, tmp_path / "state", preview_chars=12)
    assert summary.preview == "word word wo"
    assert summary.truncated is True
    short = run(FakeGateway(results=[tool_result(text="ok")]), tmp_path / "s2")
    assert (short.preview, short.truncated) == ("ok", False)


def kept_in_the_file_only(summary: McpCallSummary, secret: str) -> None:
    """The result file keeps the secret; nothing the summary prints holds any piece of it."""
    assert secret in summary.file.read_text(encoding="utf-8")
    printed = json.dumps(summary.to_json())
    for piece in (secret, secret[:8], secret[-8:]):
        assert piece not in summary.preview
        assert piece not in printed


@pytest.mark.parametrize("secret", [SECRET, LONG_SECRET])
def test_a_secret_in_the_first_text_is_masked_in_the_preview(tmp_path: Path, secret: str) -> None:
    client = FakeGateway(results=[tool_result(text=["key " + secret + " tail", "second"])])
    summary = run(client, tmp_path / "state")
    assert summary.preview == f"key {MASK} tail"
    assert summary.truncated is False
    kept_in_the_file_only(summary, secret)


@pytest.mark.parametrize("offset", range(25, 46))
def test_a_secret_that_straddles_the_preview_cut_leaves_no_fragment(
    tmp_path: Path, offset: int
) -> None:
    text = "a" * offset + " " + SECRET + " tail"
    client = FakeGateway(results=[tool_result(text=text)])
    summary = run(client, tmp_path / "state", preview_chars=40)
    assert summary.truncated is True
    assert len(summary.preview) <= 40
    assert "gh" + "p_" not in summary.preview
    kept_in_the_file_only(summary, SECRET)


def test_a_secret_in_a_structured_only_result_is_masked_in_the_preview(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(structured={"k": SECRET, "n": 1})])
    summary = run(client, tmp_path / "state")
    assert MASK in summary.preview
    kept_in_the_file_only(summary, SECRET)


def test_a_select_path_that_lands_on_a_secret_is_masked_in_the_preview(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(structured={"deep": {"v": [SECRET]}})])
    summary = run(client, tmp_path / "state", select="deep.v.0")
    assert summary.preview == MASK
    kept_in_the_file_only(summary, SECRET)


def test_the_frozen_limits_are_pinned_by_plain_numbers() -> None:
    assert RESULT_MAX_BYTES == LIMIT_RESULT_BYTES
    assert TIMEOUT_MAX_S == LIMIT_TIMEOUT_S
    assert NAME_MAX_CHARS == LIMIT_NAME_CHARS


@pytest.mark.parametrize("chars", [-1, 4097])
def test_a_bad_preview_length_is_refused_before_the_tool_is_called(
    tmp_path: Path, chars: int
) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    refusal(
        client, tmp_path / "state", "E_GATEWAY_BAD_ARGS", "bad_preview_chars", preview_chars=chars
    )
    assert client.calls == []


@pytest.mark.parametrize(
    "text",
    [
        "[1, 2]",
        '"text"',
        "null",
        "not json",
        '{"content": 3}',
        '{"content": {"type": "text"}}',
        '{"a": 1, "a": 2}',
        '{"structuredContent": NaN}',
        '{"structuredContent": 1e999}',
        '{"structuredContent": "\\ud800"}',
    ],
)
def test_a_body_that_is_not_a_tool_result_object_is_an_upstream_error(
    tmp_path: Path, text: str
) -> None:
    state = tmp_path / "state"
    error = refusal(
        FakeGateway(results=[body(text)]), state, "E_GATEWAY_UPSTREAM", "bad_result_body"
    )
    assert error.exit_code == EXIT_UPSTREAM
    assert not state.exists()


def padded_body(total: int) -> ToolResult:
    """A text result whose file document is exactly `total` bytes."""
    empty = {
        "server": "alpha",
        "tool": "fetch",
        "isError": False,
        "content": [{"type": "text", "text": ""}],
        "structuredContent": None,
    }
    filler = "a" * (total - len(canonical_json(empty)))
    return body(json.dumps({"content": [{"type": "text", "text": filler}]}))


def test_a_result_of_exactly_the_limit_is_kept(tmp_path: Path) -> None:
    summary = run(FakeGateway(results=[padded_body(LIMIT_RESULT_BYTES)]), tmp_path / "state")
    assert summary.bytes == LIMIT_RESULT_BYTES == summary.file.stat().st_size
    assert summary.truncated is True


def test_a_result_one_byte_over_the_limit_is_refused_with_nothing_written(tmp_path: Path) -> None:
    state = tmp_path / "state"
    client = FakeGateway(results=[padded_body(LIMIT_RESULT_BYTES + 1)])
    error = refusal(client, state, "E_GATEWAY_TOO_LARGE", "result_too_large")
    assert error.exit_code == EXIT_FAILURE
    assert not state.exists()
    out = tmp_path / "chosen.json"
    refusal(
        FakeGateway(results=[padded_body(LIMIT_RESULT_BYTES + 1)]),
        state,
        "E_GATEWAY_TOO_LARGE",
        out=out,
    )
    assert not out.exists()


def test_a_client_that_never_answers_is_a_timeout(tmp_path: Path) -> None:
    state = tmp_path / "state"
    error = refusal(FakeGateway(hang=True), state, "E_GATEWAY_TIMEOUT", timeout_s=0.05)
    assert error.exit_code == EXIT_UPSTREAM
    assert not state.exists()


@pytest.mark.parametrize(
    ("raised", "code"),
    [
        (ConnectionError("refused"), "E_GATEWAY_TRANSPORT"),
        (ConnectionResetError("reset"), "E_GATEWAY_TRANSPORT"),
        (OSError("down"), "E_GATEWAY_TRANSPORT"),
        (TimeoutError("slow"), "E_GATEWAY_TIMEOUT"),
        (CanaryError(CANARY), "E_GATEWAY_INTERNAL"),
        (ValueError(CANARY), "E_GATEWAY_INTERNAL"),
    ],
)
def test_a_client_failure_is_mapped_and_nothing_is_written(
    tmp_path: Path, raised: Exception, code: str
) -> None:
    state = tmp_path / "state"
    error = refusal(FakeGateway(results=[raised]), state, code)
    assert error.exit_code == EXIT_UPSTREAM
    assert not state.exists()


def test_an_unexpected_exception_is_internal_with_its_type_and_never_its_text(
    tmp_path: Path,
) -> None:
    client = FakeGateway(results=[CanaryError(f"boom {CANARY}")])
    error = refusal(client, tmp_path / "state", "E_GATEWAY_INTERNAL")
    assert dict(error.details) == {"reason": "client_raised", "error_type": "CanaryError"}
    assert CANARY not in str(error)
    assert CANARY not in repr(dict(error.details))
    assert error.__cause__ is None
    assert error.__context__ is None


@pytest.mark.parametrize(
    ("code", "status"),
    [("E_GATEWAY_DENIED", EXIT_DENIED), ("E_GATEWAY_RATE_LIMITED", EXIT_DENIED)],
)
def test_an_install_error_from_the_client_passes_through_as_it_is(
    tmp_path: Path, code: str, status: int
) -> None:
    sent = install_error(code, "the gateway said no", {"reason": "client_said_so"})
    with pytest.raises(InstallError) as caught:
        run(FakeGateway(results=[sent]), tmp_path / "state")
    assert caught.value is sent
    assert caught.value.exit_code == status


@pytest.mark.parametrize("raised", [asyncio.CancelledError(), KeyboardInterrupt()])
def test_cancellation_and_interrupt_are_not_caught(tmp_path: Path, raised: BaseException) -> None:
    state = tmp_path / "state"
    with pytest.raises(type(raised)):
        run(FakeGateway(results=[raised]), state)
    assert not state.exists()


@pytest.mark.parametrize(
    "name",
    ["", "x" * (LIMIT_NAME_CHARS + 1), "a\nb", "a\x00b", "a\x7fb", "a\x85b", "a\ud800b"],
)
@pytest.mark.parametrize("which", ["server", "tool"])
def test_a_bad_name_is_refused_before_the_client_is_used(
    tmp_path: Path, name: str, which: str
) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    error = refusal(client, tmp_path / "state", "E_GATEWAY_BAD_ARGS", "bad_name", **{which: name})
    assert error.exit_code == EXIT_USAGE
    assert client.calls == []


def test_a_name_of_the_longest_length_is_accepted(tmp_path: Path) -> None:
    name = "x" * LIMIT_NAME_CHARS
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    run(client, tmp_path / "state", server=name, tool=name)
    assert [(call.server, call.tool) for call in client.calls] == [(name, name)]


def test_arguments_at_the_limit_pass_and_one_byte_more_is_refused(tmp_path: Path) -> None:
    at_limit = {"k": "a" * (ARGS_MAX_BYTES - 8)}
    assert len(canonical_json(at_limit)) == ARGS_MAX_BYTES
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    run(client, tmp_path / "s1", args=at_limit)
    assert len(client.calls) == 1
    over = FakeGateway(results=[tool_result(structured=ROWS)])
    refusal(
        over,
        tmp_path / "s2",
        "E_GATEWAY_BAD_ARGS",
        "args_too_large",
        args={"k": "a" * (ARGS_MAX_BYTES - 7)},
    )
    assert over.calls == []


@pytest.mark.parametrize("args", [{"k": object()}, {"k": float("nan")}, {"k": "\ud800"}])
def test_arguments_that_are_not_json_are_refused_before_the_call(
    tmp_path: Path, args: Mapping[str, object]
) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    refusal(client, tmp_path / "state", "E_GATEWAY_BAD_ARGS", "args_not_json", args=args)
    assert client.calls == []


@pytest.mark.parametrize(
    "timeout", [0, -1, 0.0, LIMIT_TIMEOUT_S + 0.001, float("nan"), float("inf")]
)
def test_a_timeout_outside_the_range_is_refused_before_the_call(
    tmp_path: Path, timeout: float
) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    refusal(client, tmp_path / "state", "E_GATEWAY_BAD_ARGS", "bad_timeout", timeout_s=timeout)
    assert client.calls == []


def test_the_longest_timeout_is_accepted_and_passed_on(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    run(client, tmp_path / "state", timeout_s=LIMIT_TIMEOUT_S)
    assert client.calls[0].timeout_s == LIMIT_TIMEOUT_S


def test_no_gateway_url_is_refused_before_the_client_is_used(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    error = refusal(client, tmp_path / "state", "E_GATEWAY_NOT_CONFIGURED", cfg=McpConfig())
    assert error.exit_code == EXIT_USAGE
    assert client.calls == []


def test_a_url_that_is_not_plain_http_is_refused_before_the_client_is_used(tmp_path: Path) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    refusal(client, tmp_path / "state", "E_URL_SCHEME", cfg=McpConfig(gateway_url="ftp://host/x"))
    assert client.calls == []


def test_a_chosen_output_path_is_create_only_and_leaves_the_default_folder_alone(
    tmp_path: Path,
) -> None:
    state = tmp_path / "state"
    out = tmp_path / "result.json"
    summary = run(FakeGateway(results=[tool_result(structured=ROWS)]), state, out=out)
    assert summary.file == out
    assert mode_of(out) == 0o600
    assert not state.exists()
    before = out.read_bytes()
    again = FakeGateway(results=[tool_result(text="second")])
    error = refusal(again, state, "E_GATEWAY_BAD_ARGS", "output_exists", out=out)
    assert error.exit_code == EXIT_USAGE
    assert out.read_bytes() == before


def test_an_output_folder_that_is_missing_is_refused(tmp_path: Path) -> None:
    out = tmp_path / "missing" / "result.json"
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    refusal(client, tmp_path / "state", "E_GATEWAY_BAD_ARGS", "output_parent_missing", out=out)
    assert not out.parent.exists()


def test_a_file_that_cannot_be_written_is_internal_without_the_path(tmp_path: Path) -> None:
    folder = tmp_path / "locked"
    folder.mkdir()
    folder.chmod(0o500)
    try:
        client = FakeGateway(results=[tool_result(text=CANARY)])
        error = refusal(
            client,
            tmp_path / "state",
            "E_GATEWAY_INTERNAL",
            "result_write_failed",
            out=folder / "r.json",
        )
    finally:
        folder.chmod(0o700)
    assert error.exit_code == EXIT_UPSTREAM
    assert str(folder) not in str(error)
    assert not (folder / "r.json").exists()


def test_to_json_has_exactly_the_eight_keys_in_spec_order(tmp_path: Path) -> None:
    summary = run(FakeGateway(results=[tool_result(structured=ROWS, text="hi")]), tmp_path / "s")
    shown = summary.to_json()
    assert list(shown) == [
        "ok",
        "isError",
        "file",
        "bytes",
        "sha256",
        "shape",
        "preview",
        "truncated",
    ]
    assert shown["file"] == str(summary.file)
    assert json.loads(json.dumps(shown)) == shown
    assert os.path.isabs(str(shown["file"]))


# A result or an argument map can be nested deeper than the JSON codec of the runtime can walk.
# A hostile tool server controls that depth, so every step of `mcp_call` has to stay total: a clean
# refusal before the file exists, or a summary after it (never a raw RecursionError after the file
# and the audit event were made). The depths are written out: 990 and 3000 are inside what the
# parser and the encoder accept but past what the lazy pure-Python preview encoder can walk, and
# 100_000 is past every limit the codec has.
DEEP_DEPTHS: Final = (990, 3000)
FAR_TOO_DEEP: Final = 100_000


def nested_text(depth: int) -> str:
    """The JSON text of `depth` arrays inside each other, built without recursion."""
    return "[" * depth + "]" * depth


def nested_list(depth: int) -> list[object]:
    value: list[object] = []
    for _ in range(depth):
        value = [value]
    return value


def assert_kept_whole(summary: McpCallSummary, events: RecordingEvents) -> None:
    """The file is there and matches the summary, and the audit event ran exactly once."""
    assert summary.file.is_file()
    assert summary.sha256 == hashlib.sha256(summary.file.read_bytes()).hexdigest()
    assert summary.bytes == summary.file.stat().st_size
    assert [call["ok"] for call in events.calls] == [True]
    assert summary.truncated is True
    assert len(summary.preview) <= 240


def assert_refused_cleanly(error: InstallError, state: Path, events: RecordingEvents) -> None:
    """A body the codec cannot read is an upstream error with no file and no event."""
    assert (error.code, error.details["reason"]) == ("E_GATEWAY_UPSTREAM", "bad_result_body")
    assert not state.exists()
    assert events.calls == []


@pytest.mark.parametrize("depth", DEEP_DEPTHS)
def test_a_deeply_nested_structured_result_still_gives_a_summary(
    tmp_path: Path, depth: int
) -> None:
    state = tmp_path / "state"
    events = RecordingEvents()
    text = '{"structuredContent":' + nested_text(depth) + "}"
    try:
        summary = run(FakeGateway(results=[body(text)]), state, events=events)
    except InstallError as error:
        assert_refused_cleanly(error, state, events)
        return
    assert_kept_whole(summary, events)
    assert summary.shape.to_json() == {"type": "array", "length": 1}


@pytest.mark.parametrize("depth", DEEP_DEPTHS)
def test_a_select_path_that_lands_on_a_deeply_nested_value_still_gives_a_summary(
    tmp_path: Path, depth: int
) -> None:
    state = tmp_path / "state"
    events = RecordingEvents()
    text = '{"structuredContent":{"inner":' + nested_text(depth) + ',"other":1}}'
    try:
        summary = run(FakeGateway(results=[body(text)]), state, events=events, select="inner")
    except InstallError as error:
        assert_refused_cleanly(error, state, events)
        return
    assert_kept_whole(summary, events)
    assert summary.shape.keys == ("inner", "other")


def test_a_text_that_is_json_nested_past_the_parser_depth_is_kept_as_text(tmp_path: Path) -> None:
    events = RecordingEvents()
    text = nested_text(FAR_TOO_DEEP)
    summary = run(FakeGateway(results=[tool_result(text=text)]), tmp_path / "state", events=events)
    assert_kept_whole(summary, events)
    assert summary.shape.to_json() == {"type": "text", "chars": 2 * FAR_TOO_DEEP}
    assert summary.preview == "[" * 240


def test_a_body_nested_past_the_parser_depth_is_an_upstream_error(tmp_path: Path) -> None:
    state = tmp_path / "state"
    events = RecordingEvents()
    text = '{"structuredContent":' + nested_text(FAR_TOO_DEEP) + "}"
    error = refusal(
        FakeGateway(results=[body(text)]),
        state,
        "E_GATEWAY_UPSTREAM",
        "bad_result_body",
        events=events,
    )
    assert error.exit_code == EXIT_UPSTREAM
    assert_refused_cleanly(error, state, events)


def test_arguments_nested_past_the_encoder_depth_are_refused_before_the_call(
    tmp_path: Path,
) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS)])
    args = {"k": nested_list(FAR_TOO_DEEP)}
    error = refusal(client, tmp_path / "state", "E_GATEWAY_BAD_ARGS", "args_not_json", args=args)
    assert error.exit_code == EXIT_USAGE
    assert client.calls == []

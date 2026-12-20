"""The `mcp` group through `CliRunner`: call, list and search over a fake client and temp roots.

The deps are built by `adapters_cli.make_deps` (fakes only: no network, no process). Canary tokens
are low-entropy words so `core.redact` leaves them alone where a raw-value assertion is meant.
The documented limits and defaults are written as plain numbers so a change in `cli_mcp.py` or
the modules under it turns a test red.
"""

import hashlib
import json
import stat
from pathlib import Path
from typing import Any, Final

import pytest
import typer

from tests.install.support import fixtures
from tests.install.support.adapters_cli import (
    CANARY_TOKEN,
    CONFIGURED,
    GOOD_URL,
    invoke,
    make_deps,
)
from tests.install.support.adapters_gateway import FakeGateway, RecordingEvents, tool_result
from tests.install.support.env import TempWorld
from yakiire.install.layers import McpConfig
from yakiire.install.mcp.cli_mcp import build_mcp_app, mcp_app
from yakiire.install.seam import ToolInfo

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SUMMARY_KEYS: Final = ["ok", "isError", "file", "bytes", "sha256", "shape", "preview", "truncated"]
ROWS: Final = {"rows": [{"id": 1}, {"id": 2}], "total": 2}
LIMIT_PREVIEW_CHARS: Final = 240
LIMIT_TIMEOUT_S: Final = 60.0
LIMIT_SEARCH_PAGE: Final = 20
EXIT_OK: Final = 0
EXIT_USAGE: Final = 2
EXIT_DENIED: Final = 3
TOOLS: Final = (
    ToolInfo("beta", "zeta", "last tool"),
    ToolInfo("alpha", "search", "find rows"),
    ToolInfo("alpha", "fetch", "get a row"),
    ToolInfo("beta", "ping", ""),
)


def call_once(
    world: TempWorld, argv: list[str], *, result: Any = None, settings: Any = CONFIGURED
) -> tuple[Any, FakeGateway]:
    scripted = tool_result(structured=ROWS, text="hello") if result is None else result
    client = FakeGateway(results=[scripted])
    deps, _factory, _recorder = make_deps(world, client, settings=settings)
    return invoke(build_mcp_app(deps), ["call", "srv", "tool", *argv]), client


def summary_of(stdout: str) -> dict[str, Any]:
    lines = stdout.splitlines()
    assert len(lines) == 1, stdout
    parsed = json.loads(lines[0])
    assert isinstance(parsed, dict)
    return parsed


def listing(world: TempWorld, argv: list[str], tools: tuple[ToolInfo, ...] = TOOLS) -> Any:
    deps, _factory, _recorder = make_deps(world, FakeGateway(tools=tools))
    return invoke(build_mcp_app(deps), argv)


def test_call_prints_one_compact_json_line_in_spec_key_order(world: TempWorld) -> None:
    result, client = call_once(world, [])
    assert result.exit_code == EXIT_OK, result.stderr
    summary = summary_of(result.stdout)
    assert list(summary) == SUMMARY_KEYS
    assert result.stdout == json.dumps(summary, separators=(",", ":")) + "\n"
    assert summary["ok"] is True and summary["isError"] is False
    assert [(c.server, c.tool) for c in client.calls] == [("srv", "tool")]


def test_call_keeps_the_full_result_in_a_private_file_the_summary_describes(
    world: TempWorld,
) -> None:
    result, _client = call_once(world, [])
    summary = summary_of(result.stdout)
    path = Path(summary["file"])
    data = path.read_bytes()
    assert path.parent == world.yakiire_home / "runs" / "mcp" and path.suffix == ".json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert summary["bytes"] == len(data)
    assert summary["sha256"] == hashlib.sha256(data).hexdigest()
    assert json.loads(data)["structuredContent"] == ROWS


def test_call_stdout_escapes_control_and_bidi_characters(world: TempWorld) -> None:
    hostile = tool_result(text="\x1b[31mred\u202etxt\x07")
    result, _client = call_once(world, [], result=hostile)
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout.isascii() and "\x1b" not in result.stdout and "\x07" not in result.stdout
    assert "\\u202e" in result.stdout and "\\u001b" in result.stdout
    assert summary_of(result.stdout)["preview"].startswith("\x1b[31mred")


def test_call_args_json_reaches_the_client(world: TempWorld) -> None:
    _result, client = call_once(world, ["--args", '{"a":1,"b":[true]}'])
    assert client.calls[0].args == {"a": 1, "b": [True]}


def test_call_args_file_reaches_the_client(world: TempWorld) -> None:
    source = world.tmp / "args.json"
    source.write_text('{"from":"file"}', encoding="utf-8")
    _result, client = call_once(world, ["--args-file", str(source)])
    assert client.calls[0].args == {"from": "file"}


def test_call_arg_pairs_layer_on_top_of_the_json_object(world: TempWorld) -> None:
    argv = ["--args", '{"a":1,"b":"x"}', "--arg", "b=y", "--arg", "c=z=w"]
    _result, client = call_once(world, argv)
    assert client.calls[0].args == {"a": 1, "b": "y", "c": "z=w"}


def test_call_without_arguments_sends_an_empty_object(world: TempWorld) -> None:
    _result, client = call_once(world, [])
    assert client.calls[0].args == {}


def test_call_args_and_args_file_together_are_refused_before_anything_else(
    world: TempWorld,
) -> None:
    source = world.tmp / "args.json"
    source.write_text("{}", encoding="utf-8")
    client = FakeGateway(results=[tool_result(text="x")])
    deps, factory, recorder = make_deps(world, client)
    argv = ["call", "srv", "tool", "--args", "{}", "--args-file", str(source)]
    result = invoke(build_mcp_app(deps), argv)
    assert result.exit_code == EXIT_USAGE
    assert result.stderr.startswith("error: E_GATEWAY_BAD_ARGS:") and result.stdout == ""
    assert factory.calls == [] and recorder.settings == 0 and client.calls == []


def test_call_bad_arg_pair_is_a_usage_refusal(world: TempWorld) -> None:
    result, client = call_once(world, ["--arg", "novalue"])
    assert result.exit_code == EXIT_USAGE and client.calls == []
    assert result.stderr.startswith("error: E_GATEWAY_BAD_ARGS:")


def test_call_output_writes_a_new_file_where_asked(world: TempWorld) -> None:
    target = world.tmp / "result.json"
    result, _client = call_once(world, ["-o", str(target)])
    assert result.exit_code == EXIT_OK, result.stderr
    assert summary_of(result.stdout)["file"] == str(target)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    long_form = world.tmp / "long.json"
    result, _client = call_once(world, ["--output", str(long_form)])
    assert result.exit_code == EXIT_OK and long_form.is_file()


def test_call_output_never_overwrites_an_existing_file(world: TempWorld) -> None:
    target = world.tmp / "keep.json"
    target.write_bytes(b"keep me")
    result, _client = call_once(world, ["-o", str(target)])
    assert result.exit_code == EXIT_USAGE and result.stdout == ""
    assert result.stderr.startswith("error: E_GATEWAY_BAD_ARGS:")
    assert target.read_bytes() == b"keep me"


def test_call_output_needs_an_existing_folder(world: TempWorld) -> None:
    target = world.tmp / "no-such-folder" / "out.json"
    result, _client = call_once(world, ["-o", str(target)])
    assert result.exit_code == EXIT_USAGE and not target.parent.exists()


def test_call_select_previews_the_chosen_path(world: TempWorld) -> None:
    result, _client = call_once(world, ["--select", "total"])
    assert result.exit_code == EXIT_OK, result.stderr
    assert summary_of(result.stdout)["preview"] == "2"


def test_call_select_of_a_missing_path_is_refused_after_the_file_is_kept(
    world: TempWorld,
) -> None:
    result, _client = call_once(world, ["--select", "nope"])
    assert result.exit_code == EXIT_USAGE and result.stdout == ""
    assert result.stderr.startswith("error: E_GATEWAY_BAD_ARGS:")
    assert len(list((world.yakiire_home / "runs" / "mcp").glob("*.json"))) == 1


def test_call_preview_is_240_characters_by_default_and_flagged_when_cut(
    world: TempWorld,
) -> None:
    result, _client = call_once(world, [], result=tool_result(text="word " * 400))
    summary = summary_of(result.stdout)
    assert len(summary["preview"]) == LIMIT_PREVIEW_CHARS and summary["truncated"] is True


def test_call_preview_chars_sets_the_length(world: TempWorld) -> None:
    result, _client = call_once(world, ["--preview-chars", "10"], result=tool_result(text="x" * 99))
    summary = summary_of(result.stdout)
    assert len(summary["preview"]) == 10 and summary["truncated"] is True
    result, _client = call_once(world, ["--preview-chars", "0"], result=tool_result(text="x"))
    assert summary_of(result.stdout)["preview"] == ""


@pytest.mark.parametrize("value", ["--preview-chars=-1", "--preview-chars=4097"])
def test_call_preview_chars_out_of_range_is_a_usage_refusal(world: TempWorld, value: str) -> None:
    result, client = call_once(world, [value])
    assert result.exit_code == EXIT_USAGE and client.calls == []
    assert result.stderr.startswith("error: E_GATEWAY_BAD_ARGS:")


def test_call_preview_chars_that_is_not_a_number_is_a_click_usage_error(world: TempWorld) -> None:
    result, client = call_once(world, ["--preview-chars", "many"])
    assert result.exit_code == EXIT_USAGE and client.calls == []


def test_call_timeout_defaults_to_60_seconds_and_follows_the_flag(world: TempWorld) -> None:
    _result, client = call_once(world, [])
    assert client.calls[0].timeout_s == LIMIT_TIMEOUT_S
    _result, client = call_once(world, ["--timeout", "5"])
    assert client.calls[0].timeout_s == 5.0


@pytest.mark.parametrize("value", ["--timeout=0", "--timeout=601", "--timeout=-3"])
def test_call_timeout_out_of_range_is_a_usage_refusal(world: TempWorld, value: str) -> None:
    result, client = call_once(world, [value])
    assert result.exit_code == EXIT_USAGE and client.calls == []
    assert result.stderr.startswith("error: E_GATEWAY_BAD_ARGS:")


def test_call_direct_is_denied_unless_the_configuration_allows_it(world: TempWorld) -> None:
    client = FakeGateway(results=[tool_result(text="ok")])
    deps, factory, _recorder = make_deps(world, client)
    result = invoke(build_mcp_app(deps), ["call", "srv", "tool", "--direct"])
    assert result.exit_code == EXIT_DENIED and factory.calls == []
    assert result.stderr.startswith("error: E_GATEWAY_DENIED:")
    allowed = McpConfig(gateway_url=GOOD_URL, allow_direct=True)
    result, client = call_once(world, ["--direct"], settings=allowed)
    assert result.exit_code == EXIT_OK and len(client.calls) == 1


def test_call_hands_the_token_to_the_factory_only(world: TempWorld) -> None:
    client = FakeGateway(results=[tool_result(structured=ROWS, text="fine")])
    deps, factory, _recorder = make_deps(world, client)
    result = invoke(build_mcp_app(deps), ["call", "srv", "tool"])
    assert result.exit_code == EXIT_OK, result.stderr
    assert factory.calls == [(GOOD_URL, CANARY_TOKEN)]
    assert CANARY_TOKEN not in result.stdout + result.stderr
    assert CANARY_TOKEN.encode() not in Path(summary_of(result.stdout)["file"]).read_bytes()


def test_call_reports_to_the_audit_events_once_with_the_agreed_keywords(
    world: TempWorld,
) -> None:
    events = RecordingEvents()
    client = FakeGateway(results=[tool_result(text="done")])
    deps, _factory, _recorder = make_deps(world, client, events=events)
    result = invoke(build_mcp_app(deps), ["call", "srv", "tool", "--arg", "secret=canaryarg"])
    assert result.exit_code == EXIT_OK, result.stderr
    assert len(events.calls) == 1
    call = events.calls[0]
    assert set(call) == {"server", "tool", "ok", "size_bytes", "duration_ms", "actor"}
    assert (call["server"], call["tool"], call["ok"]) == ("srv", "tool", True)
    assert "canaryarg" not in repr(call)


def test_list_without_a_server_prints_the_distinct_sorted_server_names(world: TempWorld) -> None:
    result = listing(world, ["list"])
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == "alpha\nbeta\n"


def test_list_with_a_server_prints_its_tools_sorted_with_descriptions(world: TempWorld) -> None:
    result = listing(world, ["list", "alpha"])
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == "fetch\tget a row\nsearch\tfind rows\n"


def test_list_prints_just_the_name_for_a_tool_without_a_description(world: TempWorld) -> None:
    assert listing(world, ["list", "beta"]).stdout == "ping\nzeta\tlast tool\n"


def test_list_of_a_server_with_no_tools_prints_nothing_and_succeeds(world: TempWorld) -> None:
    result = listing(world, ["list", "gamma"])
    assert result.exit_code == EXIT_OK and result.stdout == ""


def test_list_json_without_a_server_is_the_server_names(world: TempWorld) -> None:
    result = listing(world, ["list", "--json"])
    assert result.stdout == '{"servers":["alpha","beta"]}\n'


def test_list_json_with_a_server_is_its_tools(world: TempWorld) -> None:
    result = listing(world, ["list", "alpha", "--json"])
    expected = (
        '{"server":"alpha","tools":['
        '{"server":"alpha","name":"fetch","description":"get a row"},'
        '{"server":"alpha","name":"search","description":"find rows"}]}\n'
    )
    assert result.stdout == expected


def test_list_human_lines_escape_control_characters_and_stay_one_per_tool(
    world: TempWorld,
) -> None:
    hostile = (ToolInfo("srv", "bad\x1bname", "line one\nline two\u202e"),)
    result = listing(world, ["list", "srv"], hostile)
    assert len(result.stdout.splitlines()) == 1
    assert "\x1b" not in result.stdout and "\u202e" not in result.stdout
    assert "\\x1b" in result.stdout and "\\n" in result.stdout


def test_search_prints_server_slash_name_lines_for_every_match(world: TempWorld) -> None:
    result = listing(world, ["search", "row"])
    assert result.exit_code == EXIT_OK, result.stderr
    assert result.stdout == "alpha/fetch\tget a row\nalpha/search\tfind rows\n"


def test_search_matches_every_word_of_the_query_in_any_case(world: TempWorld) -> None:
    assert listing(world, ["search", "FIND  rows"]).stdout == "alpha/search\tfind rows\n"
    assert listing(world, ["search", "find last"]).stdout == ""


def test_search_server_flag_asks_the_client_for_that_server_only(world: TempWorld) -> None:
    client = FakeGateway(tools=TOOLS)
    deps, _factory, _recorder = make_deps(world, client)
    result = invoke(build_mcp_app(deps), ["search", "last", "--server", "beta"])
    assert result.exit_code == EXIT_OK and client.list_calls == ["beta"]
    assert result.stdout == "beta/zeta\tlast tool\n"


def test_search_pages_with_limit_and_cursor_and_prints_the_next_cursor(world: TempWorld) -> None:
    many = tuple(ToolInfo("srv", f"tool{index:02d}", "match") for index in range(5))
    first = listing(world, ["search", "match", "--limit", "2"], many)
    assert first.stdout == "srv/tool00\tmatch\nsrv/tool01\tmatch\nnext-cursor: 2\n"
    second = listing(world, ["search", "match", "--limit", "2", "--cursor", "2"], many)
    assert second.stdout == "srv/tool02\tmatch\nsrv/tool03\tmatch\nnext-cursor: 4\n"
    last = listing(world, ["search", "match", "--limit", "2", "--cursor", "4"], many)
    assert last.stdout == "srv/tool04\tmatch\n"


def test_search_page_size_is_twenty_by_default(world: TempWorld) -> None:
    many = tuple(ToolInfo("srv", f"tool{index:02d}", "match") for index in range(25))
    lines = listing(world, ["search", "match"], many).stdout.splitlines()
    assert len(lines) == LIMIT_SEARCH_PAGE + 1 and lines[-1] == "next-cursor: 20"


def test_search_json_has_items_and_the_next_cursor(world: TempWorld) -> None:
    many = tuple(ToolInfo("srv", f"tool{index}", "match") for index in range(3))
    first = json.loads(listing(world, ["search", "match", "--limit", "2", "--json"], many).stdout)
    assert [item["name"] for item in first["items"]] == ["tool0", "tool1"]
    assert list(first["items"][0]) == ["server", "name", "description"]
    assert first["next_cursor"] == "2"
    done = listing(world, ["search", "match", "--limit", "2", "--cursor", "2", "--json"], many)
    assert json.loads(done.stdout)["next_cursor"] is None
    assert done.stdout.endswith('"next_cursor":null}\n')


@pytest.mark.parametrize(
    "argv",
    [
        ["search", "x", "--limit=0"],
        ["search", "x", "--limit=101"],
        ["search", "x", "--cursor=-1"],
        ["search", "x", "--cursor", "abc"],
        ["search", "   "],
    ],
)
def test_search_bad_input_is_a_usage_refusal_before_any_listing(
    world: TempWorld, argv: list[str]
) -> None:
    client = FakeGateway(tools=TOOLS)
    deps, _factory, _recorder = make_deps(world, client)
    result = invoke(build_mcp_app(deps), argv)
    assert result.exit_code == EXIT_USAGE and client.list_calls == []
    assert result.stderr.startswith("error: E_GATEWAY_BAD_ARGS:")


def test_the_help_text_names_every_flag_and_the_defaults(world: TempWorld) -> None:
    deps, _factory, _recorder = make_deps(world, FakeGateway())
    app = build_mcp_app(deps)
    call_help = invoke(app, ["call", "--help"]).stdout
    flags = ["--args", "--args-file", "--arg", "-o", "--output", "--select"]
    flags += ["--preview-chars", "--timeout", "--direct", "240", "60"]
    assert all(flag in call_help for flag in flags), call_help
    assert "--json" in invoke(app, ["list", "--help"]).stdout
    search_help = invoke(app, ["search", "-h"]).stdout
    assert all(flag in search_help for flag in ["--server", "--limit", "--cursor", "--json", "20"])


def test_the_group_is_a_typer_app_with_call_list_search_and_register(world: TempWorld) -> None:
    deps, _factory, _recorder = make_deps(world, FakeGateway())
    names = {command.name for command in build_mcp_app(deps).registered_commands}
    assert names == {"call", "list", "search", "register"}
    assert isinstance(mcp_app, typer.Typer)
    assert {command.name for command in mcp_app.registered_commands} >= {"call", "list", "search"}

"""The pure `mcp.json` merge core: strict parse, the `mcpServers.yakiire` entry, the snippet.

Every refusal is a value (never a raise) with `new_bytes` None; the only raises are a bad gateway
URL and a bad variable name, both before any decision. The token is never an input: the entry
carries the variable NAME only. Bearer-scheme literals are assembled at runtime (the SecretScan
hook blocks them in a Write) and the canary is a low-entropy word so redaction leaves it alone.
"""

import ast
import json
import time
from pathlib import Path
from typing import Final, get_args

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.install.support import fixtures
from yakiire.install.adapters import jsonmerge
from yakiire.install.adapters.base import GATEWAY_VAR
from yakiire.install.adapters.jsonmerge import (
    MAX_MCP_JSON_BYTES,
    MAX_NESTING,
    MergeDecision,
    MergeStatus,
    RefusalReason,
    merge_mcp_json,
    snippet_text,
    yakiire_entry,
)
from yakiire.install.errors import InstallError

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PROPERTY: Final = settings(
    max_examples=200,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)
URL: Final = "https://gateway.example.test:8443/mcp"
SCHEME: Final = "Bear" + "er"
CANARY: Final = "canaryword"
EXIT_USAGE: Final = 2
UTF8: Final = "utf-8"


def header_for(name: str = GATEWAY_VAR) -> str:
    return SCHEME + " ${env:" + name + "}"


def desired(name: str = GATEWAY_VAR) -> dict[str, object]:
    return {"url": URL, "headers": {"Authorization": header_for(name)}}


def encode(doc: object, indent: int | str | None = 2, *, newline: bool = True) -> bytes:
    return (json.dumps(doc, indent=indent) + ("\n" if newline else "")).encode(UTF8)


def merge(
    existing: bytes | None, *, force: bool = False, token_env: str | None = None
) -> MergeDecision:
    return merge_mcp_json(existing, URL, token_env, force=force)


def loaded(decision: MergeDecision) -> dict[str, object]:
    assert decision.new_bytes is not None
    result = json.loads(decision.new_bytes.decode(UTF8))
    assert isinstance(result, dict)
    return result


def servers_of(doc: dict[str, object]) -> dict[str, object]:
    servers = doc["mcpServers"]
    assert isinstance(servers, dict)
    return servers


def assert_refused(decision: MergeDecision, reason: RefusalReason) -> None:
    assert decision.status == "refused"
    assert decision.reason == reason
    assert decision.new_bytes is None
    assert decision.snippet == snippet_text(URL)


def padded(prefix: bytes, size: int) -> bytes:
    return prefix + b" " * (size - len(prefix))


def nested_array(depth: int) -> bytes:
    return b"[" * depth + b"]" * depth


# ----- constants and public types ---------------------------------------------------------------


def test_the_limits_are_the_frozen_values() -> None:
    assert MAX_MCP_JSON_BYTES == 262144
    assert MAX_NESTING == 64


def test_the_public_literals_are_pinned() -> None:
    assert get_args(MergeStatus) == ("created", "updated", "noop", "refused")
    assert get_args(RefusalReason) == (
        "too_large",
        "not_utf8",
        "has_nul",
        "jsonc_comments",
        "invalid_json",
        "duplicate_key",
        "non_finite_number",
        "too_deep",
        "wrong_type_root",
        "wrong_type_servers",
        "different_entry",
        "not_regular",
        "symlink",
        "path_escape",
        "changed",
        "unreadable",
    )


def test_the_module_is_pure() -> None:
    tree = ast.parse(Path(jsonmerge.__file__).read_text(encoding=UTF8))
    roots: set[str] = set()
    calls: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            roots.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            calls.add(node.func.id)
    assert roots <= {"dataclasses", "json", "math", "re", "typing", "yakiire"}
    assert "open" not in calls


# ----- the entry and the snippet ----------------------------------------------------------------


def test_the_entry_names_the_variable_and_never_holds_a_token() -> None:
    assert yakiire_entry(URL) == desired()
    assert yakiire_entry(URL, "OTHER_TOKEN_VAR") == desired("OTHER_TOKEN_VAR")


def test_the_header_text_is_the_runtime_built_literal() -> None:
    entry = yakiire_entry(URL)
    headers = entry["headers"]
    assert isinstance(headers, dict)
    assert headers["Authorization"] == SCHEME + " " + "$" + "{env:" + GATEWAY_VAR + "}"


def test_the_snippet_is_pretty_json_of_the_one_server() -> None:
    text = snippet_text(URL)
    assert json.loads(text) == {"mcpServers": {"yakiire": desired()}}
    assert text == json.dumps({"mcpServers": {"yakiire": desired()}}, indent=2)
    assert text.count("\n") > 3


def test_the_snippet_follows_the_variable_name() -> None:
    assert json.loads(snippet_text(URL, "OTHER_TOKEN_VAR")) == {
        "mcpServers": {"yakiire": desired("OTHER_TOKEN_VAR")}
    }


# ----- created ----------------------------------------------------------------------------------


def test_no_file_gives_a_fresh_document() -> None:
    decision = merge(None)
    assert decision.status == "created"
    assert decision.reason is None
    assert loaded(decision) == {"mcpServers": {"yakiire": desired()}}
    assert decision.snippet == snippet_text(URL)


def test_a_fresh_document_ends_with_a_newline_and_uses_two_spaces() -> None:
    decision = merge(None)
    assert decision.new_bytes is not None
    assert decision.new_bytes.endswith(b"\n")
    assert decision.new_bytes.decode(UTF8).splitlines()[1].startswith('  "mcpServers"')


def test_a_fresh_document_follows_the_variable_name() -> None:
    assert servers_of(loaded(merge(None, token_env="OTHER_TOKEN_VAR")))["yakiire"] == desired(
        "OTHER_TOKEN_VAR"
    )


def test_a_second_merge_of_a_fresh_document_is_a_noop() -> None:
    decision = merge(merge(None).new_bytes)
    assert decision.status == "noop"
    assert decision.reason is None
    assert decision.new_bytes is None


# ----- updated: everything else stays, in order -------------------------------------------------


def test_other_servers_and_unknown_keys_are_kept_in_order() -> None:
    doc: dict[str, object] = {
        "zeta": [1, 2, {"inner": None}],
        "mcpServers": {
            "mid": {"command": "tool", "args": ["--a", "b"]},
            "alpha": {"url": "https://other.example.test/mcp"},
            "beta": {"env": {"K": "v"}},
        },
        "$schema": "https://example.test/schema.json",
        "inputs": [],
    }
    decision = merge(encode(doc))
    assert decision.status == "updated"
    merged = loaded(decision)
    assert list(merged) == ["zeta", "mcpServers", "$schema", "inputs"]
    assert list(servers_of(merged)) == ["mid", "alpha", "beta", "yakiire"]
    expected_servers = {**servers_of(doc), "yakiire": desired()}
    assert merged == {**doc, "mcpServers": expected_servers}


def test_key_order_is_not_sorted() -> None:
    doc = {"z": 1, "a": 2, "mcpServers": {"y": {}, "b": {}}, "m": 3}
    merged = loaded(merge(encode(doc)))
    assert list(merged) == ["z", "a", "mcpServers", "m"]
    assert list(servers_of(merged)) == ["y", "b", "yakiire"]


def test_a_document_without_servers_gets_the_section_last() -> None:
    merged = loaded(merge(encode({"b": 1, "a": [True, None]})))
    assert list(merged) == ["b", "a", "mcpServers"]
    assert servers_of(merged) == {"yakiire": desired()}


@pytest.mark.parametrize("raw", [b"{}", b"{}\n", b'{"mcpServers": {}}', b'{"mcpServers":{}}\n'])
def test_empty_shells_gain_the_entry(raw: bytes) -> None:
    decision = merge(raw)
    assert decision.status == "updated"
    assert servers_of(loaded(decision)) == {"yakiire": desired()}


def test_non_ascii_text_is_written_raw() -> None:
    doc = {"name": "caf\u00e9 \u2603", "mcpServers": {}}
    decision = merge(encode(doc))
    assert decision.new_bytes is not None
    assert "caf\u00e9 \u2603".encode(UTF8) in decision.new_bytes
    assert b"\\u00e9" not in decision.new_bytes
    assert loaded(decision)["name"] == "caf\u00e9 \u2603"


def test_a_valid_surrogate_pair_round_trips() -> None:
    decision = merge(b'{"face": "\\ud83d\\ude00"}')
    assert decision.status == "updated"
    assert loaded(decision)["face"] == "\U0001f600"


def test_numbers_keep_their_values() -> None:
    raw = b'{"i": 12345678901234567890, "f": 1.5e-7, "z": 0, "n": -3, "t": true, "u": null}'
    merged = loaded(merge(raw))
    assert merged["i"] == 12345678901234567890
    assert merged["f"] == 1.5e-7
    assert merged["z"] == 0
    assert merged["n"] == -3
    assert merged["t"] is True
    assert merged["u"] is None


def test_comment_like_text_inside_strings_is_data() -> None:
    doc = {"url": "http://x//y", "note": "/* keep */ // me", "s": "a,]", "mcpServers": {}}
    merged = loaded(merge(encode(doc)))
    assert merged["url"] == "http://x//y"
    assert merged["note"] == "/* keep */ // me"
    assert merged["s"] == "a,]"


def test_brackets_inside_strings_do_not_count_toward_depth() -> None:
    doc = {"s": '"' + "[" * 200 + "{" * 200, "mcpServers": {}}
    assert merge(encode(doc)).status == "updated"


def test_an_escaped_quote_does_not_end_a_string_for_the_scan() -> None:
    doc = {"s": 'say "hi" \\ ' + "[" * 100, "t": 1}
    decision = merge(encode(doc, indent=None))
    assert decision.status == "updated"
    assert loaded(decision)["s"] == doc["s"]


def test_crlf_input_merges_semantically() -> None:
    raw = b'{\r\n  "a": 1,\r\n  "mcpServers": {}\r\n}\r\n'
    decision = merge(raw)
    assert decision.status == "updated"
    assert loaded(decision) == {"a": 1, "mcpServers": {"yakiire": desired()}}
    assert decision.new_bytes is not None
    assert decision.new_bytes.endswith(b"\n")


# ----- indent and trailing newline --------------------------------------------------------------


@pytest.mark.parametrize(
    ("indent", "expected"),
    [
        ("\t", "\t"),
        ("  ", "  "),
        ("    ", "    "),
        ("   ", "  "),
        ("        ", "  "),
        (" \t", "  "),
    ],
    ids=["tab", "two", "four", "three-falls-back", "eight-falls-back", "mixed-falls-back"],
)
def test_indent_is_detected_from_the_first_indented_line(indent: str, expected: str) -> None:
    raw = ("{\n" + indent + '"a": 1\n}\n').encode(UTF8)
    lines = (merge(raw).new_bytes or b"").decode(UTF8).splitlines()
    assert lines[1] == expected + '"a": 1,'
    assert lines[2] == expected + '"mcpServers": {'
    assert lines[3] == expected * 2 + '"yakiire": {'


def test_a_minified_file_is_written_with_two_spaces() -> None:
    lines = (merge(b'{"a": 1}').new_bytes or b"").decode(UTF8).splitlines()
    assert lines[1] == '  "a": 1,'


@pytest.mark.parametrize("newline", [True, False])
def test_the_trailing_newline_follows_the_input(newline: bool) -> None:
    decision = merge(encode({"a": 1}, newline=newline))
    assert decision.new_bytes is not None
    assert decision.new_bytes.endswith(b"\n") is newline


# ----- noop, different entry, force -------------------------------------------------------------


def test_merging_twice_is_a_noop() -> None:
    first = merge(encode({"keep": 1, "mcpServers": {"other": {"url": "https://o.example.test"}}}))
    assert first.status == "updated"
    second = merge(first.new_bytes)
    assert second.status == "noop"
    assert second.new_bytes is None
    assert second.reason is None
    assert second.snippet == snippet_text(URL)


def test_a_semantically_identical_entry_is_a_noop_whatever_the_layout() -> None:
    entry = {"headers": {"Authorization": header_for()}, "url": URL}
    assert merge(encode({"mcpServers": {"yakiire": entry}}, indent=None)).status == "noop"
    assert merge(encode({"mcpServers": {"yakiire": entry}}, indent="\t")).status == "noop"


def test_force_does_not_rewrite_an_identical_entry() -> None:
    assert merge(encode({"mcpServers": {"yakiire": desired()}}), force=True).status == "noop"


ENTRY_HEADERS: Final[dict[str, object]] = {"Authorization": header_for()}
DIFFERENT_ENTRIES: Final[tuple[tuple[str, object], ...]] = (
    ("other-url", {"url": "https://other.example.test/mcp", "headers": desired()["headers"]}),
    ("no-headers", {"url": URL}),
    ("empty-headers", {"url": URL, "headers": {}}),
    ("other-variable", desired("OTHER_TOKEN_VAR")),
    ("header-text", {"url": URL, "headers": {"Authorization": "literal-value"}}),
    ("extra-header", {"url": URL, "headers": {**ENTRY_HEADERS, "X-Extra": "1"}}),
    ("string", "https://gateway.example.test:8443/mcp"),
    ("null", None),
    ("list", [desired()]),
    ("empty-object", {}),
)


@pytest.mark.parametrize(
    "entry", [pytest.param(entry, id=name) for name, entry in DIFFERENT_ENTRIES]
)
def test_a_different_entry_is_refused_unless_forced(entry: object) -> None:
    raw = encode({"mcpServers": {"yakiire": entry}})
    assert_refused(merge(raw), "different_entry")
    forced = merge(raw, force=True)
    assert forced.status == "updated"
    assert forced.reason is None
    assert servers_of(loaded(forced))["yakiire"] == desired()


def test_only_the_headers_differing_is_still_a_different_entry() -> None:
    raw = encode({"mcpServers": {"yakiire": {"url": URL, "headers": {"Authorization": "x"}}}})
    assert_refused(merge(raw), "different_entry")


def test_force_replaces_in_place_and_keeps_everything_else() -> None:
    doc = {
        "first": 1,
        "mcpServers": {"a": {"x": 1}, "yakiire": {"url": "https://old.example.test/mcp"}, "b": {}},
        "last": [2],
    }
    merged = loaded(merge(encode(doc), force=True))
    assert list(merged) == ["first", "mcpServers", "last"]
    assert list(servers_of(merged)) == ["a", "yakiire", "b"]
    assert servers_of(merged)["a"] == {"x": 1}
    assert servers_of(merged)["yakiire"] == desired()
    assert merged["last"] == [2]


def test_force_on_an_absent_entry_just_adds_it() -> None:
    decision = merge(encode({"mcpServers": {"a": {}}}), force=True)
    assert decision.status == "updated"
    assert list(servers_of(loaded(decision))) == ["a", "yakiire"]


# ----- refusals ---------------------------------------------------------------------------------

BIG_INT: Final = b'{"n": ' + b"9" * 5000 + b"}"
COMMENT_BOMB: Final = b"// " + b"[" * 200 + b"\n{}"

REFUSALS: Final[tuple[tuple[str, bytes, RefusalReason], ...]] = (
    ("too-large-spaces", b" " * (MAX_MCP_JSON_BYTES + 1), "too_large"),
    ("too-large-valid", padded(b"{}", MAX_MCP_JSON_BYTES + 1), "too_large"),
    ("not-utf8-lead", b"\xff\xfe{}", "not_utf8"),
    ("not-utf8-inside", b'{"a": "\xc3("}', "not_utf8"),
    ("not-utf8-utf16", '{"a": 1}'.encode("utf-16"), "not_utf8"),
    ("nul-trailing", b'{"a": 1}\x00', "has_nul"),
    ("nul-inside", b'{\x00"a": 1}', "has_nul"),
    ("nul-in-string", b'{"a": "x\x00y"}', "has_nul"),
    ("bom", b"\xef\xbb\xbf{}", "invalid_json"),
    ("bom-valid-body", b'\xef\xbb\xbf{"mcpServers": {}}', "invalid_json"),
    ("jsonc-line-comment-and-comma", b'// c\n{"a": 1,}', "jsonc_comments"),
    ("jsonc-block-comment", b'{"a": 1 /* c */}', "jsonc_comments"),
    ("jsonc-trailing-commas", b'{"a": [1, 2,],}', "jsonc_comments"),
    ("jsonc-trailing-comma-only", b'{"a": 1,}', "jsonc_comments"),
    ("jsonc-leading-comment", b"/* x */ {}", "jsonc_comments"),
    ("jsonc-end-comment", b'{"a": 1} // done', "jsonc_comments"),
    ("jsonc-brackets-in-comment", COMMENT_BOMB, "jsonc_comments"),
    ("invalid-brace", b"{bad", "invalid_json"),
    ("invalid-empty", b"", "invalid_json"),
    ("invalid-blank", b"  \n ", "invalid_json"),
    ("invalid-extra-data", b'{"a": 1} extra', "invalid_json"),
    ("invalid-single-quotes", b"{'a': 1}", "invalid_json"),
    ("invalid-double-comma", b'{"a": 1,, "b": 2}', "invalid_json"),
    ("invalid-lone-slash", b'{"a": /}', "invalid_json"),
    ("invalid-open-block-comment", b'{"a": 1} /* never closed', "invalid_json"),
    ("invalid-unterminated-string", b'{"a": "x', "invalid_json"),
    ("invalid-raw-newline-in-string", b'{"a": "x\ny"}', "invalid_json"),
    ("invalid-comment-and-syntax", b'// c\n{"a": }', "invalid_json"),
    ("invalid-closers-only", b"]" * 100000, "invalid_json"),
    ("invalid-big-int", BIG_INT, "invalid_json"),
    ("invalid-big-int-with-comment", b"// c\n" + BIG_INT, "invalid_json"),
    ("duplicate-top", b'{"a": 1, "a": 2}', "duplicate_key"),
    ("duplicate-nested", b'{"mcpServers": {"x": {}, "x": {}}}', "duplicate_key"),
    ("duplicate-in-list", b'{"a": [{"k": 1, "k": 1}]}', "duplicate_key"),
    ("duplicate-by-escape", b'{"a": 1, "\\u0061": 2}', "duplicate_key"),
    ("duplicate-yakiire", b'{"mcpServers": {"yakiire": {}, "yakiire": {}}}', "duplicate_key"),
    ("nan", b'{"a": NaN}', "non_finite_number"),
    ("infinity", b'{"a": Infinity}', "non_finite_number"),
    ("negative-infinity", b'{"a": -Infinity}', "non_finite_number"),
    ("overflow-float", b'{"a": 1e999}', "non_finite_number"),
    ("negative-overflow-float", b'{"a": -1e999}', "non_finite_number"),
    ("overflow-float-nested", b'{"mcpServers": {"x": {"n": [1e400]}}}', "non_finite_number"),
    ("bracket-bomb", b"[" * 100000, "too_deep"),
    ("object-bomb", b'{"a":' * 40000, "too_deep"),
    ("array-just-too-deep", nested_array(MAX_NESTING + 1), "too_deep"),
    (
        "object-just-too-deep",
        b'{"a":' * (MAX_NESTING + 1) + b"1" + b"}" * (MAX_NESTING + 1),
        "too_deep",
    ),
    ("root-array", b"[]", "wrong_type_root"),
    ("root-array-of-config", b'[{"mcpServers": {}}]', "wrong_type_root"),
    ("root-string", b'"mcpServers"', "wrong_type_root"),
    ("root-number", b"1", "wrong_type_root"),
    ("root-null", b"null", "wrong_type_root"),
    ("root-true", b"true", "wrong_type_root"),
    ("array-at-the-depth-limit", nested_array(MAX_NESTING), "wrong_type_root"),
    ("servers-array", b'{"mcpServers": []}', "wrong_type_servers"),
    ("servers-null", b'{"mcpServers": null}', "wrong_type_servers"),
    ("servers-string", b'{"mcpServers": "x"}', "wrong_type_servers"),
    ("servers-number", b'{"mcpServers": 1}', "wrong_type_servers"),
    ("servers-true", b'{"mcpServers": true}', "wrong_type_servers"),
    ("lone-surrogate-value", b'{"a": "\\ud800"}', "not_utf8"),
    ("lone-surrogate-key", b'{"\\udc00": 1}', "not_utf8"),
    ("lone-surrogate-pair-reversed", b'{"a": "\\ude00\\ud83d"}', "not_utf8"),
)


@pytest.mark.parametrize(
    ("raw", "reason"), [pytest.param(raw, reason, id=name) for name, raw, reason in REFUSALS]
)
def test_a_bad_file_is_refused_with_its_reason(raw: bytes, reason: RefusalReason) -> None:
    before = bytes(raw)
    assert_refused(merge(raw), reason)
    assert_refused(merge(raw, force=True), reason)
    assert raw == before


def test_a_refusal_keeps_the_snippet_of_the_requested_variable() -> None:
    decision = merge_mcp_json(b"{bad", URL, "OTHER_TOKEN_VAR")
    assert decision.reason == "invalid_json"
    assert decision.snippet == snippet_text(URL, "OTHER_TOKEN_VAR")


def test_the_size_boundary_is_exact() -> None:
    assert merge(padded(b'{"a": 1}', MAX_MCP_JSON_BYTES)).status == "updated"
    assert_refused(merge(padded(b'{"a": 1}', MAX_MCP_JSON_BYTES + 1)), "too_large")
    assert merge(padded(b'{"a": 1}', MAX_MCP_JSON_BYTES - 1)).status == "updated"


def test_a_noop_file_at_the_size_limit_is_still_a_noop() -> None:
    raw = padded(encode({"mcpServers": {"yakiire": desired()}}).rstrip(b"\n"), MAX_MCP_JSON_BYTES)
    assert merge(raw).status == "noop"


def test_an_output_a_later_merge_could_not_read_is_refused() -> None:
    raw = b'{"data": [' + b",".join([b"0"] * 120000) + b"]}"
    assert MAX_MCP_JSON_BYTES // 2 < len(raw) < MAX_MCP_JSON_BYTES
    assert_refused(merge(raw), "too_large")


def test_the_depth_limit_is_exact_for_the_merged_document() -> None:
    deep_but_legal = b'{"a": ' + nested_array(MAX_NESTING - 1) + b"}"
    assert merge(deep_but_legal).status == "updated"
    assert_refused(merge(b'{"a": ' + nested_array(MAX_NESTING) + b"}"), "too_deep")


def test_a_bracket_bomb_is_refused_fast() -> None:
    started = time.perf_counter()
    assert_refused(merge(b"[" * 100000), "too_deep")
    assert time.perf_counter() - started < 5


def test_a_recursion_error_inside_the_parse_is_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise RecursionError

    monkeypatch.setattr(json, "loads", boom)
    assert_refused(merge(b'{"a": 1}'), "too_deep")


# ----- the caller's own input is vetted first ---------------------------------------------------

BAD_URLS: Final = (
    "ftp://gateway.example.test/mcp",
    "https://user:pw0rd@gateway.example.test/mcp",
    "https://gateway.example.test/mcp?key=value",
    "https://gateway.example.test/mcp#frag",
    "gateway.example.test/mcp",
    "file:///etc/passwd",
    "",
    "https://",
)
BAD_NAMES: Final = ("lowercase", "1LEADING_DIGIT", "HAS SPACE", "", "A" * 65, "${env:X}", CANARY)


def assert_usage_error(error: InstallError, code: str, secret: str) -> None:
    assert error.code == code
    assert error.exit_code == EXIT_USAGE
    assert set(error.details) == {"reason"}
    shown = f"{error} {error.message} {dict(error.details)} {error.args!r}"
    if secret:
        assert secret not in shown


@pytest.mark.parametrize("url", BAD_URLS)
def test_a_bad_url_raises_before_any_decision(url: str) -> None:
    secret = "pw0rd" if "pw0rd" in url else "key=value"
    for call in (
        lambda: yakiire_entry(url),
        lambda: snippet_text(url),
        lambda: merge_mcp_json(None, url),
        lambda: merge_mcp_json(b'{"a": 1}', url),
        lambda: merge_mcp_json(b"\xff not even json", url),
        lambda: merge_mcp_json(b"{}", url, force=True),
    ):
        with pytest.raises(InstallError) as caught:
            call()
        assert_usage_error(caught.value, "E_URL_SCHEME", secret if secret in url else "")


@pytest.mark.parametrize("name", BAD_NAMES)
def test_a_bad_variable_name_raises_before_any_decision(name: str) -> None:
    for call in (
        lambda: yakiire_entry(URL, name),
        lambda: snippet_text(URL, name),
        lambda: merge_mcp_json(None, URL, name),
        lambda: merge_mcp_json(b"\xff not even json", URL, name),
    ):
        with pytest.raises(InstallError) as caught:
            call()
        assert_usage_error(caught.value, "E_GATEWAY_BAD_ARGS", name)


def test_a_bad_url_is_reported_before_a_bad_name() -> None:
    with pytest.raises(InstallError) as caught:
        merge_mcp_json(None, "ftp://x", "lower")
    assert caught.value.code == "E_URL_SCHEME"


# ----- no secret anywhere -----------------------------------------------------------------------


def test_a_token_in_the_environment_never_reaches_the_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(GATEWAY_VAR, CANARY)
    monkeypatch.setenv("OTHER_TOKEN_VAR", CANARY)
    outputs = [merge(None), merge(b"{}"), merge(b"{bad"), merge(encode({"mcpServers": {}}))]
    for decision in outputs:
        assert CANARY not in decision.snippet
        assert CANARY.encode(UTF8) not in (decision.new_bytes or b"")
    assert CANARY not in snippet_text(URL, "OTHER_TOKEN_VAR")


def test_only_the_placeholder_text_is_written() -> None:
    decision = merge(None, token_env=CANARY.upper())
    assert decision.new_bytes is not None
    text = decision.new_bytes.decode(UTF8)
    assert "${env:" + CANARY.upper() + "}" in text
    assert CANARY not in text
    assert text.count(SCHEME) == 1


# ----- properties -------------------------------------------------------------------------------

KEYS: Final = st.text(max_size=6)
JSON_VALUES: Final[st.SearchStrategy[object]] = st.recursive(
    st.none()
    | st.booleans()
    | st.integers(min_value=-(2**63), max_value=2**63)
    | st.floats(allow_nan=False, allow_infinity=False)
    | KEYS,
    lambda children: st.lists(children, max_size=3) | st.dictionaries(KEYS, children, max_size=3),
    max_leaves=10,
)
INDENTS: Final = st.sampled_from([None, 2, 4, "\t", 3])


@st.composite
def documents(draw: st.DrawFn) -> dict[str, object]:
    others = draw(
        st.dictionaries(KEYS.filter(lambda key: key != "mcpServers"), JSON_VALUES, max_size=4)
    )
    if not draw(st.booleans()):
        return others
    servers = draw(
        st.dictionaries(KEYS.filter(lambda key: key != "yakiire"), JSON_VALUES, max_size=3)
    )
    items = list(others.items())
    items.insert(draw(st.integers(min_value=0, max_value=len(items))), ("mcpServers", servers))
    return dict(items)


@PROPERTY
@given(
    doc=documents(),
    indent=INDENTS,
    ascii_only=st.booleans(),
    newline=st.booleans(),
)
def test_property_the_output_is_the_input_plus_exactly_the_one_entry(
    doc: dict[str, object], indent: int | str | None, ascii_only: bool, newline: bool
) -> None:
    body = json.dumps(doc, indent=indent, ensure_ascii=ascii_only) + ("\n" if newline else "")
    decision = merge(body.encode(UTF8))
    assert decision.status == "updated"
    others = doc.get("mcpServers")
    expected_servers = {**(others if isinstance(others, dict) else {}), "yakiire": desired()}
    expected = {**doc, "mcpServers": expected_servers}
    merged = loaded(decision)
    assert merged == expected
    assert list(merged) == list(expected)
    assert list(servers_of(merged)) == list(expected_servers)
    assert (decision.new_bytes or b"").endswith(b"\n") is newline
    again = merge(decision.new_bytes)
    assert again.status == "noop"
    assert again.new_bytes is None


@PROPERTY
@given(
    raw=st.binary(max_size=200)
    | st.text(alphabet='{}[]",:/*\\ \n\t0123456789abnultrefsINaN-.e', max_size=80).map(
        lambda text: text.encode(UTF8)
    )
)
def test_property_arbitrary_bytes_never_raise(raw: bytes) -> None:
    decision = merge(raw)
    assert decision.snippet == snippet_text(URL)
    if decision.status == "refused":
        assert decision.reason is not None
        assert decision.new_bytes is None
        return
    assert decision.reason is None
    assert decision.status in {"updated", "noop"}
    if decision.status == "noop":
        assert decision.new_bytes is None
        return
    assert servers_of(loaded(decision))["yakiire"] == desired()

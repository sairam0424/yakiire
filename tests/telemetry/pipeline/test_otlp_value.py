"""S05 pipeline M1, unit U6: the OTLP/JSON value layer (AnyValue, scrub, numbers, bounded gzip).

Expected values are written out here from the S05 text (2.3 and the S05-12 pin), not taken from
the module under test. The scrub is also checked against `unicodedata` for every code point. The
caps are lowered with `monkeypatch.setattr` on the module attribute, which proves they are read at
call time. No guard module is imported (this module is outside the four judge-guard families).
"""

from __future__ import annotations

import ast
import gzip
import json
import tracemalloc
import unicodedata
import zlib
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.telemetry.pipeline.otlp_fixtures import (
    SENTINEL,
    any_value,
    attr,
    body_of,
    log_record,
)
from yakiire.telemetry import otlp_value as ov
from yakiire.telemetry.pipeline_types import OtlpDecodeError

SETTINGS = settings(max_examples=50, deadline=None, derandomize=True)
FORBIDDEN_CATEGORIES = ("Cc", "Cs", "Zl", "Zp")
INT64_MAX = 9223372036854775807
INT64_MIN = -9223372036854775808
MIB = 1024 * 1024


def nested(levels: int) -> dict[str, object]:
    """`levels` arrayValues around the string `x`; the leaf sits at depth `levels`."""
    value: dict[str, object] = {"stringValue": "x"}
    for _ in range(levels):
        value = {"arrayValue": {"values": [value]}}
    return value


def descend(value: object, levels: int) -> object:
    """Step into the single item of `levels` nested lists."""
    for _ in range(levels):
        assert isinstance(value, list)
        assert len(value) == 1
        value = value[0]
    return value


def inflate_error(body: bytes, limit: int | None = None) -> OtlpDecodeError:
    with pytest.raises(OtlpDecodeError) as caught:
        ov.inflate_bounded(body, limit)
    return caught.value


# --- spec constants and import purity ---------------------------------------------------------


def test_caps_have_the_spec_values() -> None:
    assert ov.MAX_BODY_BYTES == 64 * MIB
    assert ov.MAX_DEPTH == 8
    assert ov.MAX_ARRAY_ITEMS == 256
    assert ov.MAX_ATTRS == 256
    assert ov.MAX_STRING_CHARS == 4096


def test_module_imports_no_network_or_process_module() -> None:
    allowed = {
        "__future__",
        "base64",
        "collections.abc",
        "math",
        "re",
        "typing",
        "yakiire.telemetry.pipeline_types",
        "zlib",
    }
    tree = ast.parse(Path(ov.__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module)
    assert imported <= allowed


# --- scrub (S05-12) ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "char",
    [
        "\x00",
        "\x1b",
        "\n",
        "\r",
        "\t",
        "\x0b",
        "\x7f",
        "\x85",
        "\u2028",
        "\u2029",
        "\ud800",
        "\udfff",
    ],
)
def test_scrub_removes_cc_cs_zl_zp(char: str) -> None:
    assert ov.scrub_text(f"a{char}b") == "ab"


@pytest.mark.parametrize(
    "char", [" ", "\u200b", "\u200d", "\ufeff", "\u00a0", "e\u0301", "\U0001f600"]
)
def test_scrub_keeps_space_and_zero_width_and_ordinary_text(char: str) -> None:
    assert ov.scrub_text(f"a{char}b") == f"a{char}b"


def test_scrub_matches_unicode_categories_for_every_code_point() -> None:
    every = "".join(chr(code) for code in range(0x110000))
    expected = "".join(c for c in every if unicodedata.category(c) not in FORBIDDEN_CATEGORIES)
    assert ov.scrub_text(every) == expected
    assert len(every) - len(expected) == 2048 + 65 + 2  # Cs, Cc (32 + 33) and Zl plus Zp


def test_escape_nul_newline_and_u2028_never_survive() -> None:
    text = "a\x1b[31mred\x00\nb\u2028c\u2029d\te"
    assert ov.scrub_text(text) == "a[31mredbcde"
    decoded = ov.decode_any_value({"stringValue": text})
    assert decoded == "a[31mredbcde"
    assert ov.decode_attributes([attr("k\x00\ney", text)]) == {"key": "a[31mredbcde"}


@SETTINGS
@given(st.text())
def test_scrub_is_idempotent_and_leaves_no_forbidden_category(text: str) -> None:
    once = ov.scrub_text(text)
    assert ov.scrub_text(once) == once
    assert all(unicodedata.category(c) not in FORBIDDEN_CATEGORIES for c in once)
    assert once == "".join(c for c in text if unicodedata.category(c) not in FORBIDDEN_CATEGORIES)


def test_strings_are_cut_at_the_cap_after_scrubbing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ov, "MAX_STRING_CHARS", 5)
    text = "a\x00b\x00c\x00d\x00e\x00f\x00g"
    assert ov.clean_text(text) == "abcde"
    assert ov.decode_any_value({"stringValue": text}) == "abcde"
    assert ov.decode_attributes([attr(text, "v")]) == {"abcde": "v"}


def test_real_string_cap_is_4096_characters() -> None:
    assert ov.decode_any_value({"stringValue": "x" * 5000}) == "x" * 4096
    assert ov.decode_any_value({"stringValue": "x" * 4096}) == "x" * 4096


def test_lone_surrogate_strings_do_not_crash() -> None:
    value = ov.decode_any_value({"stringValue": "ab\ud800cd\udfff"})
    assert value == "abcd"
    attrs = ov.decode_attributes([attr("k\ud83d", "v\ude00")])
    assert attrs == {"k": "v"}
    for text in (value, *attrs, *attrs.values()):
        assert isinstance(text, str)
        text.encode("utf-8")


# --- AnyValue ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({"stringValue": "hi"}, "hi"),
        ({"stringValue": ""}, ""),
        ({"boolValue": True}, True),
        ({"boolValue": False}, False),
        ({"intValue": "7"}, 7),
        ({"intValue": 7}, 7),
        ({"doubleValue": 1.5}, 1.5),
        ({"doubleValue": "2.5"}, 2.5),
        ({"arrayValue": {"values": [{"stringValue": "a"}, {"intValue": "2"}]}}, ["a", 2]),
        ({"arrayValue": {}}, []),
        ({"kvlistValue": {"values": [{"key": "k", "value": {"stringValue": "v"}}]}}, {"k": "v"}),
        ({"kvlistValue": {}}, {}),
        ({"bytesValue": "aGk="}, b"hi"),
        ({"stringValue": "kept", "unknownExtra": 1}, "kept"),
    ],
)
def test_each_anyvalue_one_of(raw: dict[str, object], expected: object) -> None:
    decoded = ov.decode_any_value(raw)
    assert decoded == expected
    assert type(decoded) is type(expected)


@pytest.mark.parametrize(
    "raw",
    [
        {"stringValue": 5},
        {"boolValue": "true"},
        {"boolValue": 1},
        {"intValue": True},
        {"intValue": "1.5"},
        {"doubleValue": True},
        {"doubleValue": "NaN"},
        {"arrayValue": "x"},
        {"arrayValue": {"values": "x"}},
        {"kvlistValue": {"values": 3}},
        {"bytesValue": 12},
    ],
)
def test_wrong_type_under_a_known_key_is_none(raw: dict[str, object]) -> None:
    assert ov.decode_any_value(raw) is None


@pytest.mark.parametrize(
    "raw", [{}, {"mysteryValue": "x"}, {"StringValue": "x"}, None, "x", 5, [1]]
)
def test_unknown_one_of_key_is_none(raw: object) -> None:
    assert ov.decode_any_value(raw) is None


def test_int64_as_string_and_as_number_are_equal() -> None:
    for text in ("0", "5", "-5", "123456789012", "9223372036854775807", "-9223372036854775808"):
        assert ov.decode_any_value({"intValue": text}) == ov.decode_any_value(
            {"intValue": int(text)}
        )
        assert ov.decode_any_value({"intValue": text}) == int(text)
    assert ov.decode_any_value({"intValue": 5.0}) == 5


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (2**63, INT64_MAX),
        ("9223372036854775808", INT64_MAX),
        ("9" * 100, INT64_MAX),
        (10**30, INT64_MAX),
        (1e30, INT64_MAX),
        (INT64_MAX, INT64_MAX),
        (-(2**63) - 1, INT64_MIN),
        ("-9223372036854775809", INT64_MIN),
        ("-" + "9" * 100, INT64_MIN),
        (-(10**30), INT64_MIN),
        (-1e30, INT64_MIN),
        (INT64_MIN, INT64_MIN),
        ("0" * 50 + "5", 5),
    ],
)
def test_int64_clamps_at_both_ends(raw: object, expected: int) -> None:
    assert ov.to_int(raw) == expected
    assert ov.decode_any_value({"intValue": raw}) == expected


def test_bool_is_not_an_int() -> None:
    assert ov.to_int(True) is None
    assert ov.to_int(False) is None
    assert ov.decode_any_value({"intValue": True}) is None
    assert ov.to_float(True) is None
    assert ov.to_float(False) is None
    assert ov.decode_any_value({"doubleValue": False}) is None


@pytest.mark.parametrize(
    "raw",
    [
        1.5,
        "1.5",
        "1e3",
        float("nan"),
        float("inf"),
        float("-inf"),
        " 5",
        "5 ",
        "1_0",
        "",
        "-",
        "+",
        "\u0663",  # an Arabic-Indic digit is not a plain decimal digit
        None,
        [],
        {},
    ],
)
def test_nan_inf_and_fractional_ints_are_none(raw: object) -> None:
    assert ov.to_int(raw) is None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (5, 5),
        ("5", 5),
        ("-5", -5),
        ("+5", 5),
        ("007", 7),
        ("0", 0),
        ("-0", 0),
        (5.0, 5),
        (-3.0, -3),
    ],
)
def test_to_int_accepts_plain_decimals(raw: object, expected: int) -> None:
    assert ov.to_int(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        "NaN",
        "nan",
        "Infinity",
        "-Infinity",
        "inf",
        "1e999",
        10**400,
        "1_0",
        " 1",
        "",
        ".",
        None,
        [],
        "x" * 600,
        "1" * 600,
    ],
)
def test_nan_inf_and_garbage_floats_are_none(raw: object) -> None:
    assert ov.to_float(raw) is None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(1, 1.0), (1.5, 1.5), ("2.5", 2.5), ("-1e3", -1000.0), (".5", 0.5), ("5.", 5.0), ("0", 0.0)],
)
def test_to_float_accepts_finite_numbers(raw: object, expected: float) -> None:
    assert ov.to_float(raw) == expected


def test_depth_over_the_cap_is_none_not_a_crash() -> None:
    at_cap = ov.decode_any_value(nested(ov.MAX_DEPTH))
    assert descend(at_cap, ov.MAX_DEPTH) == "x"
    over_cap = ov.decode_any_value(nested(ov.MAX_DEPTH + 1))
    assert descend(over_cap, ov.MAX_DEPTH) == [None]
    very_deep = ov.decode_any_value(nested(5000))
    assert descend(very_deep, ov.MAX_DEPTH) == [None]
    assert ov.decode_any_value({"stringValue": "x"}, ov.MAX_DEPTH + 1) is None
    assert ov.decode_any_value({"stringValue": "x"}, ov.MAX_DEPTH) == "x"


def test_depth_cap_is_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ov, "MAX_DEPTH", 2)
    assert descend(ov.decode_any_value(nested(2)), 2) == "x"
    assert descend(ov.decode_any_value(nested(3)), 2) == [None]
    # a key/value list at depth d decodes its values at depth d + 1
    leaf: dict[str, object] = {
        "kvlistValue": {"values": [{"key": "k", "value": {"stringValue": "x"}}]}
    }
    assert ov.decode_any_value(leaf) == {"k": "x"}
    one_up = {"kvlistValue": {"values": [{"key": "a", "value": leaf}]}}
    assert ov.decode_any_value(one_up) == {"a": {"k": "x"}}
    two_up = {"kvlistValue": {"values": [{"key": "a", "value": one_up}]}}
    assert ov.decode_any_value(two_up) == {"a": {"a": {"k": None}}}


def test_array_and_kvlist_caps(monkeypatch: pytest.MonkeyPatch) -> None:
    items = [{"stringValue": str(i)} for i in range(300)]
    array = ov.decode_any_value({"arrayValue": {"values": items}})
    assert array == [str(i) for i in range(256)]
    pairs = [{"key": f"k{i}", "value": {"intValue": str(i)}} for i in range(300)]
    kvlist = ov.decode_any_value({"kvlistValue": {"values": pairs}})
    assert kvlist == {f"k{i}": i for i in range(256)}
    monkeypatch.setattr(ov, "MAX_ARRAY_ITEMS", 3)
    assert ov.decode_any_value({"arrayValue": {"values": items}}) == ["0", "1", "2"]
    assert ov.decode_any_value({"kvlistValue": {"values": pairs}}) == {"k0": 0, "k1": 1, "k2": 2}


def test_array_keeps_none_for_items_it_cannot_decode() -> None:
    raw = {"arrayValue": {"values": [{"stringValue": "a"}, {"mystery": 1}, "x", {"intValue": "3"}]}}
    assert ov.decode_any_value(raw) == ["a", None, None, 3]


def test_bytes_value_is_validated_base64() -> None:
    assert ov.decode_any_value({"bytesValue": "aGk="}) == b"hi"
    assert ov.decode_any_value({"bytesValue": ""}) == b""
    for bad in (
        "aGk",
        "a G k =",
        "aGk=\n",
        "!!!!",
        "aGk=aGk=",
        "\u00e9\u00e9\u00e9\u00e9",
        "aGk=" * 2000,
    ):
        assert ov.decode_any_value({"bytesValue": bad}) is None


def test_decoded_values_never_alias_the_input() -> None:
    raw = {"arrayValue": {"values": [{"stringValue": "a"}]}}
    before = json.dumps(raw, sort_keys=True)
    ov.decode_any_value(raw)
    assert json.dumps(raw, sort_keys=True) == before


# --- attributes --------------------------------------------------------------------------------


def test_attributes_decode_to_a_dict() -> None:
    decoded = ov.decode_attributes([attr("a", 1), attr("b", "x"), attr("c", True), attr("d", 2.5)])
    assert decoded == {"a": 1, "b": "x", "c": True, "d": 2.5}
    assert ov.decode_attributes([]) == {}


def test_first_duplicate_key_wins() -> None:
    assert ov.decode_attributes([attr("a", "first"), attr("a", "second")]) == {"a": "first"}
    # two keys that only differ by a control character are the same key after the scrub
    assert ov.decode_attributes([attr("a\x00", "first"), attr("a", "second")]) == {"a": "first"}
    # the first occurrence wins even when its value cannot be decoded
    assert ov.decode_attributes([{"key": "a"}, attr("a", "second")]) == {"a": None}


def test_empty_and_malformed_keys_are_skipped() -> None:
    items = [attr("", "x"), attr("\x00\n", "x"), {"value": {"stringValue": "x"}}, attr("ok", "v")]
    items.append({"key": 7, "value": {"stringValue": "x"}})
    assert ov.decode_attributes(items) == {"ok": "v"}


def test_attribute_cap_keeps_the_first_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    items = [attr(f"k{i}", i) for i in range(300)]
    assert ov.decode_attributes(items) == {f"k{i}": i for i in range(256)}
    monkeypatch.setattr(ov, "MAX_ATTRS", 2)
    assert ov.decode_attributes([attr("a", 1), attr("a", 2), attr("b", 3), attr("c", 4)]) == {
        "a": 1,
        "b": 3,
    }


@pytest.mark.parametrize("bad", [None, {}, {"key": "a"}, "x", 5, 1.5, True, ("a",)])
def test_attributes_that_are_not_a_list_raise_400(bad: object) -> None:
    with pytest.raises(OtlpDecodeError) as caught:
        ov.decode_attributes(bad)
    assert caught.value.status == 400


@pytest.mark.parametrize("item", [None, "x", 5, ["key", "a"], [attr("a", 1)]])
def test_attributes_with_a_non_object_item_raise_400(item: object) -> None:
    with pytest.raises(OtlpDecodeError) as caught:
        ov.decode_attributes([attr("a", 1), item])
    assert caught.value.status == 400


def test_decode_errors_never_carry_payload_text() -> None:
    with pytest.raises(OtlpDecodeError) as bad_list:
        ov.decode_attributes({SENTINEL: SENTINEL})
    with pytest.raises(OtlpDecodeError) as bad_item:
        ov.decode_attributes([attr("a", 1), SENTINEL])
    garbage = inflate_error(SENTINEL.encode("ascii"))
    for error in (bad_list.value, bad_item.value, garbage):
        assert SENTINEL not in str(error)
        assert SENTINEL not in repr(error)


# --- bounded gzip ------------------------------------------------------------------------------


@pytest.mark.parametrize("size", [0, 1, 255, 65535, 65536, 65537, 300_000])
def test_inflate_round_trip(size: int) -> None:
    payload = (bytes(range(256)) * (size // 256 + 1))[:size]
    assert ov.inflate_bounded(gzip.compress(payload)) == payload
    assert ov.inflate_bounded(gzip.compress(payload), limit=size) == payload


def test_inflate_stops_past_the_limit_with_413(monkeypatch: pytest.MonkeyPatch) -> None:
    bomb = gzip.compress(bytes(10 * MIB))
    assert len(bomb) < 64 * 1024
    monkeypatch.setattr(ov, "MAX_BODY_BYTES", 1024)
    tracemalloc.start()
    try:
        with pytest.raises(OtlpDecodeError) as caught:
            ov.inflate_bounded(bomb)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert caught.value.status == 413
    assert str(caught.value) == "body too large"
    assert peak < MIB, f"peak {peak} bytes: the bomb was allocated, not bounded"


def test_inflate_limit_argument_beats_the_module_cap() -> None:
    bomb = gzip.compress(bytes(3 * MIB))
    assert inflate_error(bomb, limit=MIB).status == 413
    assert len(ov.inflate_bounded(bomb, limit=3 * MIB)) == 3 * MIB
    assert len(ov.inflate_bounded(bomb)) == 3 * MIB


@pytest.mark.parametrize("size", [0, 1, 2048, 65536, 131072])
def test_inflate_limit_edges(size: int) -> None:
    gz = gzip.compress(b"x" * size)
    assert ov.inflate_bounded(gz, limit=size) == b"x" * size
    if size:
        error = inflate_error(gz, limit=size - 1)
        assert error.status == 413
        assert str(error) == "body too large"


@pytest.mark.parametrize("name", ["empty", "text", "zlib-wrapper", "header-only", "trailing"])
def test_corrupt_gzip_is_400(name: str) -> None:
    payload = bytes(range(256)) * 50
    bodies = {
        "empty": b"",
        "text": b"this is not gzip at all",
        "zlib-wrapper": zlib.compress(payload),
        "header-only": gzip.compress(payload)[:10],
        "trailing": gzip.compress(payload) + b"junk",
    }
    error = inflate_error(bodies[name])
    assert error.status == 400
    assert str(error) == "bad gzip body"


def test_truncated_and_bit_flipped_gzip_are_400() -> None:
    payload = bytes(range(256)) * 50
    gz = gzip.compress(payload)
    flipped = bytearray(gz)
    flipped[len(gz) // 2] ^= 0xFF
    for body in (gz[:-5], gz[: len(gz) // 2], bytes(flipped), gz[:-1], gz[:-8]):
        error = inflate_error(body)
        assert error.status == 400
        assert str(error) == "bad gzip body"


# --- fixtures ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sample",
    ["s", 5, -7, True, False, 2.5, b"hi", [1, "a"], {"k": "v", "n": 3}, [], {}],
)
def test_any_value_fixture_round_trips_through_the_decoder(sample: object) -> None:
    decoded = ov.decode_any_value(json.loads(json.dumps(any_value(sample))))
    assert decoded == sample
    assert type(decoded) is type(sample)


def test_fixture_body_has_the_otlp_json_shape() -> None:
    record = log_record(
        "claude_code.user_prompt",
        [("prompt.id", "P1"), ("prompt.id", "P2")],
        ts_iso="2026-12-01T10:00:00.000Z",
        nano=1_764_583_200_000_000_000,
        body="hello",
    )
    body = body_of([("service.name", "claude-code")], "scope.one", [record])
    assert json.loads(json.dumps(body)) == body
    resource = body["resourceLogs"][0]
    assert ov.decode_attributes(resource["resource"]["attributes"]) == {
        "service.name": "claude-code"
    }
    scope = resource["scopeLogs"][0]
    assert scope["scope"] == {"name": "scope.one"}
    only = scope["logRecords"][0]
    assert only["timeUnixNano"] == "1764583200000000000"
    assert ov.decode_attributes(only["attributes"]) == {
        "event.name": "claude_code.user_prompt",
        "event.timestamp": "2026-12-01T10:00:00.000Z",
        "prompt.id": "P1",
    }
    assert ov.decode_any_value(only["body"]) == "hello"

"""Canonical JSON: sorted keys, no spaces, raw UTF-8, never NaN; and the digest built on it."""

import hashlib
import json
import re

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from yakiire.core.canonical_json import canonical_json, canonical_sha256

# The two oracles of the S02 / S12 sections (canonical_json oracle, S07 T1).
ORACLE_OBJECT = {"a": 1, "b": [1, 2], "c": {"y": 1, "x": 2}}
ORACLE_BYTES = b'{"a":1,"b":[1,2],"c":{"x":2,"y":1}}'
ORACLE_DIGEST = "6b45e1d1110c8f91f4796605bddf8b5e44bb7d7efe56b0adb46b3ba1d3193754"
ORACLE_FRONTMATTER = {"frontmatter": {"name": "x", "spec_version": 1}, "body": ""}
ORACLE_FRONTMATTER_DIGEST = "a7728b74fe9e5f37e57e524238d1731f1c1027514d1681eacf53257d4dcab08e"

type Json = None | bool | int | float | str | list[Json] | dict[str, Json]

json_values = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(), children, max_size=4)
    ),
    max_leaves=12,
)


def test_the_first_oracle_digest() -> None:
    assert canonical_json(ORACLE_OBJECT) == ORACLE_BYTES
    assert hashlib.sha256(canonical_json(ORACLE_OBJECT)).hexdigest() == ORACLE_DIGEST
    assert canonical_sha256(ORACLE_OBJECT) == ORACLE_DIGEST


def test_the_frontmatter_oracle_digest() -> None:
    assert canonical_sha256(ORACLE_FRONTMATTER) == ORACLE_FRONTMATTER_DIGEST


def test_the_output_is_bytes_with_no_spaces_between_tokens() -> None:
    out = canonical_json({"a": [1, 2, {"b": None}], "c": "x y"})
    assert isinstance(out, bytes)
    assert out == b'{"a":[1,2,{"b":null}],"c":"x y"}'


def test_keys_are_sorted_by_code_point_at_every_depth() -> None:
    assert canonical_json({"b": 1, "B": 2, "a": {"z": 1, "y": 2}}) == (
        b'{"B":2,"a":{"y":2,"z":1},"b":1}'
    )


def test_non_ascii_stays_raw_utf8_and_is_not_escaped() -> None:
    out = canonical_json({"k": "café \U0001f600"})
    assert out == '{"k":"café \U0001f600"}'.encode()
    assert b"\\u" not in out


def test_control_characters_are_still_escaped() -> None:
    assert canonical_json("a\nb\x00") == b'"a\\nb\\u0000"'


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_a_non_finite_number_is_refused(bad: float) -> None:
    with pytest.raises(ValueError):
        canonical_json({"x": bad})


def test_an_object_json_cannot_represent_is_refused_not_stringified() -> None:
    with pytest.raises(TypeError):
        canonical_json({"x": {1, 2}})


def test_key_order_of_the_input_does_not_matter() -> None:
    forward = {"a": 1, "b": 2, "c": {"x": 1, "y": 2}}
    backward = {"c": {"y": 2, "x": 1}, "b": 2, "a": 1}
    assert canonical_json(forward) == canonical_json(backward)
    assert canonical_sha256(forward) == canonical_sha256(backward)


def test_list_order_does_matter() -> None:
    assert canonical_json([1, 2]) != canonical_json([2, 1])


def test_the_digest_is_64_lowercase_hex_with_no_prefix() -> None:
    digest = canonical_sha256({"x": 1})
    assert re.fullmatch(r"[0-9a-f]{64}", digest)


@settings(max_examples=60, deadline=None)
@given(json_values)
def test_the_bytes_parse_back_to_the_same_value(value: Json) -> None:
    assert json.loads(canonical_json(value)) == value


@settings(max_examples=60, deadline=None)
@given(st.dictionaries(st.text(), st.integers(), max_size=8))
def test_any_insertion_order_gives_the_same_bytes(mapping: dict[str, int]) -> None:
    reversed_mapping = dict(reversed(list(mapping.items())))
    assert canonical_json(mapping) == canonical_json(reversed_mapping)

"""`shape_of`, `select_path` and `preview_of`: the pure summary of a tool result.

The secrets here are assembled at run time and the canary is a low-entropy word, so `core.redact`
masks the first and leaves the second alone. The preview tests pin the order that matters:
redact first, then cut, so a secret that straddles the cut leaves no fragment behind.
"""

import copy
import dataclasses
import json
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.core.redact import redact_text
from yakiire.install import exitmap
from yakiire.install.errors import InstallError
from yakiire.install.mcp import summary as summary_module
from yakiire.install.mcp.summary import (
    DEFAULT_PREVIEW_CHARS,
    PREVIEW_MAX_CHARS,
    PREVIEW_SCAN_CHARS,
    PREVIEW_WINDOW_CHARS,
    SUMMARY_KEY_LIMIT,
    Shape,
    preview_of,
    select_path,
    shape_of,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

EXIT_USAGE: Final = 2
CANARY: Final = "canaryword"
SECRET: Final = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
LONG_SECRET: Final = "ABSK" + "a" * 200
MASK: Final = "<redacted>"


def assert_refused(error: InstallError, reason: str) -> None:
    assert error.code == "E_GATEWAY_BAD_ARGS"
    assert error.exit_code == EXIT_USAGE
    assert exitmap.exit_status(error.code) == EXIT_USAGE
    assert dict(error.details) == {"reason": reason}
    assert CANARY not in f"{error} {error.message} {dict(error.details)}"


def select_refusal(value: object, path: str) -> InstallError:
    with pytest.raises(InstallError) as caught:
        select_path(value, path)
    return caught.value


def preview_refusal(value: object, chars: int) -> InstallError:
    with pytest.raises(InstallError) as caught:
        preview_of(value, chars)
    return caught.value


def test_the_limits_are_the_documented_ones() -> None:
    assert SUMMARY_KEY_LIMIT == 20
    assert DEFAULT_PREVIEW_CHARS == 240
    assert PREVIEW_MAX_CHARS == 4096
    assert PREVIEW_SCAN_CHARS == 65536
    assert PREVIEW_WINDOW_CHARS == 4 * PREVIEW_SCAN_CHARS


def test_the_secrets_of_these_tests_are_masked_by_the_redactor() -> None:
    assert SECRET not in redact_text(SECRET)
    assert "aaaa" not in redact_text(LONG_SECRET)
    assert redact_text("aaaa") == "aaaa"


# --- shape_of and Shape -------------------------------------------------------------------------


def test_an_object_with_25_keys_gives_the_first_20_sorted() -> None:
    value = {f"k{index:02d}": index for index in reversed(range(25))}
    shape = shape_of(value)
    assert shape.type == "object"
    assert list(shape.keys) == [f"k{index:02d}" for index in range(SUMMARY_KEY_LIMIT)]
    assert shape.to_json() == {"type": "object", "keys": [f"k{index:02d}" for index in range(20)]}


@pytest.mark.parametrize(("count", "expected"), [(0, 0), (1, 1), (20, 20), (21, 20), (200, 20)])
def test_the_key_list_is_cut_at_exactly_twenty(count: int, expected: int) -> None:
    assert len(shape_of({f"k{index:03d}": 0 for index in range(count)}).keys) == expected


def test_the_keys_are_sorted_by_code_point() -> None:
    value = {"é": 1, "a": 2, "Z": 3, "\U0001f600": 4, "\uffff": 5, "B": 6}
    assert shape_of(value).keys == ("B", "Z", "a", "é", "\uffff", "\U0001f600")


def test_keys_that_are_not_strings_are_named_by_their_text() -> None:
    assert shape_of({2: "b", 10: "a"}).keys == ("10", "2")


def test_an_array_gives_its_length_and_not_its_items() -> None:
    assert shape_of([[1, 2], [3]]).to_json() == {"type": "array", "length": 2}
    assert shape_of([]).to_json() == {"type": "array", "length": 0}
    assert shape_of((1, 2, 3)).to_json() == {"type": "array", "length": 3}


@pytest.mark.parametrize(
    ("value", "chars"),
    [
        ("", 0),
        ("hello", 5),
        ("héllo", 5),
        ("日本語", 3),
        ("😀😀", 2),
        ("a\nb", 3),
        (None, 4),
        (True, 4),
        (False, 5),
        (12, 2),
        (-3.5, 4),
    ],
)
def test_a_scalar_is_text_and_its_length_counts_code_points(value: object, chars: int) -> None:
    assert shape_of(value) == Shape("text", chars=chars)
    assert shape_of(value).to_json() == {"type": "text", "chars": chars}


def test_the_text_length_is_not_the_byte_length() -> None:
    text = "😀é"
    assert len(text.encode("utf-8")) != len(text)
    assert shape_of(text).chars == len(text)


def test_each_type_serialises_only_its_own_members() -> None:
    assert Shape("object", keys=("a", "b")).to_json() == {"type": "object", "keys": ["a", "b"]}
    assert Shape("array", length=3).to_json() == {"type": "array", "length": 3}
    assert Shape("text", chars=7).to_json() == {"type": "text", "chars": 7}


def test_to_json_returns_new_containers_and_the_shape_is_frozen() -> None:
    shape = Shape("object", keys=("a",))
    first = shape.to_json()
    keys = first["keys"]
    assert isinstance(keys, list)
    keys.append("changed")
    assert shape.to_json() == {"type": "object", "keys": ["a"]}
    for name in ("type", "keys", "length", "chars"):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(shape, name, 1)


def test_shape_of_does_not_change_its_input() -> None:
    value = {"b": [1, {"c": 2}], "a": "x"}
    before = copy.deepcopy(value)
    shape_of(value)
    assert value == before


# --- select_path --------------------------------------------------------------------------------

DATA: Final[dict[str, object]] = {
    "a": {"b": [{"c": "deep"}, {"c": "x"}]},
    "list": [10, 20, 30],
    "0": "zero-key",
    "": "empty-key",
    "n": None,
    "s": "text",
}


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("a.b.0.c", "deep"),
        ("a.b.1.c", "x"),
        ("list.0", 10),
        ("list.2", 30),
        ("n", None),
        ("s", "text"),
        ("0", "zero-key"),
        ("a.b.0", {"c": "deep"}),
    ],
)
def test_a_dotted_path_walks_keys_and_list_indices(path: str, expected: object) -> None:
    assert select_path(DATA, path) == expected


def test_a_path_into_a_top_level_list_and_the_selected_part_is_not_a_copy() -> None:
    assert select_path(["x", "y"], "1") == "y"
    inner = DATA["a"]
    assert select_path(DATA, "a") is inner


@pytest.mark.parametrize(
    "path",
    [
        "missing",
        "a.missing",
        "a.b.2",
        "a.b.-1",
        "a.b.+1",
        "list.3",
        "list.-1",
        "list.01",
        "list.00",
        "list.1.5",
        "list.x",
        "list.1e0",
        "list. 1",
        "list.1 ",
        "list.\u0663",
        "list." + "9" * 5000,
        "a.b.0.c.d",
        "n.x",
        "s.0",
        "0.0",
        "",
        ".",
        "a.",
        ".a",
        "a..b",
        "list.",
        "a.b.0.c.",
    ],
)
def test_a_path_that_does_not_exist_is_select_not_found(path: str) -> None:
    assert_refused(select_refusal(DATA, path), "select_not_found")


def test_an_empty_segment_is_refused_even_when_the_object_has_an_empty_key() -> None:
    assert DATA[""] == "empty-key"
    assert_refused(select_refusal(DATA, ""), "select_not_found")
    assert_refused(select_refusal(DATA, "a..b"), "select_not_found")


def test_a_key_that_holds_a_dot_cannot_be_named() -> None:
    assert_refused(select_refusal({"a.b": 1}, "a.b"), "select_not_found")


def test_the_path_is_not_echoed_and_the_value_is_not_changed() -> None:
    before = copy.deepcopy(DATA)
    assert_refused(select_refusal(DATA, "a." + CANARY), "select_not_found")
    select_path(DATA, "a.b.0.c")
    assert before == DATA


# --- preview_of: shape of the text --------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "preview"),
    [
        ("a  b\n\t c", "a b c"),
        ("  lead and trail  ", "lead and trail"),
        ("one\r\ntwo\u00a0three\u2003four", "one two three four"),
        ("\n\n x \n\n", "x"),
        ("", ""),
        ("   \n  ", ""),
        ("plain", "plain"),
    ],
)
def test_every_whitespace_run_becomes_one_space_and_the_ends_are_stripped(
    value: str, preview: str
) -> None:
    assert preview_of(value) == (preview, False)


def test_a_value_that_is_not_text_previews_as_canonical_json() -> None:
    assert preview_of({"b": 1, "a": [1, 2]}) == ('{"a":[1,2],"b":1}', False)
    assert preview_of({"b": {"d": 1, "c": 2}, "a": 1}) == ('{"a":1,"b":{"c":2,"d":1}}', False)
    assert preview_of({"k": "é"}) == ('{"k":"é"}', False)
    assert preview_of({"a": "x  y"}) == ('{"a":"x y"}', False)
    assert preview_of(None) == ("null", False)
    assert preview_of(True) == ("true", False)
    assert preview_of(5) == ("5", False)


def test_the_default_length_is_240_code_points() -> None:
    assert preview_of("a" * 300) == ("a" * DEFAULT_PREVIEW_CHARS, True)


@pytest.mark.parametrize("chars", [1, 10, 240, 4096])
def test_truncation_is_flagged_at_the_exact_boundary(chars: int) -> None:
    assert preview_of("a" * chars, chars) == ("a" * chars, False)
    assert preview_of("a" * (chars + 1), chars) == ("a" * chars, True)


def test_the_cut_counts_code_points_not_bytes() -> None:
    assert preview_of("é" * 300, 10) == ("é" * 10, True)
    assert preview_of("😀" * 300, 5) == ("😀" * 5, True)
    assert preview_of("😀" * 5, 5) == ("😀" * 5, False)


def test_a_zero_length_preview_is_empty_and_says_whether_there_was_text() -> None:
    assert preview_of("x", 0) == ("", True)
    assert preview_of("", 0) == ("", False)
    assert preview_of({"a": 1}, 0) == ("", True)


@pytest.mark.parametrize("chars", [-1, 4097, 10**9])
def test_a_preview_length_outside_zero_to_4096_is_refused(chars: int) -> None:
    assert_refused(preview_refusal("text", chars), "bad_preview_chars")


def test_the_largest_length_is_accepted() -> None:
    assert preview_of("a" * 5000, PREVIEW_MAX_CHARS) == ("a" * PREVIEW_MAX_CHARS, True)


def test_a_large_array_is_previewed_without_writing_it_all_out() -> None:
    big = list(range(100_000))
    expected = json.dumps(big, separators=(",", ":"))[:DEFAULT_PREVIEW_CHARS]
    assert preview_of(big) == (expected, True)


# --- preview_of: the window and the scan limit --------------------------------------------------


def test_the_source_is_cut_to_the_window_first() -> None:
    assert preview_of("ab" + " " * PREVIEW_WINDOW_CHARS + "tail") == ("ab", True)


def test_a_source_of_exactly_the_window_is_not_flagged_and_one_more_is() -> None:
    exact = "ab" + " " * (PREVIEW_WINDOW_CHARS - 2)
    assert len(exact) == PREVIEW_WINDOW_CHARS
    assert preview_of(exact) == ("ab", False)
    assert preview_of(exact + " ") == ("ab", True)


def test_a_three_mib_text_is_bounded_and_flagged() -> None:
    text = "a " * 1_700_000
    assert len(text) > 3 << 20
    assert preview_of(text) == ("a " * (DEFAULT_PREVIEW_CHARS // 2), True)


def test_the_redactor_never_sees_more_than_the_scan_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[int] = []
    real = redact_text

    def spy(text: str, max_chars: int | None = None) -> str:
        seen.append(len(text))
        return real(text, max_chars)

    monkeypatch.setattr(summary_module, "redact_text", spy)
    assert preview_of("a " * 200_000)[1] is True
    assert seen == [PREVIEW_SCAN_CHARS]


def straddling_the_scan_limit() -> str:
    """Words of a long secret placed so the scan limit falls 20..100 characters into one of them:
    too short a stub for the rule to match, so only dropping the last word keeps it out."""
    period = len(LONG_SECRET) + 1
    for pad in range(40):
        prefix = "x " * pad
        if 20 <= (PREVIEW_SCAN_CHARS - len(prefix)) % period <= 100:
            return prefix + (LONG_SECRET + " ") * 400
    raise AssertionError("no alignment found")


def test_a_secret_cut_in_half_by_the_scan_limit_leaves_no_stub() -> None:
    text = straddling_the_scan_limit()
    preview, truncated = preview_of(text, PREVIEW_MAX_CHARS)
    assert truncated is True
    assert "ABSK" not in preview
    assert "aaaa" not in preview
    assert MASK in preview


# --- preview_of: redaction runs before the cut --------------------------------------------------


def test_a_secret_is_masked_whole_in_the_preview() -> None:
    assert preview_of("key " + SECRET) == ("key " + MASK, False)
    assert preview_of({"token": "x", "k": SECRET})[0].count(MASK) >= 1


@pytest.mark.parametrize("offset", range(25, 46))
def test_a_secret_that_straddles_the_cut_leaves_no_fragment(offset: int) -> None:
    text = "a" * offset + " " + SECRET + " tail"
    preview, truncated = preview_of(text, 40)
    assert truncated is True
    assert len(preview) <= 40
    assert "gh" + "p_" not in preview
    assert SECRET[:8] not in preview
    assert SECRET[-8:] not in preview


def test_a_secret_that_the_mask_makes_short_enough_is_not_a_truncation() -> None:
    assert preview_of(SECRET, 15) == (MASK, False)


def test_redaction_is_applied_to_the_text_of_a_non_text_value() -> None:
    preview, _ = preview_of({"note": "use " + SECRET + " now"})
    assert SECRET not in preview
    assert MASK in preview


def test_preview_of_does_not_change_its_input() -> None:
    value = {"b": [1, {"c": SECRET}], "a": "x"}
    before = copy.deepcopy(value)
    preview_of(value)
    assert value == before

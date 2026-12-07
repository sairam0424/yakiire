"""Names that go into a report: lone surrogates shown as escapes, long text cut with a mark.

A file name that is not UTF-8 reads as text with lone surrogates in it (`os.fsdecode`). Canonical
JSON, whose digest is the `report_sha256`, cannot encode one, so the scanner shows each as its
escape before a name goes into a result. A name or a note that carries text of the folder is cut,
so a very long one cannot swell a report.
"""

import pytest

from yakiire.security.names import (
    ELLIPSIS,
    NAME_MAX,
    PATH_SHOWN_MAX,
    display_name,
    shorten,
    utf8_safe,
)

LONE_SURROGATE = "\udcff"


@pytest.mark.parametrize(
    "text",
    ["", " ", "\t", "\n", "scripts/run.sh", "café", "日本語", "\U0001f600", "a\\b"],
    ids=["empty", "blank", "tab", "newline", "path", "accent", "cjk", "emoji", "backslash"],
)
def test_text_that_encodes_as_utf8_is_left_as_it_is(text: str) -> None:
    assert utf8_safe(text) == text


def test_a_lone_surrogate_becomes_its_visible_escape() -> None:
    assert utf8_safe(f"a{LONE_SURROGATE}b") == "a\\udcffb"


@pytest.mark.parametrize(
    ("char", "shown"),
    [
        ("\ud800", "\\ud800"),
        ("\udbff", "\\udbff"),
        ("\udc00", "\\udc00"),
        ("\udfff", "\\udfff"),
    ],
)
def test_every_edge_of_the_surrogate_block_is_escaped(char: str, shown: str) -> None:
    assert utf8_safe(char) == shown


@pytest.mark.parametrize("char", ["\ud7ff", "\ue000"], ids=["just-below", "just-above"])
def test_the_code_points_next_to_the_block_are_not(char: str) -> None:
    assert utf8_safe(char) == char


def test_the_two_halves_of_a_pair_are_two_lone_surrogates() -> None:
    """In a Python string a real pair is one character; two separate halves are two lone ones."""
    assert utf8_safe("\ud83d\ude00") == "\\ud83d\\ude00"


def test_the_result_always_encodes() -> None:
    utf8_safe(f"x{LONE_SURROGATE}\ud800y").encode("utf-8")


def test_a_backslash_is_never_doubled() -> None:
    """Unlike `printable`, a name must stay the name: only what JSON cannot hold changes."""
    assert utf8_safe("a\\b") == "a\\b"


def test_a_very_long_name_with_surrogates_is_escaped_to_the_end() -> None:
    text = (LONE_SURROGATE + "a") * 100_000
    assert utf8_safe(text) == "\\udcffa" * 100_000


def test_name_max_is_a_name_of_a_hundred_and_twenty_eight_characters() -> None:
    assert NAME_MAX == 128


def test_the_path_that_was_asked_for_is_shown_up_to_five_hundred_and_twelve_characters() -> None:
    assert PATH_SHOWN_MAX == 512


def test_text_within_the_limit_is_kept_whole() -> None:
    assert shorten("abc", 3) == "abc"
    assert shorten("", 3) == ""


def test_text_one_over_the_limit_is_cut_and_ends_with_the_mark() -> None:
    assert shorten("abcd", 3) == "ab" + ELLIPSIS


def test_the_cut_text_is_exactly_the_limit_long() -> None:
    assert len(shorten("x" * 1_000_000, NAME_MAX)) == NAME_MAX


def test_the_default_limit_is_the_name_limit() -> None:
    assert shorten("x" * (NAME_MAX + 1)) == "x" * (NAME_MAX - 1) + ELLIPSIS
    assert shorten("x" * NAME_MAX) == "x" * NAME_MAX


def test_a_limit_of_one_keeps_only_the_mark() -> None:
    assert shorten("abc", 1) == ELLIPSIS
    assert shorten("a", 1) == "a"


@pytest.mark.parametrize("limit", [0, -1])
def test_a_limit_below_one_is_refused(limit: int) -> None:
    with pytest.raises(ValueError, match="limit must be at least 1"):
        shorten("abc", limit)


@pytest.mark.parametrize("blank", [" ", "\t", "\n"])
def test_blank_only_text_is_kept_or_cut_like_any_other(blank: str) -> None:
    assert shorten(blank, 3) == blank
    assert shorten(blank * 10, 3) == blank * 2 + ELLIPSIS


def test_a_shown_name_is_escaped_first_and_cut_after() -> None:
    """The cut is of what is shown, so the limit holds even when each character grows."""
    shown = display_name(LONE_SURROGATE * 100, 128)
    assert len(shown) == 128
    assert shown.startswith("\\udcff\\udcff")
    assert shown.endswith(ELLIPSIS)
    shown.encode("utf-8")


def test_a_shown_name_that_is_short_and_clean_is_the_name() -> None:
    assert display_name("scripts/run.sh") == "scripts/run.sh"
    assert display_name("") == ""


def test_a_shown_name_has_the_name_limit_by_default() -> None:
    assert len(display_name("n" * 1_000_000)) == NAME_MAX


def test_the_characters_beside_the_block_stay_as_they_are_in_text_that_needs_escaping() -> None:
    """A text that encodes is returned as it is, so the edges of the block are only tested by a
    text that holds a lone surrogate too: the escape then walks every character."""
    assert utf8_safe("\ud7ff\udc00\ue000") == "\ud7ff\\udc00\ue000"
    assert utf8_safe("\ud800\ue000") == "\\ud800\ue000"
    assert utf8_safe("\ud7ff\udfff") == "\ud7ff\\udfff"

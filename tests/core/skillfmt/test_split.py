"""split_frontmatter: the one splitter, so lint and scan agree on every line number."""

from dataclasses import FrozenInstanceError

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from yakiire.core.skillfmt.split import (
    DEFAULT_MAX_FRONTMATTER_BYTES,
    FrontmatterSplit,
    split_frontmatter,
)

LIMIT = 65_536


def test_a_well_formed_file_is_split_into_block_and_body() -> None:
    result = split_frontmatter("---\nname: x\ndescription: d\n---\nbody\n")
    assert result == FrontmatterSplit(
        status="ok",
        fm_text="name: x\ndescription: d\n",
        body_text="body\n",
        fm_first_line=2,
        fm_last_line=3,
        closing_line=4,
        body_first_line=5,
    )


def test_the_default_limit_is_64_kib() -> None:
    assert DEFAULT_MAX_FRONTMATTER_BYTES == LIMIT


def test_crlf_is_normalised_and_the_line_numbers_do_not_move() -> None:
    crlf = split_frontmatter("---\r\nname: x\r\n---\r\nbody\r\nmore\r\n")
    lf = split_frontmatter("---\nname: x\n---\nbody\nmore\n")
    assert crlf == lf
    assert crlf.fm_text == "name: x\n" and crlf.body_text == "body\nmore\n"
    assert (crlf.closing_line, crlf.body_first_line) == (3, 4)


def test_a_lone_carriage_return_is_not_a_line_break() -> None:
    result = split_frontmatter("---\na\rb\n---\n")
    assert result.fm_text == "a\rb\n"
    assert result.closing_line == 3


def test_other_unicode_line_separators_do_not_count_as_lines() -> None:
    result = split_frontmatter("---\na b\x0bc\x85d\n---\nbody")
    assert result.status == "ok"
    assert result.fm_text == "a b\x0bc\x85d\n"
    assert result.closing_line == 3


def test_an_empty_block_is_ok_and_ends_before_it_starts() -> None:
    result = split_frontmatter("---\n---\nbody")
    assert result.status == "ok"
    assert (result.fm_text, result.body_text) == ("", "body")
    assert (result.fm_first_line, result.fm_last_line) == (2, 1)
    assert (result.closing_line, result.body_first_line) == (2, 3)


def test_the_closing_line_may_have_trailing_spaces_the_opening_line_may_not() -> None:
    closed = split_frontmatter("---\nname: x\n---   \nbody")
    assert closed.status == "ok" and closed.closing_line == 3
    assert split_frontmatter("--- \nname: x\n---\n").status == "no_opening_delimiter"


@pytest.mark.parametrize("closer", [" ---", "\t---", "---\t", "----", "--- x", "-- -"])
def test_a_line_that_is_not_exactly_three_dashes_does_not_close_the_block(closer: str) -> None:
    assert split_frontmatter(f"---\nname: x\n{closer}\nbody\n").status == "unclosed"


def test_the_first_closing_line_wins() -> None:
    result = split_frontmatter("---\na: 1\n---\nb: 2\n---\nend\n")
    assert result.fm_text == "a: 1\n"
    assert result.body_text == "b: 2\n---\nend\n"
    assert result.closing_line == 3


def test_a_closing_line_with_nothing_after_it_has_an_empty_body() -> None:
    for text in ("---\na: 1\n---", "---\na: 1\n---\n"):
        result = split_frontmatter(text)
        assert result.status == "ok" and result.body_text == ""
        assert result.body_first_line == 4


@pytest.mark.parametrize("text", ["---\nname: x\n", "---\n", "---", "---\n\n\n"])
def test_a_block_that_never_closes_is_unclosed(text: str) -> None:
    result = split_frontmatter(text)
    assert result.status == "unclosed"
    assert result.fm_text == "" and result.body_text == ""
    assert result.fm_first_line == 2
    assert result.fm_last_line is None
    assert result.closing_line is None and result.body_first_line is None


def test_a_byte_order_mark_is_named_not_skipped() -> None:
    assert split_frontmatter("\ufeff---\nname: x\n---\n").status == "bom"
    assert split_frontmatter("\ufeff").status == "bom"


@pytest.mark.parametrize("text", ["", "\n---\nname: x\n---\n", "\r\n---\nname: x\n---\n", "\n"])
def test_an_empty_first_line_is_a_leading_blank_line(text: str) -> None:
    assert split_frontmatter(text).status == "leading_blank_line"


@pytest.mark.parametrize("opening", [" ---", "  ---", "\t---", " \t ---"])
def test_dashes_preceded_by_spaces_or_tabs_are_leading_whitespace(opening: str) -> None:
    assert split_frontmatter(f"{opening}\nname: x\n---\n").status == "leading_whitespace"


@pytest.mark.parametrize(
    "text",
    [
        "name: x\n---\n",
        "# Title\n",
        "--- \n---\n",
        "----\n---\n",
        "---x\n---\n",
        "  ---  \n---\n",
        "   \nfoo\n",
        "- - -\n",
    ],
)
def test_anything_else_is_no_opening_delimiter(text: str) -> None:
    assert split_frontmatter(text).status == "no_opening_delimiter"


def test_a_failed_opening_carries_no_text_and_no_lines() -> None:
    result = split_frontmatter("# Title\n---\nbody\n")
    assert result.fm_text == "" and result.body_text == ""
    assert result.fm_last_line is None
    assert result.closing_line is None and result.body_first_line is None


def test_a_block_of_exactly_the_limit_is_ok_and_one_more_byte_is_too_large() -> None:
    at_limit = split_frontmatter("---\n" + "a" * (LIMIT - 1) + "\n---\nbody\n")
    assert at_limit.status == "ok"
    assert len(at_limit.fm_text.encode("utf-8")) == LIMIT
    over = split_frontmatter("---\n" + "a" * LIMIT + "\n---\nbody\n")
    assert over.status == "too_large"
    assert len(over.fm_text.encode("utf-8")) == LIMIT + 1


def test_the_limit_counts_utf8_bytes_not_characters() -> None:
    fits = split_frontmatter("---\n" + "é" * 32_767 + "\n---\n")  # 65,534 + 1 newline
    assert fits.status == "ok"
    too_big = split_frontmatter("---\n" + "é" * 32_768 + "\n---\n")  # 65,536 + 1 newline
    assert too_big.status == "too_large"


def test_too_large_still_reports_the_lines_and_the_body() -> None:
    """The block is refused, but the body is locatable, so body rules can still run."""
    result = split_frontmatter("---\n" + "a: 1\n" * 3 + "---\nbody\n", max_frontmatter_bytes=10)
    assert result.status == "too_large"
    assert (result.fm_first_line, result.fm_last_line) == (2, 4)
    assert (result.closing_line, result.body_first_line) == (5, 6)
    assert result.body_text == "body\n"


def test_a_custom_limit_is_honoured() -> None:
    assert split_frontmatter("---\nname: x\n---\n", max_frontmatter_bytes=8).status == "ok"
    assert split_frontmatter("---\nname: x\n---\n", max_frontmatter_bytes=7).status == "too_large"
    assert split_frontmatter("---\n---\n", max_frontmatter_bytes=0).status == "ok"


def test_a_lone_surrogate_does_not_make_the_splitter_raise() -> None:
    result = split_frontmatter("---\n\ud800: 1\n---\n")
    assert result.status == "ok"


def test_the_result_is_frozen() -> None:
    result = split_frontmatter("---\nname: x\n---\n")
    for field in ("status", "fm_text", "body_text", "closing_line"):
        with pytest.raises(FrozenInstanceError):
            setattr(result, field, "other")


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=300))
def test_the_result_is_always_consistent_and_never_raises(text: str) -> None:
    result = split_frontmatter(text)
    assert result.fm_first_line == 2
    if result.status in ("ok", "too_large"):
        assert result.closing_line is not None and result.closing_line >= 2
        assert result.fm_last_line == result.closing_line - 1
        assert result.body_first_line == result.closing_line + 1
        normalised = text.replace("\r\n", "\n")
        assert result.fm_text.count("\n") == result.closing_line - 2
        assert normalised.startswith("---\n" + result.fm_text)
        assert normalised.endswith(result.body_text)
    else:
        assert result.fm_text == "" and result.body_text == ""
        assert result.fm_last_line is None
        assert result.closing_line is None and result.body_first_line is None

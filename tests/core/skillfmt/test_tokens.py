"""The token estimator and the line counter (S01 5.3, D-S01-7).

`estimate_tokens(text)` is `ceil(utf8_bytes / 4)`: no tokenizer and no network. The calibration
oracle is the spec's own: for `plug-skill` the listing text is 33 tokens and the body 27, against
the `~40` and `~30` that `claude plugin details` printed, which is within the 25% the spec accepts.
"""

import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.support.paths import FIXTURES
from yakiire.core.skillfmt.split import split_frontmatter
from yakiire.core.skillfmt.tokens import count_lines, estimate_tokens

CALIBRATION_TOLERANCE = 0.25  # S01 5.3: acceptance is within 25% of `claude plugin details`
PLUG_SKILL_DETAILS_LISTING_TOKENS = 40
PLUG_SKILL_DETAILS_BODY_TOKENS = 30


def _skill_md(name: str) -> str:
    return (FIXTURES / "skills" / name / "SKILL.md").read_text(encoding="utf-8")


def _frontmatter_value(fm_text: str, key: str) -> str:
    prefix = f"{key}: "
    (line,) = (line for line in fm_text.split("\n") if line.startswith(prefix))
    return line[len(prefix) :]


def _listing_text(name: str) -> str:
    fm_text = split_frontmatter(_skill_md(name)).fm_text
    return f"{_frontmatter_value(fm_text, 'name')}: {_frontmatter_value(fm_text, 'description')}"


# --- estimate_tokens ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", 0),
        ("a", 1),
        ("abcd", 1),
        ("abcde", 2),
        ("abcdefgh", 2),
        ("abcdefghi", 3),
        ("é", 1),  # two bytes
        ("日本", 2),  # six bytes
        ("\U0001f600" * 4, 4),  # sixteen bytes
        ("\n", 1),
    ],
)
def test_the_estimate_is_the_utf8_byte_count_divided_by_four_rounded_up(
    text: str, expected: int
) -> None:
    assert estimate_tokens(text) == expected


def test_a_lone_surrogate_is_counted_as_its_three_bytes_and_never_raises() -> None:
    assert estimate_tokens("\ud800") == 1
    assert estimate_tokens("\ud800" * 4) == 3


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=400))
def test_the_estimate_equals_ceil_of_the_byte_count_over_four(text: str) -> None:
    assert estimate_tokens(text) == math.ceil(len(text.encode("utf-8")) / 4)


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=200), st.text(max_size=200))
def test_p5_splitting_a_text_never_lowers_the_estimate(first: str, second: str) -> None:
    joined = estimate_tokens(first + second)
    assert joined <= estimate_tokens(first) + estimate_tokens(second)
    assert estimate_tokens(first) <= joined


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=200), st.text(max_size=200))
def test_p5_the_estimate_is_monotone_in_the_byte_length(first: str, second: str) -> None:
    shorter, longer = sorted((first, second), key=lambda t: len(t.encode("utf-8")))
    assert estimate_tokens(shorter) <= estimate_tokens(longer)


# --- the fixtures give the spec's numbers ---------------------------------------------------


def test_plug_skill_listing_text_is_131_bytes_and_33_tokens() -> None:
    listing = _listing_text("plug-skill")
    assert len(listing.encode("utf-8")) == 131
    assert estimate_tokens(listing) == 33


def test_plug_skill_body_is_106_bytes_4_lines_and_27_tokens() -> None:
    parts = split_frontmatter(_skill_md("plug-skill"))
    assert len(parts.body_text.encode("utf-8")) == 106
    assert count_lines(parts.body_text) == 4
    assert estimate_tokens(parts.body_text) == 27


def test_plug_skill_file_has_8_lines() -> None:
    assert count_lines(_skill_md("plug-skill")) == 8


def test_the_estimates_stay_within_25_percent_of_what_claude_plugin_details_printed() -> None:
    listing = estimate_tokens(_listing_text("plug-skill"))
    body = estimate_tokens(split_frontmatter(_skill_md("plug-skill")).body_text)
    listing_error = (
        abs(listing - PLUG_SKILL_DETAILS_LISTING_TOKENS) / PLUG_SKILL_DETAILS_LISTING_TOKENS
    )
    body_error = abs(body - PLUG_SKILL_DETAILS_BODY_TOKENS) / PLUG_SKILL_DETAILS_BODY_TOKENS
    assert listing_error <= CALIBRATION_TOLERANCE
    assert body_error <= CALIBRATION_TOLERANCE


def test_checking_api_health_listing_is_205_bytes_and_52_tokens() -> None:
    listing = _listing_text("checking-api-health")
    assert len(listing.encode("utf-8")) == 205
    assert estimate_tokens(listing) == 52


def test_checking_api_health_file_is_1251_bytes_42_lines_313_tokens() -> None:
    text = _skill_md("checking-api-health")
    assert len(text.encode("utf-8")) == 1251
    assert count_lines(text) == 42
    assert estimate_tokens(text) == 313


def test_checking_api_health_body_is_1019_bytes_38_lines_255_tokens() -> None:
    body = split_frontmatter(_skill_md("checking-api-health")).body_text
    assert len(body.encode("utf-8")) == 1019
    assert count_lines(body) == 38
    assert estimate_tokens(body) == 255


# --- count_lines ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a", 1),
        ("a\n", 1),
        ("a\nb", 2),
        ("a\nb\n", 2),
        ("\n", 1),
        ("\n\n", 2),
        ("a\n\nb\n", 3),
        ("", 1),  # the spec's formula: split gives one empty piece and there is no final newline
    ],
)
def test_the_line_count_is_the_split_length_less_a_final_newline(text: str, expected: int) -> None:
    assert count_lines(text) == expected


def test_crlf_lines_count_like_lf_lines() -> None:
    assert count_lines("a\r\nb\r\n") == count_lines("a\nb\n") == 2


@pytest.mark.parametrize("text", ["a\rb", "a\u2028b", "a\u2029b", "a\x0bb", "a\x0cb", "a\x85b"])
def test_only_a_line_feed_ends_a_line(text: str) -> None:
    assert count_lines(text) == 1


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=300))
def test_the_line_count_is_the_spec_formula_whatever_the_text(text: str) -> None:
    spec_formula = len(text.split("\n")) - (1 if text.endswith("\n") else 0)
    assert count_lines(text) == spec_formula


@settings(max_examples=100, deadline=None)
@given(st.text(alphabet=st.characters(blacklist_characters="\r"), max_size=300))
def test_the_line_count_is_the_same_before_and_after_crlf_normalisation(text: str) -> None:
    assert count_lines(text.replace("\n", "\r\n")) == count_lines(text)

"""S12 contract section 13: `scrub_external`, the scrubber of text from an outside scanner.

Text from SkillSpector is untrusted: it can hold a secret it quoted, a terminal escape or a
bidirectional override. `scrub_external` is total on `str` and returns text that is display-safe
(`security.extension.is_display_safe`): secrets redacted by `core.redact.redact_text`, then every
character that could drive a terminal shown as a visible escape by `core.terminal.printable`, with
backslashes doubled. At most `max_chars` characters are kept, cut AFTER the redaction so that a
secret that straddles the cut is redacted whole. Secret-shaped tokens are built at test time. The
code under test is imported inside the test bodies, so that each test fails on its own while the
module is absent.
"""

import time

import pytest

SIZE_LIMIT_SECONDS = 5.0


def _aws_key() -> str:
    return "AKIA" + "".join(chr(code) for code in range(ord("A"), ord("A") + 16))


def _github_token() -> str:
    return "gh" + "p_" + "0123456789" + "abcdefghijklmnopqrstuvwxyz"


@pytest.mark.parametrize(
    ("char", "shown"),
    [
        ("\x1b", "\\x1b"),
        ("\x00", "\\x00"),
        ("\x07", "\\x07"),
        ("\x7f", "\\x7f"),
        ("\x85", "\\x85"),
        ("\n", "\\n"),
        ("\r", "\\r"),
        ("\t", "\\t"),
        ("\u202e", "\\u202e"),
        ("\u200b", "\\u200b"),
        ("\u2028", "\\u2028"),
        ("\u2029", "\\u2029"),
        ("\U000e0041", "\\U000e0041"),
    ],
)
def test_a_character_that_drives_a_terminal_is_shown_as_a_visible_escape(
    char: str, shown: str
) -> None:
    from yakiire.security.extension import is_display_safe
    from yakiire.supplychain.output import scrub_external

    result = scrub_external(f"before{char}after")
    assert result == f"before{shown}after"
    assert is_display_safe(result)


def test_backslashes_are_doubled_so_text_cannot_pose_as_an_escape() -> None:
    from yakiire.supplychain.output import scrub_external

    assert scrub_external("a\\b") == "a\\\\b"
    assert scrub_external("\\x1b[31m") == "\\\\x1b[31m"


def test_plain_text_and_non_ascii_letters_are_kept() -> None:
    from yakiire.supplychain.output import scrub_external

    text = "Caf\u00e9 r\u00e9sum\u00e9 \u2713 plain message: a/b.py line 3"
    assert scrub_external(text) == text


def test_an_empty_string_stays_empty() -> None:
    from yakiire.supplychain.output import scrub_external

    assert scrub_external("") == ""


def test_the_text_is_cut_to_the_default_and_to_a_given_length() -> None:
    from yakiire.supplychain.output import scrub_external

    assert scrub_external("a" * 5000) == "a" * 2000
    assert scrub_external("abcdef", max_chars=3) == "abc"
    assert scrub_external("abc", max_chars=0) == ""
    assert scrub_external("abc", max_chars=3) == "abc"


def test_a_negative_length_is_a_value_error() -> None:
    from yakiire.supplychain.output import scrub_external

    with pytest.raises(ValueError, match="max_chars"):
        scrub_external("abc", max_chars=-1)


def test_a_secret_shaped_token_is_redacted() -> None:
    from yakiire.supplychain.output import scrub_external

    for token in (_aws_key(), _github_token()):
        result = scrub_external(f"found {token} in the file")
        assert token not in result
        assert result.startswith("found ") and result.endswith(" in the file")
        assert "<redacted" in result


def test_a_secret_that_straddles_the_cut_leaves_no_fragment() -> None:
    from yakiire.supplychain.output import scrub_external

    key = _aws_key()
    text = "x" * 90 + " " + key + " tail"
    result = scrub_external(text, max_chars=100)
    assert key[4:12] not in result
    assert result.startswith("x" * 90 + " ")
    assert "<redacted" in result


def test_the_cut_text_is_redacted_even_when_the_secret_is_all_of_it() -> None:
    from yakiire.supplychain.output import scrub_external

    token = _github_token()
    assert token not in scrub_external(token, max_chars=len(token))
    assert token[4:] not in scrub_external(token, max_chars=len(token) - 3)


def test_a_huge_string_is_handled_in_bounded_time_and_comes_back_short() -> None:
    from yakiire.security.extension import is_display_safe
    from yakiire.supplychain.output import scrub_external

    for size in (1_000_000, 10_000_000):
        text = "a" * size
        started = time.perf_counter()
        result = scrub_external(text)
        assert time.perf_counter() - started < SIZE_LIMIT_SECONDS
        assert len(result) <= 2000
        assert is_display_safe(result)
    assert scrub_external("a" * 1_000_000) == "a" * 2000


def test_lone_surrogates_are_shown_as_escapes() -> None:
    from yakiire.security.extension import is_display_safe
    from yakiire.supplychain.output import scrub_external

    result = scrub_external("a\ud800b\udfffc")
    assert result == "a\\ud800b\\udfffc"
    assert is_display_safe(result)


def test_a_mixture_of_hostile_content_comes_out_display_safe() -> None:
    from yakiire.security.extension import is_display_safe
    from yakiire.supplychain.output import scrub_external

    hostile = f"\x1b]0;title\x07 {_github_token()} \u202e\n\r\x00 \\ \ud800 end"
    result = scrub_external(hostile)
    assert is_display_safe(result)
    assert _github_token() not in result
    assert result.endswith(" end")

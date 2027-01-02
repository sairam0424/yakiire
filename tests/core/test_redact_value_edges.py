"""What R7 and R6 redact next to their exceptions.

R7 leaves a value that is exactly `true`, `false`, `null`, `none` or `nil`, and redacts a longer
value that only begins with one of those words. R6 redacts a token that has a header and a payload
whether or not a whole signature follows.
"""

import pytest

from yakiire.core.redact import REDACTED, redact_text

MARKER_WORDS = ("true", "false", "null", "none", "nil", "True", "NULL")


@pytest.mark.parametrize("word", MARKER_WORDS)
def test_a_value_that_only_begins_with_a_marker_word_is_redacted(word: str) -> None:
    value = word + "Kq7#vB2mZ"
    assert redact_text(f"password={value}") == f"password={REDACTED}"
    assert redact_text(f"secret: {value} end") == f"secret: {REDACTED} end"


@pytest.mark.parametrize("word", MARKER_WORDS)
def test_a_bare_marker_word_is_left_alone(word: str) -> None:
    for text in (f"password: {word}", f"password: {word} end"):
        assert redact_text(text) == text


@pytest.mark.parametrize("signature", ["", "abc"], ids=["no-signature", "cut-off-signature"])
def test_a_token_without_a_whole_signature_is_redacted(signature: str) -> None:
    # Two-letter runs shorter than R8's minimum length, so only R6 can recognise the token.
    header = "e" + "y" + "ab" * 10
    payload = "e" + "y" + "cd" * 10
    out = redact_text(f"sent {header}.{payload}.{signature} end")
    assert header not in out
    assert payload not in out
    assert out.startswith(f"sent {REDACTED}")

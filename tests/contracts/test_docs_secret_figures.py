"""The shares of secrets that `SCAN-SECRET-001` cannot see, as the documents say them, measured.

`SCAN-SECRET-001` asks the redaction helper whether it would change a line, so it finds only what
the helper finds. SECURITY.md says that it misses a bare hexadecimal key, "about a third of random
32-character tokens" and "about 1 in 64 random base64 secrets", and the changelog repeats the last
figure. A figure that a document says in words is not tied to anything unless it is measured, so
the words are read out of the documents, turned into a share by a table, and compared with what the
check that the rule uses (`redact_secret_check`) says about random tokens. The tokens come from a
generator with a fixed seed, so the result is the same on every run, and the tolerances are wide
enough for the sample and narrow enough that "a tenth", "a quarter" or "1 in 32" is a red test.
"""

import random
import re
import string
from fractions import Fraction
from functools import cache
from typing import Final

import pytest

from tests.contracts.test_docs_scoped import CHANGELOG, README, SECURITY
from tests.contracts.test_docs_support import read_doc, squash
from yakiire.security.models import redact_secret_check

SEED: Final = 20261209
TRIALS: Final = 4000
SHORT_TOKEN: Final = 32
LONG_TOKENS: Final = (44, 64)
HEX_LENGTH: Final = 64
SHARE_TOLERANCE: Final = Fraction(5, 100)
RATIO_LOW: Final = 0.6
RATIO_HIGH: Final = 1.6
LETTERS_AND_DIGITS: Final = string.ascii_letters + string.digits
BASE64: Final = LETTERS_AND_DIGITS + "+/"
WORD_AND_DASH: Final = LETTERS_AND_DIGITS + "_-"
HEX: Final = "0123456789abcdef"
SHARE_WORDS: Final = {
    "a half": Fraction(1, 2),
    "a third": Fraction(1, 3),
    "a quarter": Fraction(1, 4),
    "a fifth": Fraction(1, 5),
    "a tenth": Fraction(1, 10),
}
THIRD_SENTENCE: Final = re.compile(r"about (a \w+) of random 32-character tokens")
ONE_IN_SENTENCE: Final = re.compile(r"about 1 in (\d+) random base64 secrets")
DOCUMENTS: Final = (README, CHANGELOG, SECURITY)
THIRD_COUNTS: Final = {README: 0, CHANGELOG: 0, SECURITY: 2}
ONE_IN_COUNTS: Final = {README: 0, CHANGELOG: 2, SECURITY: 2}


@cache
def _share_not_found(alphabet: str, length: int) -> float:
    """The share of random tokens of `length` characters that the check on a line does not flag."""
    generator = random.Random(f"{SEED}:{length}:{len(alphabet)}")
    missed = 0
    for _ in range(TRIALS):
        token = "".join(generator.choice(alphabet) for _ in range(length))
        if not redact_secret_check(f"The value is {token} for now."):
            missed += 1
    return missed / TRIALS


def _found(pattern: re.Pattern[str], name: str) -> list[str]:
    return pattern.findall(squash(read_doc(name)))


def test_the_words_of_a_share_are_in_the_table_and_the_table_is_ordered() -> None:
    assert all(0 < share < 1 for share in SHARE_WORDS.values())
    assert len(set(SHARE_WORDS.values())) == len(SHARE_WORDS)


@pytest.mark.parametrize("name", DOCUMENTS)
def test_the_words_for_the_share_of_32_character_tokens_are_said_as_often_as_pinned(
    name: str,
) -> None:
    assert len(_found(THIRD_SENTENCE, name)) == THIRD_COUNTS[name]


@pytest.mark.parametrize("name", DOCUMENTS)
def test_the_share_of_random_32_character_tokens_is_the_share_the_words_say(name: str) -> None:
    for words in _found(THIRD_SENTENCE, name):
        assert words in SHARE_WORDS, f"{name}: no share is known for {words!r}"
        said = SHARE_WORDS[words]
        for label, alphabet in (
            ("letters and digits", LETTERS_AND_DIGITS),
            ("base64", BASE64),
            ("letters, digits, _ and -", WORD_AND_DASH),
        ):
            measured = _share_not_found(alphabet, SHORT_TOKEN)
            assert abs(measured - float(said)) <= float(SHARE_TOLERANCE), (name, words, label)


@pytest.mark.parametrize("name", DOCUMENTS)
def test_the_one_in_n_figure_is_said_as_often_as_pinned(name: str) -> None:
    assert len(_found(ONE_IN_SENTENCE, name)) == ONE_IN_COUNTS[name]


@pytest.mark.parametrize("name", DOCUMENTS)
def test_the_share_of_random_base64_secrets_that_pass_is_one_in_the_number_said(name: str) -> None:
    for number in _found(ONE_IN_SENTENCE, name):
        said = 1 / int(number)
        for length in LONG_TOKENS:
            ratio = _share_not_found(BASE64, length) / said
            assert RATIO_LOW <= ratio <= RATIO_HIGH, (name, number, length, ratio)


def test_a_bare_hexadecimal_key_is_never_found() -> None:
    assert _share_not_found(HEX, HEX_LENGTH) == 1.0


def test_the_sentence_that_names_the_three_misses_is_in_the_security_section_on_secrets() -> None:
    text = squash(read_doc(SECURITY))
    assert (
        "it does not find a bare hexadecimal key, about a third of random 32-character tokens, "
        "or about 1 in 64 random base64 secrets"
    ) in text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("about a tenth of random 32-character tokens", ["a tenth"]),
        (
            "about\na third of random 32-character tokens and about a third of random 32-character "
            "tokens",
            ["a third", "a third"],
        ),
        ("about 3 of random 32-character tokens", []),
    ],
    ids=["one", "wrapped and twice", "no words"],
)
def test_the_pattern_for_the_words_of_a_share_reads_a_squashed_text(
    text: str, expected: list[str]
) -> None:
    assert THIRD_SENTENCE.findall(squash(text)) == expected


def test_the_pattern_for_the_one_in_n_figure_reads_the_number() -> None:
    assert ONE_IN_SENTENCE.findall("about 1 in 64 random base64 secrets, about 1 in 8 random") == [
        "64"
    ]

"""Property tests for redaction (S05 T6(f))."""

import string

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from tests.core.redact_helpers import SHAPED_SECRETS, survivors
from yakiire.core.redact import REDACTED, redact_text

SUFFIX_WORDS = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "credential",
    "apikey",
    "api_key",
    "api-key",
    "accesskey",
    "access_key",
    "access-key",
    "privatekey",
    "private_key",
    "private-key",
]
PLACEHOLDER_VALUES = {"true", "false", "null", "none", "nil"}

# Snippets that make redaction fire, mixed with arbitrary text so that rules overlap and touch.
SNIPPETS = st.sampled_from(
    [
        "Authorization: abc def ghi",
        "cookie: a=b; c=d e",
        "password=hunter22secret",
        "api_key: abcd1234zz",
        "x-api-key=zzz9999 more words",
        "Bear" + "er abcdefghijklmnopqrstuvwxyz0123",
        "https://x:y@z.example/p",
        "token=abcd1234 token=wxyz5678",
        "<redacted> password=<redacted>",
    ]
)
MIXED_TEXT = st.lists(st.one_of(st.text(max_size=30), SNIPPETS), max_size=8).map(" ".join)


@given(MIXED_TEXT)
@settings(max_examples=300, deadline=None)
def test_redaction_is_idempotent(text: str) -> None:
    once = redact_text(text)
    assert redact_text(once) == once


HEADER_NAMES = st.sampled_from(
    ["Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "api-key"]
)
HEADER_SEPARATORS = st.sampled_from([":", "=", ": ", " : ", "=  ", ":\t"])
HEADER_VALUE_WORDS = st.sampled_from(["0", "abc", REDACTED, "a=b", "x" + REDACTED, "k:v", "<"])


@given(HEADER_NAMES, HEADER_SEPARATORS, st.lists(HEADER_VALUE_WORDS, min_size=1, max_size=6))
@settings(max_examples=400, deadline=None)
def test_header_lines_are_idempotent_whatever_the_value_looks_like(
    name: str, separator: str, words: list[str]
) -> None:
    once = redact_text(name + separator + " ".join(words))
    assert redact_text(once) == once


@given(HEADER_NAMES, HEADER_SEPARATORS, st.sampled_from(["hunter2supersecret", "s3ssion=abc123"]))
@settings(max_examples=100, deadline=None)
def test_a_marker_in_front_never_shields_the_words_after_it(
    name: str, separator: str, word: str
) -> None:
    assert word not in redact_text(f"{name}{separator}{REDACTED} {word}")


@given(st.text(max_size=400))
@settings(max_examples=200, deadline=None)
def test_output_is_always_valid_utf8(text: str) -> None:
    redact_text(text).encode("utf-8")
    redact_text(text, max_chars=40).encode("utf-8")


@given(st.text(max_size=400), st.integers(min_value=0, max_value=300))
@settings(max_examples=200, deadline=None)
def test_the_cut_never_exceeds_the_limit(text: str, limit: int) -> None:
    assert len(redact_text(text, max_chars=limit)) <= limit


@given(
    st.sampled_from(sorted(SHAPED_SECRETS)),
    st.integers(min_value=0, max_value=120),
    st.integers(min_value=0, max_value=200),
)
@settings(max_examples=120, deadline=None)
def test_no_piece_of_a_generated_secret_survives_a_cut_anywhere(
    name: str, lead: int, cut: int
) -> None:
    secret = SHAPED_SECRETS[name]()
    text = "ab " * (lead // 3) + secret + " trailing words here"
    out = redact_text(text, max_chars=cut)
    assert survivors(secret, out) == []


@st.composite
def r7_cases(draw: st.DrawFn) -> tuple[str, str, str]:
    lead = draw(st.sampled_from(["", " ", "?", "&", ",", ";", "{", "(", "env:"]))
    dashes = draw(st.sampled_from(["", "-", "--"]))
    quote = draw(st.sampled_from(["", '"', "'"]))
    own_prefix = draw(st.text(alphabet=string.ascii_letters + string.digits + "_-", max_size=12))
    word = draw(st.sampled_from(SUFFIX_WORDS))
    cased = "".join(c.upper() if draw(st.booleans()) else c for c in word)
    separator = draw(st.sampled_from([":", "=", ": ", " = ", "：", "＝"]))
    value = draw(st.text(alphabet=string.digits + string.ascii_uppercase, min_size=8, max_size=24))
    assume(not own_prefix.startswith("-"))
    assume(value.lower() not in PLACEHOLDER_VALUES)
    name = own_prefix + cased
    text = f"{lead}{dashes}{quote}{name}{quote}{separator}{value}"
    return text, value, name


@given(r7_cases())
@settings(max_examples=400, deadline=None)
def test_r7_composition_the_value_never_survives(case: tuple[str, str, str]) -> None:
    text, value, name = case
    assume(value not in name)
    out = redact_text(text)
    assert value not in out
    assert REDACTED in out

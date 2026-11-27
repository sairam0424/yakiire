"""Redaction oracles from S05 section 6 T6(f), plus behaviour tests for each rule."""

import random
import unicodedata

import pytest

from tests.core.redact_helpers import (
    ALNUM,
    SHAPED_SECRETS,
    aws_access_key,
    pem_block,
    pick,
    survivors,
    userinfo_url,
)
from yakiire.core.redact import (
    MAX_INPUT_CHARS,
    OVERSIZE,
    REDACT_MARGIN,
    REDACTED,
    RULES,
    redact_text,
)

# --- ordinary text must survive untouched ---------------------------------------------------------

ORDINARY = [
    "max_tokens=4000 tokenizer=porter num_tokens=12",
    "use sk-learn or sk-something-quite-long-here",
    "ghp_short and AKIA123",
    "git commit 3f786850e387550fdab836ed7e6dc881de23001b",
    "sha256 43b6a6ccd05d30187a02a4882ae3854577abd83cb2e759f02267a113a467c12d",
    "id 123e4567-e89b-12d3-a456-426614174000",
    "ssh://git@github.com/org/repo.git",
    "/Users/someone/Desktop/Example-Projects/scratch-notes/research-folder/build-spec",
    "a" * 80,
]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_is_unchanged(text: str) -> None:
    assert redact_text(text) == text


# --- R7: key=value vectors from the spec ----------------------------------------------------------

R7_REDACTED = [
    ("api_key=abcd1234", "abcd1234"),
    ("my_api_key=abcd1234", "abcd1234"),
    ("apiKey: xyz9abcd", "xyz9abcd"),
    ("DB_PASSWORD=hunter22", "hunter22"),
    ("_token=abcd1234zz", "abcd1234zz"),
    ("?user=bob&password=hunter2secret", "hunter2secret"),
    ("https://x.test/cb?client_id=abc123&client_secret=zzzz9999", "zzzz9999"),
    ('{"user":"bob","password":"hunter2secret"}', "hunter2secret"),
    ("DB=prod;PASSWORD=abcd1234", "abcd1234"),
    ("a=b,token=abcd1234zz", "abcd1234zz"),
    ("--password=hunter2secret", "hunter2secret"),
    ("--api-key=Tr0ub4dor3x", "Tr0ub4dor3x"),
    ("--token=abcd1234", "abcd1234"),
    ("env:PASSWORD=abcd1234", "abcd1234"),
    ("password=$DB_PASS&token=zzzzz9999", "zzzzz9999"),  # a placeholder first, a real secret second
]

R7_UNCHANGED = [
    "max_tokens=4000",
    "tokenizer=porter",
    "password_file=/etc/x",
    "secret_name=foo",
    "SECRET_ID=abc12345",
    "password=$DB_PASS",
    "token=true",
    "api_key=abc",
    "--max-tokens=4000",
    "__token__=abcd1234zz",
    "?user=bob&page=2&sort=name",
]


@pytest.mark.parametrize(("text", "secret"), R7_REDACTED)
def test_r7_redacts_and_the_value_is_gone(text: str, secret: str) -> None:
    out = redact_text(text)
    assert secret not in out
    assert REDACTED in out


@pytest.mark.parametrize("text", R7_UNCHANGED)
def test_r7_leaves_non_secrets_alone(text: str) -> None:
    assert redact_text(text) == text


def test_r7_keeps_the_key_name_and_separator() -> None:
    assert redact_text("db_password = hunter2secret") == f"db_password = {REDACTED}"
    assert redact_text("password: hunter22") == f"password: {REDACTED}"


# --- the other rules ----------------------------------------------------------------------------


def test_r1_terminated_pem_block() -> None:
    assert redact_text(f"before\n{pem_block()}\nafter") == f"before\n{REDACTED}\nafter"


def test_r1_unterminated_pem_runs_to_the_end() -> None:
    assert redact_text(f"key: {pem_block(terminated=False)}") == f"key: {REDACTED}"


def test_r2_header_keeps_its_name_and_hides_the_value() -> None:
    """Only the name survives: the separator goes with the value, so R2 cannot match it again."""
    assert redact_text("Authorization: abc123") == f"Authorization{REDACTED}"
    assert redact_text("x-api-key=zzz999") == f"x-api-key{REDACTED}"


def test_r2_two_token_values_are_both_hidden() -> None:
    assert redact_text("Authorization: Basic dXNlcjpwYXNz") == f"Authorization{REDACTED}"


# A value that already begins with the marker is NOT trusted: the words after it may be a real
# secret that was typed or pasted next to a marker. S12's scan defines a hit as
# `redact_text(line) != line`, so these lines must change.
R2_MARKER_BYPASS = [
    (f"Authorization: {REDACTED} hunter2supersecret", "hunter2supersecret"),
    (f"Cookie: {REDACTED} sessionid=abc123def456", "abc123def456"),
    (f"X-Api-Key: {REDACTED}notarealshape", "notarealshape"),
    (f"Proxy-Authorization={REDACTED} swordfish99words", "swordfish99words"),
]


@pytest.mark.parametrize(("text", "secret"), R2_MARKER_BYPASS)
def test_r2_does_not_trust_a_marker_already_in_the_value(text: str, secret: str) -> None:
    out = redact_text(text)
    assert secret not in out
    assert out != text


R2_LONG_VALUES = [
    "Authorization: abc def ghi",
    "AUTHORIZATION:0 0 0",
    "cookie: a b c d e f",
    "x-api-key=1 2 3 4",
    f"Set-Cookie: {REDACTED} {REDACTED} tail",
]


@pytest.mark.parametrize("text", R2_LONG_VALUES)
def test_r2_output_is_stable_when_redacted_again(text: str) -> None:
    """R2 hides at most two tokens, so a long value leaves words behind; a second pass must not
    swallow them (S05 T6(f) idempotence) and must not need a skip rule that a marker can abuse."""
    once = redact_text(text)
    assert redact_text(once) == once


def test_r3_bearer_keeps_the_scheme_word() -> None:
    token = pick("abcdefghijklmnop", 20)
    out = redact_text("use Bear" + "er " + token + " now")
    assert out == f"use Bearer {REDACTED} now"


def test_r3_short_bearer_value_is_not_a_secret() -> None:
    assert redact_text("Bearer short") == "Bearer short"


def test_r4_userinfo_password_is_hidden() -> None:
    out = redact_text(userinfo_url("s3cr3tvalue", scheme="postgres"))
    assert "s3cr3tvalue" not in out
    assert out.endswith("db.internal/app")


def test_r4_user_without_password_is_not_a_secret() -> None:
    assert redact_text("ssh://git@github.com/org/repo.git") == "ssh://git@github.com/org/repo.git"


def test_r4_long_password_is_hidden_at_every_cut() -> None:
    """R4 hides only the credentials; the host stays. Check the password, not the whole URL."""
    password = pick(ALNUM, 300)
    text = "x " * 30 + userinfo_url(password) + " tail"
    start = text.index(password)
    for cut in range(start - 3, start + len(password) + 3, 7):
        out = redact_text(text, max_chars=cut)
        assert survivors(password, out) == [], f"cut at {cut} leaked part of the password"
    assert survivors(password, redact_text(text)) == []


@pytest.mark.parametrize("name", sorted(SHAPED_SECRETS))
def test_shaped_secrets_are_redacted_in_context(name: str) -> None:
    secret = SHAPED_SECRETS[name]()
    out = redact_text(f"note {secret} end")
    assert survivors(secret, out) == []
    assert REDACTED in out


def test_r8_catches_a_high_entropy_blob() -> None:
    # 48 DISTINCT symbols: the entropy is log2(48) = 5.58 on every run, above R8's 4.5, and no "/"
    # is used because R8 deliberately leaves a token that starts with "/" alone (a file path).
    # Random picks made this test fail about 1 run in 60 (a leading "/" 1.7%, low entropy 0.03%).
    blob = "".join(random.SystemRandom().sample(ALNUM + "+", 48))
    out = redact_text(f"value {blob} done")
    assert blob not in out


def test_r8_ignores_a_low_entropy_long_token_and_paths() -> None:
    assert redact_text("a" * 64) == "a" * 64
    path = "/usr/local/lib/python3.13/site-packages/some_package_name_here"
    assert redact_text(path) == path


def test_the_rules_are_the_eight_of_the_spec_in_order() -> None:
    assert [rule.name for rule in RULES] == [
        "R1-pem",
        "R2-headers",
        "R3-bearer",
        "R4-userinfo",
        "R5-shapes",
        "R6-jwt",
        "R7-key-value",
        "R8-entropy",
    ]


# --- shadow copy: tricks that hide a secret from a naive scan -----------------------------------


def test_full_width_characters_do_not_hide_a_key_value_pair() -> None:
    out = redact_text("ｔｏｋｅｎ＝abcd1234zz")
    assert "abcd1234zz" not in out


def test_zero_width_characters_inside_a_secret_do_not_hide_it() -> None:
    secret = "gh" + "p_" + pick("abcdefghij0123456789ABCDEFGHIJ", 36)
    zero_width_space, word_joiner = chr(0x200B), chr(0x2060)
    hidden = secret[:10] + zero_width_space + secret[10:20] + word_joiner + secret[20:]
    out = redact_text(f"x {hidden} y")
    assert survivors(secret, out, size=8) == []
    assert out == f"x {REDACTED} y"


def test_text_outside_a_secret_is_preserved_across_expanding_characters() -> None:
    """Ligatures expand under NFKC; offsets must still map the secret back correctly."""
    out = redact_text("ﬁ ﬂ token=abcd1234zz ﬃ end")
    assert out == f"ﬁ ﬂ token={REDACTED} ﬃ end"


# --- size limits and the cut --------------------------------------------------------------------


def test_over_one_mebibyte_is_refused_not_scanned() -> None:
    assert redact_text("a" * (MAX_INPUT_CHARS + 1)) == OVERSIZE


def test_exactly_one_mebibyte_is_still_processed() -> None:
    assert redact_text("a" * MAX_INPUT_CHARS) == "a" * MAX_INPUT_CHARS


@pytest.mark.parametrize("name", sorted(SHAPED_SECRETS))
def test_no_piece_of_a_secret_survives_at_any_cut_index(name: str) -> None:
    """Redact before truncate: cut the output at every position around the secret."""
    secret = SHAPED_SECRETS[name]()
    lead = "x " * 30
    text = f"{lead}{secret} and some trailing words"
    start = len(lead)
    for cut in range(start - 2, start + len(secret) + 4):
        out = redact_text(text, max_chars=cut)
        assert len(out) <= cut
        assert survivors(secret, out) == [], f"cut at {cut} leaked part of the secret"


def test_a_secret_longer_than_the_margin_cannot_leak_through_the_cut() -> None:
    """A 900-character URL password is legal for R4 and longer than the 512-character margin.

    The input is pre-sliced to max_chars + margin before redaction. If the slice ends inside the
    password there is no closing '@', so R4 cannot match the fragment; the fragment then sits
    before the final cut and survives. The slice must therefore never end inside a token.
    """
    # Two letters only: low entropy, so the entropy rule R8 cannot rescue a fragment of it.
    password = pick("ab", 900)
    text = "x" * 50 + " " + userinfo_url(password, host="host/db") + " tail"
    out = redact_text(text, max_chars=100)
    assert survivors(password, out) == []


def test_a_long_jwt_cannot_leak_through_the_cut() -> None:
    # Low-entropy parts (two letters) so that only rule R6, not R8, can recognise it.
    token = "e" + "y" + pick("ab", 700) + ".e" + "y" + pick("ab", 700) + "." + pick("ab", 40)
    out = redact_text("hdr " + token + " tail", max_chars=50)
    assert survivors(token, out) == []


def test_a_shrinking_redaction_before_the_cut_cannot_expose_a_truncated_secret() -> None:
    """A long PEM block shrinks to a marker, pulling a half-cut token inside the final limit."""
    max_chars = 300
    slice_end = max_chars + REDACT_MARGIN
    pem = pem_block(body_length=600)  # terminated inside the slice, then shrinks to one marker
    token = "gh" + "p_" + pick("abcdefghij0123456789ABCDEFGHIJ", 36)
    inside_the_slice = 21  # how many characters of the token fit before the pre-slice ends
    filler = "z" * (slice_end - len(pem) - inside_the_slice - 2)
    text = pem + " " + filler + " " + token
    token_start = text.index(token)
    assert token_start < slice_end < token_start + len(token), "the setup must cut the token"
    out = redact_text(text, max_chars=max_chars)
    assert survivors(token, out) == []


# --- audit finding: a secret hidden behind an invisible character --------------------------------

INVISIBLE = [
    0x00AD, 0x200E, 0x200F, 0x2061, 0x2064, 0x202A, 0x202C, 0x2066, 0x180B, 0x180E,
    0x061C, 0x034F, 0xFE0F, 0xE0020, 0x3164, 0xFFA0, 0xE0100,
]  # fmt: skip


def hide_one(secret: str, code_point: int) -> str:
    return secret[:10] + chr(code_point) + secret[10:]


@pytest.mark.parametrize("code_point", INVISIBLE, ids=lambda cp: f"U+{cp:04X}")
def test_an_invisible_character_inside_a_key_does_not_hide_it(code_point: int) -> None:
    secret = aws_access_key()
    out = redact_text(f"key {hide_one(secret, code_point)} end")
    assert survivors(secret, out, size=8) == []


def test_no_format_character_hides_a_key() -> None:
    """Every code point of Unicode category Cf (format), not a hand-picked few."""
    secret = aws_access_key()
    format_characters = [cp for cp in range(0x110000) if unicodedata.category(chr(cp)) == "Cf"]
    assert len(format_characters) > 100
    leaked = [
        f"U+{cp:04X}"
        for cp in format_characters
        if survivors(secret, redact_text(f"key {hide_one(secret, cp)} end"), size=8)
    ]
    assert leaked == []


def test_ordinary_text_with_a_soft_hyphen_still_reads_the_same_outside_a_secret() -> None:
    text = "co\u00adoperate with the team"
    assert redact_text(text) == text  # only detection looks through the character; the text stays

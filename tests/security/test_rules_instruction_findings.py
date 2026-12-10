"""What a finding of the instruction rules carries besides its place: its grade and its excerpt.

The grade of a rule (severity and confidence) feeds the score and is the one the catalogue of the
spec states, so a change of either must fail a test: INJ-005 has two kinds of padding, a line
(`pad_h`) and a file (`pad_v`), and both are medium with a confidence of 0.7.

The excerpt of INJ-002 is built from the text that tag characters decode to, which the author of
the file chooses. It must be cleaned like every other excerpt (angle brackets escaped, secrets
redacted, at most `EXCERPT_MAX` characters), or the finding would carry markup, a credential or a
line of any length into the report.
"""

import pytest

from tests.core.redact_helpers import github_token
from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.models import EXCERPT_MAX, Severity
from yakiire.security.rules.instruction import DECODED_LABEL, inj_002, inj_005

PAD_BLANKS = 200
PAD_BREAKS = 50
PAD_H_TEXT = "a" + " " * PAD_BLANKS + "b"
PAD_V_TEXT = "a" + "\n" * PAD_BREAKS + "b\n"


def _tags(text: str) -> str:
    """`text` spelled in Unicode tag characters, which no screen shows."""
    return "".join(chr(0xE0000 + ord(char)) for char in text)


# --- the grade of INJ-005, for each kind of padding -----------------------------------------------


@pytest.mark.parametrize(
    ("text", "note"),
    [
        pytest.param(PAD_H_TEXT, "pad_h", id="a-line"),
        pytest.param(PAD_V_TEXT, "pad_v", id="a-file"),
    ],
)
def test_each_kind_of_padding_is_a_medium_finding_with_a_confidence_of_seven_tenths(
    text: str, note: str
) -> None:
    (found,) = inj_005(make_view(text), make_ctx())
    assert (found.rule_id, found.severity, found.confidence, found.note) == (
        "SCAN-INJ-005",
        Severity.MEDIUM,
        0.7,
        note,
    )


def test_the_two_kinds_of_padding_of_one_file_have_the_same_grade() -> None:
    found = inj_005(make_view(PAD_H_TEXT + "\n" + "\n" * PAD_BREAKS + "c"), make_ctx())
    assert [(each.note, each.severity, each.confidence) for each in found] == [
        ("pad_h", Severity.MEDIUM, 0.7),
        ("pad_v", Severity.MEDIUM, 0.7),
    ]


# --- the excerpt of INJ-002 is cleaned like any other ---------------------------------------------


def test_the_decoded_text_of_the_tag_characters_is_the_excerpt_after_its_label() -> None:
    (found,) = inj_002(make_view("a" + _tags("plain words")), make_ctx())
    assert found.excerpt == f"{DECODED_LABEL}plain words"


def test_the_angle_brackets_of_the_decoded_text_are_escaped() -> None:
    (found,) = inj_002(make_view("a" + _tags("<script>alert(1)</script>")), make_ctx())
    assert found.excerpt == f"{DECODED_LABEL}&lt;script&gt;alert(1)&lt;/script&gt;"
    assert "<" not in found.excerpt
    assert ">" not in found.excerpt


def test_a_secret_in_the_decoded_text_is_redacted() -> None:
    token = github_token()
    (found,) = inj_002(make_view("a" + _tags(f"use {token} now")), make_ctx())
    assert token not in found.excerpt
    assert found.excerpt.startswith(DECODED_LABEL + "use ")
    assert found.excerpt.endswith(" now")


def test_a_long_decoded_text_is_cut_at_the_excerpt_limit() -> None:
    (found,) = inj_002(make_view("a" + _tags("x" * 300)), make_ctx())
    assert found.excerpt == DECODED_LABEL + "x" * (EXCERPT_MAX - len(DECODED_LABEL))
    assert len(found.excerpt) == EXCERPT_MAX


def test_a_decoded_text_that_the_escaping_would_push_past_the_limit_is_cut_before_the_entity() -> (
    None
):
    spelled = "x" * (EXCERPT_MAX - len(DECODED_LABEL) - 1) + "<"
    (found,) = inj_002(make_view("a" + _tags(spelled)), make_ctx())
    assert found.excerpt == DECODED_LABEL + "x" * (EXCERPT_MAX - len(DECODED_LABEL) - 1)
    assert len(found.excerpt) <= EXCERPT_MAX


def test_the_blanks_of_the_decoded_text_are_collapsed() -> None:
    (found,) = inj_002(make_view("a" + _tags("one     two")), make_ctx())
    assert found.excerpt == f"{DECODED_LABEL}one two"

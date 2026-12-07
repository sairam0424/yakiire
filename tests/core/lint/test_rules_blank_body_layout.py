"""Blanks in the body, the listing and the names of links: one blank, one tab, one newline, and
blanks around a good value (S01 5.4, SK-BODY-001 to SK-BODY-004 and SK-LAY-001 to SK-LAY-003).

A blank line is a line (SK-BODY-001) and a blank byte is a byte of the estimate (SK-BODY-002,
SK-BODY-004), while a body of nothing but blanks has nothing to read (SK-BODY-003). The layout
rules show the name of a link and its target as the folder lists them: a blank is neither cut nor
trimmed. Every case pins the whole finding: message, position, hint and data.
"""

import json

import pytest

from tests.core.lint.helpers import (
    check_of,
    context,
    facts_of,
    lint_text,
    shape,
    skill_text,
)
from yakiire.core.lint.models import Finding, SkillResult
from yakiire.core.lint.rules.layout import lay_003
from yakiire.core.skillfmt.constants import (
    MAX_BODY_TOKENS,
    MAX_SKILL_LINES_EXCLUSIVE,
    STAGE1_TARGET_TOKENS,
    STAGE1_WARN_TOKENS,
)
from yakiire.core.skillfmt.tree import LinkStatus, SkillTree, TreeLink

FRONT = "---\nname: demo\ndescription: Use when the user asks for a demo.\n---\n"
FRONT_LINES = 4
NO_BREAK_SPACE = "\u00a0"
EM_SPACE = "\u2003"
BLANK_LINES = {"a newline": "\n", "a space": " \n", "a tab": "\t\n"}
BLANKS = {"a space": " ", "a tab": "\t", "a newline": "\n"}
BLANK_VALUES = list(BLANKS.values())
BLANK_IDS = list(BLANKS)
BYTES_PER_TOKEN = 4
LINES_HINT = "move detail into files under references/ and link them from the body"
TOKENS_HINT = "cut repeated text and move reference material into references/"
EMPTY_BODY_HINT = "write the steps of the procedure under the frontmatter"
LISTING_HINT = "shorten the description and when_to_use"


def _body(body: str, *select: str) -> SkillResult:
    return lint_text(skill_text("name: demo\ndescription: Use when asked.", body), *select)


# --- SK-BODY-001: a blank line is a line -------------------------------------------------------


@pytest.mark.parametrize("filler", list(BLANK_LINES.values()), ids=list(BLANK_LINES))
def test_499_blank_lines_pass_and_500_fail(filler: str) -> None:
    total = MAX_SKILL_LINES_EXCLUSIVE
    assert lint_text(FRONT + filler * (total - 1 - FRONT_LINES), "SK-BODY-001").findings == ()
    (item,) = lint_text(FRONT + filler * (total - FRONT_LINES), "SK-BODY-001").findings
    assert shape(item) == (
        "SK-BODY-001",
        "warn",
        "SKILL.md has 500 lines; it must have fewer than 500",
        1,
        1,
        LINES_HINT,
        {"reason": "too_many_lines", "lines": 500, "limit": 500},
    )


@pytest.mark.parametrize("tail", [" ", "\t"], ids=["a space", "a tab"])
def test_a_last_line_of_one_blank_without_a_newline_is_a_line(tail: str) -> None:
    text = FRONT + "x\n" * (MAX_SKILL_LINES_EXCLUSIVE - 1 - FRONT_LINES - 1)
    assert lint_text(text + "x\n", "SK-BODY-001").findings == ()
    assert lint_text(text + tail, "SK-BODY-001").findings == ()
    assert [
        item.data["lines"] for item in lint_text(text + "x\n" + tail, "SK-BODY-001").findings
    ] == [500]


@pytest.mark.parametrize("text", [" ", "\t", "\n"], ids=BLANK_IDS)
def test_a_file_of_one_blank_is_far_below_the_line_limit(text: str) -> None:
    result = lint_text(text, "SK-BODY-001")
    assert result.findings == ()
    assert check_of(result, "SK-BODY-001").status == "pass"


# --- SK-BODY-002: a blank byte is a byte of the estimate ---------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_body_of_20000_blanks_is_5000_tokens_and_one_more_fails(blank: str) -> None:
    limit_bytes = BYTES_PER_TOKEN * MAX_BODY_TOKENS
    assert _body(blank * limit_bytes, "SK-BODY-002").findings == ()
    (item,) = _body(blank * (limit_bytes + 1), "SK-BODY-002").findings
    assert shape(item) == (
        "SK-BODY-002",
        "warn",
        "the body is about 5,001 tokens; the limit is 5,000",
        1,
        1,
        TOKENS_HINT,
        {"reason": "too_many_tokens", "tokens": 5001, "limit": 5000},
    )


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_body_of_one_blank_is_few_tokens(blank: str) -> None:
    result = _body(blank, "SK-BODY-002")
    assert result.findings == ()
    assert check_of(result, "SK-BODY-002").status == "pass"


# --- SK-BODY-003: a body of blanks is empty ----------------------------------------------------

EMPTY_BODY = (
    "SK-BODY-003",
    "warn",
    "the body is empty",
    1,
    1,
    EMPTY_BODY_HINT,
    {"reason": "empty_body"},
)


@pytest.mark.parametrize(
    "body",
    [
        " ",
        "\t",
        "\n",
        "\r\n",
        "  \t  ",
        " \n\t\n ",
        NO_BREAK_SPACE,
        EM_SPACE,
        "\n" + EM_SPACE + "\n",
    ],
    ids=[
        "space",
        "tab",
        "newline",
        "CRLF",
        "mixed in one line",
        "mixed in lines",
        "no-break space",
        "em space",
        "em space between newlines",
    ],
)
def test_a_body_of_nothing_but_blanks_is_empty(body: str) -> None:
    (item,) = _body(body, "SK-BODY-003").findings
    assert shape(item) == EMPTY_BODY
    assert item.blocking is False


@pytest.mark.parametrize(
    "body",
    [" x", "x ", "\tx", "x\t", "\nx", "x\n", " \n x \n ", "\t\n\t#\n", " <!-- note --> "],
)
def test_a_body_with_one_character_that_is_not_blank_beside_blanks_is_not_empty(body: str) -> None:
    result = _body(body, "SK-BODY-003")
    assert result.findings == ()
    assert check_of(result, "SK-BODY-003").status == "pass"


# --- SK-BODY-004: the blanks of a description are part of the listing --------------------------


def _listing(description: str) -> SkillResult:
    block = f"name: demo\ndescription: {json.dumps(description)}"
    return lint_text(skill_text(block), "SK-BODY-004")


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_description_of_one_blank_is_a_short_listing(blank: str) -> None:
    result = _listing(blank)
    assert result.findings == ()
    assert check_of(result, "SK-BODY-004").status == "pass"


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_description_of_many_blanks_is_a_long_listing(blank: str) -> None:
    (info,) = _listing(blank * 500).findings
    assert shape(info) == (
        "SK-BODY-004",
        "info",
        "the name and description take about 127 tokens in every session; the target is 100",
        3,
        1,
        LISTING_HINT,
        {"reason": "stage1_over_target", "tokens": 127, "limit": STAGE1_TARGET_TOKENS},
    )
    (warn,) = _listing(blank * 600).findings
    assert shape(warn) == (
        "SK-BODY-004",
        "warn",
        "the name and description take about 152 tokens in every session; the limit is 150",
        3,
        1,
        LISTING_HINT,
        {"reason": "stage1_over_limit", "tokens": 152, "limit": STAGE1_WARN_TOKENS},
    )


# --- SK-LAY-001 to SK-LAY-003 -----------------------------------------------------------------


@pytest.mark.parametrize("text", [" ", "\t", "\n"], ids=BLANK_IDS)
def test_a_skill_file_of_one_blank_has_no_layout_problem(text: str) -> None:
    result = lint_text(text, "SK-LAY")
    assert result.findings == ()
    assert [check_of(result, rule).status for rule in ("SK-LAY-001", "SK-LAY-002")] == ["pass"] * 2


def _link_findings(link: TreeLink) -> list[Finding]:
    tree = SkillTree(files=(), dirs=(), symlinks=(link,), special=(), truncated=False)
    return list(lay_003(facts_of(FRONT + "x\n", tree=tree), context(select=("SK-LAY",))))


@pytest.mark.parametrize(
    "status, severity, message, hint",
    [
        (
            "escapes_root",
            "warn",
            "the link {name} leads outside the skill folder",
            "copy the file into the skill folder instead of linking to it",
        ),
        (
            "dangling",
            "error",
            "the link {name} points to nothing",
            "remove the link, or restore the file it points to",
        ),
        ("loop", "error", "the link {name} is part of a loop of links", "remove the link"),
    ],
)
@pytest.mark.parametrize(
    "rel, target",
    [(" ", "\t"), ("\t", " "), ("\n", "\n"), (" a ", " b "), ("a\tb", "c\nd")],
)
def test_a_link_is_shown_with_its_blanks_as_the_folder_lists_it(
    status: LinkStatus, severity: str, message: str, hint: str, rel: str, target: str
) -> None:
    (item,) = _link_findings(TreeLink(rel, target, status))
    assert shape(item) == (
        "SK-LAY-003",
        severity,
        message.format(name=rel),
        1,
        1,
        hint,
        {"reason": status, "target": target},
    )
    assert item.file == rel

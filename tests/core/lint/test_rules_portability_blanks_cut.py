"""The portability rules on blank input and on text that is cut (S01 5.4, SK-PORT-001 to
SK-PORT-004 and SK-SCRIPT-001).

A blank (one space, one tab, one newline, a text of nothing else, blanks around or inside a good
value) is never a finding of its own and never trimmed away from a place that counts: a column
counts a tab as one character, and a key that is only blank is shown as the blank it is. A piece of
the author's text that a rule shows (a key, a path of a user, a phrase that goes out of date, the
file of a script) is cut to 80 characters and ended with `...` in the message and in every field of
`data`: 80 are shown whole and 81 are cut.
"""

from pathlib import Path

import pytest

from tests.core.lint.folders import Files, lint_body
from tests.core.lint.helpers import (
    context,
    facts_with_frontmatter,
    lint_text,
    shape,
    skill_text,
)
from yakiire.core.lint.models import SkillResult
from yakiire.core.lint.rules.portability import port_001

SHOWN = 80
FAR_OVER = 300
BOUNDARY = [SHOWN - 1, SHOWN, SHOWN + 1, FAR_OVER]
BLANKS = {"a space": " ", "a tab": "\t", "a newline": "\n"}
BLANK_VALUES = list(BLANKS.values())
BLANK_IDS = list(BLANKS)
FM = "name: demo\ndescription: Use when the user asks for a demo."
BODY_START = 5
KEY_HINT = "remove the key, or move it under metadata"


def _shown(text: str) -> str:
    """What a text is shown as: whole up to 80 characters, else its first 80 and `...`."""
    return text if len(text) <= SHOWN else text[:SHOWN] + "..."


def _body(body: str, rule: str) -> SkillResult:
    return lint_text(skill_text(FM, body), rule)


# --- blanks: SK-PORT-001 ---------------------------------------------------------------------


def test_a_key_that_is_only_blank_is_a_key_and_is_shown_as_it_is() -> None:
    values: dict[str, object] = {
        "name": "demo",
        "description": "d",
        " ": 1,
        "\t": 2,
        "\n": 3,
        "": 4,
    }
    found = list(port_001(facts_with_frontmatter(values), context(targets=("claude-code",))))
    assert [shape(item) for item in found] == [
        (
            "SK-PORT-001",
            "warn",
            f'the key "{key}" is not accepted by claude-code',
            2,
            1,
            KEY_HINT,
            {"reason": "key_not_allowed", "key": key, "targets": ("claude-code",)},
        )
        for key in (" ", "\t", "\n", "")
    ]


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["a space", "a tab"])
def test_a_key_with_blanks_inside_is_not_the_field_without_them(blank: str) -> None:
    values: dict[str, object] = {"name": "demo", "description": "d", f"argument{blank}hint": 1}
    (item,) = port_001(facts_with_frontmatter(values), context(targets=("claude-code",)))
    assert dict(item.data)["key"] == f"argument{blank}hint"


# --- blanks: SK-PORT-002 ---------------------------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_text_of_blanks_has_no_path_in_it(blank: str) -> None:
    for body in (blank, blank * 50, blank * 5_000):
        assert _body(body, "SK-PORT-002").findings == ()


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["a space", "a tab"])
def test_blanks_before_a_user_path_are_columns_and_blanks_after_are_not_in_it(blank: str) -> None:
    (item,) = _body(f"{blank}{blank}/Users/ada{blank}tail\n", "SK-PORT-002").findings
    assert (item.col, dict(item.data)["path"]) == (3, "/Users/ada")


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["a space", "a tab"])
def test_a_user_name_of_blanks_is_no_name(blank: str) -> None:
    assert (
        _body(f"/Users/{blank}\n/home/{blank}\nC:\\Users\\{blank}\n", "SK-PORT-002").findings == ()
    )


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["a space", "a tab"])
def test_a_tilde_slash_followed_by_blanks_is_still_a_home_path(blank: str) -> None:
    (item,) = _body(f"~/{blank}\n", "SK-PORT-002").findings
    assert (item.severity, item.col, dict(item.data)) == ("info", 1, {"reason": "home_path"})


# --- blanks: SK-PORT-003 ---------------------------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_code_block_of_blanks_has_no_command(blank: str) -> None:
    assert _body(f"```\n{blank * 50}\n```\n", "SK-PORT-003").findings == ()
    assert _body(f"    {blank * 50}\n", "SK-PORT-003").findings == ()
    assert _body(blank * 5_000, "SK-PORT-003").findings == ()


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["a space", "a tab"])
def test_a_prompt_with_nothing_after_it_is_no_command(blank: str) -> None:
    assert _body(f"```\n${blank}\n$\n```\n", "SK-PORT-003").findings == ()


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["a space", "a tab"])
def test_blanks_between_the_prompt_and_the_command_are_allowed(blank: str) -> None:
    (item,) = _body(f"```\n{blank}${blank}{blank}brew install x\n```\n", "SK-PORT-003").findings
    assert (item.line, item.col, dict(item.data)["command"]) == (BODY_START + 1, 2, "brew")


def test_a_command_with_nothing_after_the_blank_is_a_command() -> None:
    assert len(_body("```\nbrew \n```\n", "SK-PORT-003").findings) == 1
    assert len(_body("```\nbrew\t\n```\n", "SK-PORT-003").findings) == 1
    assert _body("```\nbrew\n```\n", "SK-PORT-003").findings == ()


# --- blanks: SK-PORT-004 ---------------------------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_body_of_blanks_has_nothing_that_goes_out_of_date(blank: str) -> None:
    for body in (blank, blank * 50, blank * 5_000):
        assert _body(body, "SK-PORT-004").findings == ()


@pytest.mark.parametrize("blank", [" ", "\t", "  \t "], ids=["space", "tab", "mixed"])
def test_blanks_inside_the_phrase_are_part_of_what_is_shown(blank: str) -> None:
    phrase = f"before{blank}2026"
    (item,) = _body(f"{phrase}\n", "SK-PORT-004").findings
    assert item.message == f"{phrase} will go out of date"
    assert dict(item.data)["text"] == phrase


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["a space", "a tab"])
def test_blank_lines_in_a_details_block_and_a_section_change_nothing(blank: str) -> None:
    body = (
        f"<details>\n{blank}\ncurrently\n{blank}\n</details>\n"
        f"## Old patterns\n{blank}\ncurrently\n{blank}\n## Next\ncurrently\n"
    )
    assert [item.line for item in _body(body, "SK-PORT-004").findings] == [BODY_START + 10]


@pytest.mark.parametrize("blank", [" ", "\t", " \t "], ids=["space", "tab", "mixed"])
def test_blanks_around_and_inside_the_old_patterns_heading_are_allowed(blank: str) -> None:
    for heading in (
        f"##{blank}Old{blank}patterns{blank}",
        f"   ##{blank}Old patterns{blank}##{blank}",
        f"##{blank}Old patterns:{blank}",
    ):
        body = f"{heading}\ncurrently\n"
        assert _body(body, "SK-PORT-004").findings == (), heading


def test_a_heading_with_nothing_but_the_hashes_is_not_the_old_patterns_heading() -> None:
    assert len(_body("##\ncurrently\n", "SK-PORT-004").findings) == 1
    assert len(_body("## \ncurrently\n", "SK-PORT-004").findings) == 1


# --- blanks: SK-SCRIPT-001 -------------------------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_script_of_blanks_has_no_prompt(tmp_path: Path, blank: str) -> None:
    files: Files = {"scripts/a.sh": blank, "scripts/b.sh": blank * 50, "scripts/c.sh": ""}
    assert lint_body(tmp_path, "x\n", "SK-SCRIPT-001", files=files).findings == ()


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["a space", "a tab"])
def test_blanks_before_a_prompt_are_columns(tmp_path: Path, blank: str) -> None:
    files: Files = {"scripts/a.py": f"{blank}{blank}{blank}input()\n"}
    (item,) = lint_body(tmp_path, "x\n", "SK-SCRIPT-001", files=files).findings
    assert (item.line, item.col) == (1, 4)


# --- cut text: SK-PORT-001 -------------------------------------------------------------------


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_key_is_cut_in_the_message_and_in_the_data(length: int) -> None:
    key = "k" * length
    result = lint_text(skill_text(f"{FM}\n{key}: x"), "SK-PORT-001", targets=("claude-code",))
    (item,) = result.findings
    assert item.message == f'the key "{_shown(key)}" is not accepted by claude-code'
    assert dict(item.data) == {
        "reason": "key_not_allowed",
        "key": _shown(key),
        "targets": ("claude-code",),
    }


# --- cut text: SK-PORT-002 -------------------------------------------------------------------


@pytest.mark.parametrize("length", BOUNDARY)
@pytest.mark.parametrize("head", ["/Users/", "/home/", "C:\\Users\\"])
def test_a_path_of_a_user_is_cut_in_the_message_and_in_the_data(length: int, head: str) -> None:
    path = head + "u" * (length - len(head))
    (item,) = _body(f"{path}\n", "SK-PORT-002").findings
    assert item.message == f"{_shown(path)} is an absolute path of one user"
    assert dict(item.data) == {"reason": "absolute_path", "path": _shown(path)}


# --- cut text: SK-PORT-004 -------------------------------------------------------------------


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_phrase_that_goes_out_of_date_is_cut_in_the_message_and_in_the_data(
    length: int,
) -> None:
    phrase = "before" + " " * (length - len("before") - len("2026")) + "2026"
    assert len(phrase) == length
    (item,) = _body(f"{phrase}\n", "SK-PORT-004").findings
    assert item.message == f"{_shown(phrase)} will go out of date"
    assert dict(item.data) == {"reason": "time_sensitive", "text": _shown(phrase)}


# --- cut text: SK-SCRIPT-001 -----------------------------------------------------------------


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_prompt_with_many_blanks_inside_is_cut_in_the_message_and_in_the_data(
    tmp_path: Path, length: int
) -> None:
    text = "input" + " " * (length - len("input") - 1) + "("
    assert len(text) == length
    files: Files = {"scripts/run.py": f"x = {text}\n"}
    (item,) = lint_body(tmp_path, "x\n", "SK-SCRIPT-001", files=files).findings
    assert item.message == f"{_shown(text)} waits for input from a terminal"
    assert dict(item.data)["text"] == _shown(text)


@pytest.mark.parametrize("length", [SHOWN - 1, SHOWN, SHOWN + 1])
def test_the_file_of_a_script_is_cut_in_the_data_and_whole_in_the_finding(
    tmp_path: Path, length: int
) -> None:
    rel = "scripts/" + "s" * (length - len("scripts/") - len(".py")) + ".py"
    assert len(rel) == length
    (item,) = lint_body(tmp_path, "x\n", "SK-SCRIPT-001", files={rel: "input()\n"}).findings
    assert dict(item.data)["file"] == _shown(rel)
    assert item.file == f"skill/{rel}"


def test_a_script_far_down_a_deep_path_is_cut_in_the_data(tmp_path: Path) -> None:
    rel = f"scripts/{'d' * 100}/{'e' * 100}/run.py"
    (item,) = lint_body(tmp_path, "x\n", "SK-SCRIPT-001", files={rel: "input()\n"}).findings
    assert dict(item.data)["file"] == "scripts/" + "d" * 72 + "..."
    assert item.file == f"skill/{rel}"

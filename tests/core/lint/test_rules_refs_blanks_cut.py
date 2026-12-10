"""The reference rules on blank input and on text that is cut (S01 5.4, SK-REF-001 to SK-REF-004).

Two classes of input are held here for every message and every field of `data` that carries the
author's words. A blank (one space, one tab, one newline, a body of nothing else, blanks around a
good value) is never a path, never an empty file that fails and never trimmed away from a place
that counts. A text far over the limit is cut to 80 characters and ended with `...`, 80 is shown
whole and 81 is cut, whichever of the rules, the message or the field shows it.
"""

from pathlib import Path

import pytest

from tests.core.lint.folders import BODY_START, Files, lines_of, lint_body, skill_folder
from tests.core.lint.helpers import check_of, lint_folder, shape

SHOWN = 80
FAR_OVER = 300
BOUNDARY = [SHOWN - 1, SHOWN, SHOWN + 1, FAR_OVER]
BLANKS = {"a space": " ", "a tab": "\t", "a newline": "\n"}
BLANK_VALUES = list(BLANKS.values())
BLANK_IDS = list(BLANKS)


def _shown(text: str) -> str:
    """What a text is shown as, by the rule that the tests below hold: whole up to 80 characters,
    else its first 80 and `...` (worked out from the text, never from the rules)."""
    return text if len(text) <= SHOWN else text[:SHOWN] + "..."


def _path(length: int, head: str = "scripts/") -> str:
    """A path of exactly `length` characters that `PATH_REF_RE` takes whole."""
    return head + "a" * (length - len(head))


# --- blanks ----------------------------------------------------------------------------------


@pytest.mark.parametrize("blank", BLANK_VALUES, ids=BLANK_IDS)
def test_a_body_of_one_blank_or_many_names_no_file_and_has_nothing_to_flag(
    tmp_path: Path, blank: str
) -> None:
    for number, body in enumerate((blank, blank * 50, blank * 5_000)):
        result = lint_body(tmp_path / str(number), body, "SK-REF")
        assert result.findings == ()
        assert {item.status for item in result.outcomes if item.status != "n/a"} <= {
            "pass",
            "skipped",
        }


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["a space", "a tab"])
def test_blanks_before_and_after_a_path_are_not_part_of_it_and_count_as_columns(
    tmp_path: Path, blank: str
) -> None:
    (item,) = lint_body(tmp_path, f"{blank}scripts/z.py{blank}\n", "SK-REF-001").findings
    assert shape(item) == (
        "SK-REF-001",
        "error",
        "scripts/z.py does not exist in the skill folder",
        BODY_START,
        2,
        "create the file, or correct the path",
        {"reason": "missing_target", "ref": "scripts/z.py"},
    )


@pytest.mark.parametrize("target", [" ", "  ", "\t", " \t "], ids=["1", "2", "tab", "mixed"])
def test_a_link_whose_target_is_only_blanks_names_no_file(tmp_path: Path, target: str) -> None:
    body = f"[a]({target}) [b](<{target}>) [c]: <{target}>\n"
    assert lint_body(tmp_path, body, "SK-REF-001").findings == ()


def test_a_target_that_decodes_to_blanks_names_no_file(tmp_path: Path) -> None:
    assert lint_body(tmp_path, "[a](%20) [b](%09) [c](%20%20)\n", "SK-REF-001").findings == ()


def test_a_target_with_blanks_that_decode_into_a_name_is_that_name(tmp_path: Path) -> None:
    (item,) = lint_body(tmp_path, "[a](%20docs/a.md)\n", "SK-REF-001").findings
    assert dict(item.data)["ref"] == " docs/a.md"


def test_a_reference_file_of_blanks_has_no_link_to_flag(tmp_path: Path) -> None:
    files: Files = {"references/a.md": " \n\t\n \n", "references/b.md": "# B\n"}
    result = lint_body(tmp_path, "references/a.md references/b.md\n", "SK-REF-002", files=files)
    assert result.findings == ()
    assert check_of(result, "SK-REF-002").status == "pass"


@pytest.mark.parametrize("blank", [" ", "\t", "\n", " \n", "\t\n"], ids=["s", "t", "n", "sn", "tn"])
def test_an_empty_or_blank_reference_is_short_and_needs_no_contents(
    tmp_path: Path, blank: str
) -> None:
    result = lint_body(tmp_path, "x\n", "SK-REF-003", files={"references/a.md": blank * 50})
    assert result.findings == ()


@pytest.mark.parametrize("blank", [" ", "\t", " \t "], ids=["space", "tab", "mixed"])
def test_blanks_inside_a_contents_heading_or_a_list_item_do_not_hide_it(
    tmp_path: Path, blank: str
) -> None:
    heading = f"#{blank}Contents{blank}"
    assert (
        lint_body(
            tmp_path, "x\n", "SK-REF-003", files={"references/a.md": lines_of(120, heading + "\n")}
        ).findings
        == ()
    )
    items = f"-{blank}a\n-{blank}b\n-{blank}c\n"
    assert (
        lint_body(
            tmp_path / "i", "x\n", "SK-REF-003", files={"references/a.md": lines_of(120, items)}
        ).findings
        == ()
    )


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["space", "tab"])
def test_a_list_marker_followed_only_by_blanks_is_no_item(tmp_path: Path, blank: str) -> None:
    items = f"-{blank}\n-{blank}\n-{blank}\n"
    result = lint_body(
        tmp_path, "x\n", "SK-REF-003", files={"references/a.md": lines_of(120, items)}
    )
    assert len(result.findings) == 1


def test_a_heading_with_three_leading_spaces_is_a_heading_and_with_four_is_code(
    tmp_path: Path,
) -> None:
    files: Files = {"references/a.md": lines_of(120, "   # Contents\n")}
    assert lint_body(tmp_path, "x\n", "SK-REF-003", files=files).findings == ()
    files = {"references/a.md": lines_of(120, "    # Contents\n")}
    assert len(lint_body(tmp_path / "b", "x\n", "SK-REF-003", files=files).findings) == 1


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["space", "tab"])
def test_blanks_inside_a_backslash_path_are_not_part_of_it(tmp_path: Path, blank: str) -> None:
    result = lint_body(tmp_path, f"{blank}scripts\\a.py{blank}\n", "SK-REF-004")
    (item,) = result.findings
    assert (item.col, dict(item.data)["path"]) == (2, "scripts\\a.py")
    assert lint_body(tmp_path / "x", f"scripts\\{blank}a.py\n", "SK-REF-004").findings == ()


def test_an_empty_body_is_not_a_failure_of_the_reference_rules(tmp_path: Path) -> None:
    result = lint_folder(skill_folder(tmp_path, ""), "SK-REF")
    assert result.findings == ()


# --- cut text: SK-REF-001 --------------------------------------------------------------------


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_missing_path_is_cut_in_the_message_and_in_the_data(tmp_path: Path, length: int) -> None:
    written = _path(length)
    (item,) = lint_body(tmp_path, f"{written}\n", "SK-REF-001").findings
    assert item.message == f"{_shown(written)} does not exist in the skill folder"
    assert dict(item.data) == {"reason": "missing_target", "ref": _shown(written)}


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_path_outside_the_folder_is_cut_in_the_message_and_in_the_data(
    tmp_path: Path, length: int
) -> None:
    written = _path(length, "../")
    (item,) = lint_body(tmp_path, f"[x]({written})\n", "SK-REF-001").findings
    assert item.message == f"{_shown(written)} leads outside the skill folder"
    assert dict(item.data) == {"reason": "outside_root", "ref": _shown(written)}


def test_the_shown_text_of_a_long_path_ends_in_three_dots_after_80_characters(
    tmp_path: Path,
) -> None:
    (item,) = lint_body(tmp_path, f"{_path(FAR_OVER)}\n", "SK-REF-001").findings
    assert item.message == "scripts/" + "a" * 72 + "... does not exist in the skill folder"
    assert dict(item.data)["ref"] == "scripts/" + "a" * 72 + "..."


# --- cut text: SK-REF-002 --------------------------------------------------------------------

LONG_DIRS = "d" * 60 + "/" + "e" * 60


def test_a_long_reference_and_a_long_target_are_cut_in_the_message_and_the_data(
    tmp_path: Path,
) -> None:
    first = f"references/{LONG_DIRS}/first.md"
    second = f"references/{LONG_DIRS}/second.md"
    files: Files = {first: "[s](second.md)\n", second: "# S\n"}
    (item,) = lint_body(tmp_path, f"{first}\n", "SK-REF-002", files=files).findings
    assert item.message == f"{_shown(first)} links {_shown(second)}, a second level of references"
    assert dict(item.data) == {"reason": "nested_reference", "ref": _shown(second)}
    assert item.file == f"skill/{first}"


@pytest.mark.parametrize("length", [SHOWN - 1, SHOWN, SHOWN + 1])
def test_a_reference_and_a_target_of_about_80_characters_are_cut_only_over_80(
    tmp_path: Path, length: int
) -> None:
    room = length - len("references/") - len(".md")
    first = "references/" + "f" * room + ".md"
    second = "references/" + "s" * room + ".md"
    assert (len(first), len(second)) == (length, length)
    files: Files = {first: f"[s]({'s' * room}.md)\n", second: "# S\n"}
    (item,) = lint_body(tmp_path, f"{first}\n", "SK-REF-002", files=files).findings
    assert item.message == f"{_shown(first)} links {_shown(second)}, a second level of references"
    assert dict(item.data)["ref"] == _shown(second)


# --- cut text: SK-REF-003 --------------------------------------------------------------------


@pytest.mark.parametrize("name_length", [SHOWN - 1, SHOWN, SHOWN + 1])
def test_the_path_of_a_long_reference_is_cut_in_the_message_but_not_in_the_file(
    tmp_path: Path, name_length: int
) -> None:
    rel = "references/" + "r" * (name_length - len("references/") - 3) + ".md"
    assert len(rel) == name_length
    (item,) = lint_body(tmp_path, "x\n", "SK-REF-003", files={rel: lines_of(150)}).findings
    assert item.message == f"{_shown(rel)} has 150 lines and does not open with a contents list"
    assert item.file == f"skill/{rel}"
    assert dict(item.data) == {"reason": "no_contents", "lines": 150, "limit": 100}


def test_a_reference_path_of_far_over_80_characters_is_cut(tmp_path: Path) -> None:
    rel = f"references/{LONG_DIRS}/{'n' * 100}.md"
    (item,) = lint_body(tmp_path, "x\n", "SK-REF-003", files={rel: lines_of(150)}).findings
    assert item.message == (
        f"references/{'d' * 60}/{'e' * 8}... has 150 lines and does not open with a contents list"
    )


# --- cut text: SK-REF-004 --------------------------------------------------------------------


@pytest.mark.parametrize("length", BOUNDARY)
def test_a_backslash_path_is_cut_in_the_message_and_the_data(tmp_path: Path, length: int) -> None:
    written = _path(length, "scripts\\")
    fixed = written.replace("\\", "/")
    (item,) = lint_body(tmp_path, f"{written}\n", "SK-REF-004").findings
    assert item.message == f"{_shown(written)} uses backslashes; write {_shown(fixed)}"
    assert dict(item.data) == {"reason": "backslash_path", "path": _shown(written)}

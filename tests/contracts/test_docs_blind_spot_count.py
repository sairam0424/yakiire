"""The count of the frontmatter forms that hide something from the scan, and the eighth form.

SECURITY.md lists the forms that the scanner's reader of the frontmatter, which is not YAML, does
not see; `test_docs_blind_spots.py` shows seven of them one by one, all of them about a key. An
eighth is about a value: a tool named in `allowed-tools` inside double quotes with an escape
(`"B\\u0061sh"`) is read by `lint`, which parses YAML, as `Bash`, and by the scan as the letters of
the escape, so the scan does not raise `SCAN-PERM-001` for an unrestricted shell tool. It was
missing from the list, and the word "Seven" that said how long the list is was tied to nothing: a
list of eight, with the word "Six" in front of it, passed. The word is now read out of each
document, turned into a number, and compared with the number of forms that the two lists and the
eighth give.
"""

import re
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import Sandbox, lint_rule_ids, scan_rule_ids
from tests.contracts.test_docs_blind_spots import (
    LOADED_BY_THE_LINTER,
    REFUSED_BY_THE_LINTER,
    Form,
)
from tests.contracts.test_docs_scoped import CHANGELOG, README, SECURITY, UNSEEN, bullet
from tests.contracts.test_docs_support import read_doc, section, squash
from yakiire.core.skillfmt.parser import parse_text
from yakiire.security.frontmatter import read_frontmatter

BACKSLASH: Final = chr(92)
ESCAPED_NAME: Final = "B" + BACKSLASH + "u0061sh"
HEX_ESCAPED_NAME: Final = BACKSLASH + "x42ash"
ESCAPED_VALUE_KINDS: Final = 1
NUMBER_WORDS: Final = {
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
}
FORMS_WORD: Final = re.compile(r"\b(" + "|".join(NUMBER_WORDS) + r") forms\b", re.IGNORECASE)
LIST_MARKER: Final = re.compile(r"\((\d+)\) ")
BULLET_START: Final = "- **The frontmatter reader is not YAML.**"
FORM_NUMBERS: Final = {
    "one flow mapping": 1,
    "an escape": 2,
    "explicit": 3,
    "node properties": 4,
    "an alias for a value": 5,
    "an alias used as a key": 6,
    "merge key": 7,
}
ESCAPED_VALUE_NUMBER: Final = 8
FORM_WORDS: Final = {
    1: "a frontmatter written as one flow mapping",
    2: "a key spelled with an escape",
    3: "a key in the explicit form",
    4: "a line of node properties",
    5: "an alias for a value",
    6: "an alias used as a key",
    7: "a merge key",
    8: "a double-quoted value of `allowed-tools`",
}
READS_SENTENCE: Final = re.compile(
    r"`lint` reads forms ([\d, to and]+?) as the YAML they are, "
    r"and refuses the (\w+) with an alias as an error"
)
RANGE: Final = re.compile(r"(\d+)(?: to (\d+))?")
ITEM: Final = re.compile(r"\((\d+)\) ")
ESCAPED_VALUES: Final = (
    Form("a quoted scalar", f'name: demo\nallowed-tools: "{ESCAPED_NAME}"', "allowed-tools"),
    Form("a hex escape", f'name: demo\nallowed-tools: "{HEX_ESCAPED_NAME}"', "allowed-tools"),
    Form("a flow item", f'name: demo\nallowed-tools: ["{ESCAPED_NAME}"]', "allowed-tools"),
    Form("a block item", f'name: demo\nallowed-tools:\n  - "{ESCAPED_NAME}"', "allowed-tools"),
)
FORMS: Final = len(LOADED_BY_THE_LINTER) + len(REFUSED_BY_THE_LINTER) + ESCAPED_VALUE_KINDS


def _skill(block: str) -> str:
    return f"---\n{block}\n---\nbody\n"


def _tools(value: object) -> tuple[str, ...]:
    """The tools the linter's parser gives for `allowed-tools`, a text or a list of texts."""
    if isinstance(value, str):
        return (value,)
    assert isinstance(value, tuple), value
    return tuple(str(item) for item in value)


@pytest.mark.parametrize("form", ESCAPED_VALUES, ids=lambda form: form.label)
def test_a_tool_named_with_an_escape_is_bash_to_the_linter_and_an_unknown_name_to_the_scan(
    form: Form,
) -> None:
    parsed = parse_text(_skill(form.block), dir_name="demo")
    assert parsed.frontmatter is not None
    assert _tools(parsed.frontmatter[form.key]) == ("Bash",)
    seen = read_frontmatter(_skill(form.block)).allowed_tools
    assert len(seen) == 1 and seen[0] != "Bash" and BACKSLASH in seen[0]


def test_the_plain_form_of_the_same_value_is_bash_to_both() -> None:
    block = "name: demo\nallowed-tools: Bash"
    parsed = parse_text(_skill(block), dir_name="demo")
    assert parsed.frontmatter is not None
    assert _tools(parsed.frontmatter["allowed-tools"]) == ("Bash",)
    assert read_frontmatter(_skill(block)).allowed_tools == ("Bash",)


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox.create(tmp_path, monkeypatch)


def test_a_scan_raises_the_shell_tool_finding_for_the_plain_name_and_not_for_the_escape(
    box: Sandbox,
) -> None:
    box.write(
        {
            "plain/SKILL.md": _skill("name: plain\nallowed-tools: Bash"),
            "escaped/SKILL.md": _skill(f'name: escaped\nallowed-tools: "{ESCAPED_NAME}"'),
        }
    )
    assert "SCAN-PERM-001" in scan_rule_ids(box.run("scan", "skill", "plain", "--json"))
    escaped = box.run("scan", "skill", "escaped", "--json")
    assert "SCAN-PERM-001" not in scan_rule_ids(escaped)
    assert escaped.exit_code == 0


def test_a_mapping_that_holds_a_list_is_an_error_to_lint_and_a_list_of_tools_to_the_scan(
    box: Sandbox,
) -> None:
    block = "name: mapped\nallowed-tools:\n  tools:\n    - Bash"
    box.write({"mapped/SKILL.md": _skill(block)})
    assert "SK-FM-006" in lint_rule_ids(box.run("lint", "check", "mapped", "--json"))
    assert "SCAN-PERM-001" in scan_rule_ids(box.run("scan", "skill", "mapped", "--json"))
    text = squash(section(read_doc(SECURITY), UNSEEN))
    assert (
        "`allowed-tools` given as a mapping that holds a list is read by the scan as that list"
        in text
    )
    assert "(`lint` calls the mapping an error, `SK-FM-006`)" in text


def _expand(text: str) -> set[int]:
    """The numbers of a list such as `1 to 4, 7 and 8`."""
    found: set[int] = set()
    for first, last in RANGE.findall(text):
        found.update(range(int(first), int(last or first) + 1))
    return found


def test_each_numbered_item_of_the_list_is_the_form_the_tests_call_by_that_number() -> None:
    items = ITEM.split(squash(bullet(read_doc(SECURITY), BULLET_START)))
    texts = {int(items[index]): items[index + 1] for index in range(1, len(items) - 1, 2)}
    assert sorted(texts) == list(FORM_WORDS)
    for number, words in FORM_WORDS.items():
        assert words in texts[number], (number, words)


def test_the_sentence_on_what_lint_reads_names_the_forms_it_loads_and_counts_those_it_refuses() -> (
    None
):
    text = squash(bullet(read_doc(SECURITY), BULLET_START))
    found = READS_SENTENCE.search(text)
    assert found is not None
    loaded = {FORM_NUMBERS[form.label] for form in LOADED_BY_THE_LINTER} | {ESCAPED_VALUE_NUMBER}
    refused = {FORM_NUMBERS[form.label] for form in REFUSED_BY_THE_LINTER}
    assert _expand(found.group(1)) == loaded
    assert NUMBER_WORDS[found.group(2)] == len(refused)
    assert not loaded & refused


@pytest.mark.parametrize(
    ("text", "expected"),
    [("1 to 4, 7 and 8", {1, 2, 3, 4, 7, 8}), ("3", {3}), ("2 to 3 and 5", {2, 3, 5})],
)
def test_the_reader_of_a_list_of_form_numbers_expands_ranges(text: str, expected: set[int]) -> None:
    assert _expand(text) == expected


# --- the documents say the eighth form, and say how many there are --------------------------


def _blind_spots() -> str:
    return squash(section(read_doc(SECURITY), UNSEEN))


def test_security_names_the_eighth_form_with_both_of_its_spellings() -> None:
    text = _blind_spots()
    assert "a double-quoted value of `allowed-tools` written with an escape" in text
    assert f'`"{ESCAPED_NAME}"`' in text and f'`"{HEX_ESCAPED_NAME}"`' in text
    assert "`SCAN-PERM-001`" in text


def test_security_numbers_the_forms_from_one_to_the_count_with_no_gap() -> None:
    markers = [
        int(number)
        for number in LIST_MARKER.findall(squash(bullet(read_doc(SECURITY), BULLET_START)))
    ]
    assert markers == list(range(1, FORMS + 1))


@pytest.mark.parametrize("name", [README, CHANGELOG, SECURITY])
def test_each_document_says_the_count_of_the_forms_once_and_it_is_right(name: str) -> None:
    words = FORMS_WORD.findall(squash(read_doc(name)))
    assert [NUMBER_WORDS[word.lower()] for word in words] == [FORMS], (name, words)


def test_the_readme_and_the_changelog_say_that_a_key_or_a_tool_name_escapes_the_reader() -> None:
    for name in (README, CHANGELOG):
        assert "forms of a key or of a tool name escape it" in squash(read_doc(name)), name


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Seven forms hide something", ["Seven"]),
        ("(six forms of a key escape it)", ["six"]),
        ("The two forms and the three forms", ["two", "three"]),
        ("a form, forms, one form", []),
    ],
    ids=["capital", "lower case", "two", "none"],
)
def test_the_reader_of_the_count_finds_the_number_words_before_forms(
    text: str, expected: list[str]
) -> None:
    assert FORMS_WORD.findall(text) == expected


def test_the_list_markers_are_read_with_their_numbers() -> None:
    assert LIST_MARKER.findall("(1) a, (2) b (3) c; (x) d") == ["1", "2", "3"]

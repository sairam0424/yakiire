"""The portability rules on blank lines, indentation and the shapes of the markers they read.

PORT-003 and PORT-004 give the line and the column of a line of the body as the file has it: blank
lines and blanks before the first line of text move it, never what it is. PORT-004 skips what a
`<details>` block and an Old patterns section hold; the tags and the headings that open and close
them are read by two small patterns whose every blank, level and marker is held here. Last, every
finding anchored at the skill file names it as the folder lists it.
"""

from pathlib import Path

import pytest

from tests.core.lint.helpers import lint_folder, lint_text, skill_text, write_files

FM = "name: demo\ndescription: Use when the user asks for a demo."
BODY_START = 5
BLANK_LEADS = ["\n", "\n\n\n", "\t\n \n", " \n\t\n\n"]
LEAD_IDS = ["1", "3", "tab and space", "mixed"]
FAR_INDENT = 40


def _warned(body: str) -> list[int]:
    """The lines PORT-004 flags in `body`."""
    return [item.line for item in lint_text(skill_text(FM, body), "SK-PORT-004").findings]


def _os_lines(body: str) -> list[tuple[int, int]]:
    result = lint_text(skill_text(FM, body), "SK-PORT-003")
    return [(item.line, item.col) for item in result.findings]


# --- lines placed after blank lines ------------------------------------------------------------


@pytest.mark.parametrize("lead", BLANK_LEADS, ids=LEAD_IDS)
def test_port_003_places_a_fenced_command_after_the_blank_lines_before_it(lead: str) -> None:
    body = f"{lead}```\nbrew install x\n```\n"
    assert _os_lines(body) == [(BODY_START + lead.count("\n") + 1, 1)]


@pytest.mark.parametrize("lead", BLANK_LEADS, ids=LEAD_IDS)
def test_port_003_does_not_take_a_command_outside_the_fence_that_the_blank_lines_would_move(
    lead: str,
) -> None:
    body = f"{lead}```\nx\n```\nbrew install x\n"
    assert _os_lines(body) == []


@pytest.mark.parametrize("lead", BLANK_LEADS, ids=LEAD_IDS)
def test_port_003_places_an_indented_command_after_the_blank_lines_before_it(lead: str) -> None:
    body = f"{lead}    $ brew install x\n\tapt install y\n"
    first = BODY_START + lead.count("\n")
    assert _os_lines(body) == [(first, 5), (first + 1, 2)]


@pytest.mark.parametrize("lead", BLANK_LEADS, ids=LEAD_IDS)
def test_port_004_places_a_phrase_after_the_blank_lines_before_it(lead: str) -> None:
    assert _warned(f"{lead}currently fine\n") == [BODY_START + lead.count("\n")]


@pytest.mark.parametrize("lead", BLANK_LEADS, ids=LEAD_IDS)
def test_port_004_keeps_the_fence_where_it_is_after_the_blank_lines_before_it(lead: str) -> None:
    open_section = "## Old patterns\n"
    body = f"{lead}{open_section}```\n# not a heading\n```\ncurrently skipped\n## Next\ncurrently\n"
    assert _warned(body) == [BODY_START + lead.count("\n") + 6]


@pytest.mark.parametrize("lead", BLANK_LEADS, ids=LEAD_IDS)
def test_port_004_keeps_a_details_block_where_it_is_after_the_blank_lines_before_it(
    lead: str,
) -> None:
    body = f"{lead}<details>\ncurrently skipped\n</details>\ncurrently\n"
    assert _warned(body) == [BODY_START + lead.count("\n") + 3]


# --- a tag or a heading that sits in code, or does not count -----------------------------------


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["spaces", "tabs"])
def test_a_details_tag_in_a_code_span_far_from_the_line_start_opens_no_block(blank: str) -> None:
    indent = blank * FAR_INDENT
    assert _warned(f"{indent}`<details>` x\ncurrently\n") == [BODY_START + 1]


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["spaces", "tabs"])
def test_a_closing_tag_in_a_code_span_far_from_the_line_start_closes_no_block(blank: str) -> None:
    indent = blank * FAR_INDENT
    assert _warned(f"<details>\n{indent}`</details>` x\ncurrently\n") == []


@pytest.mark.parametrize("lead", ["    ", "     ", "\t", " \t", "  \t"])
def test_an_indented_heading_does_not_close_an_old_patterns_section(lead: str) -> None:
    body = f"## Old patterns\n{lead}# not a heading\ncurrently\n"
    assert _warned(body) == []


@pytest.mark.parametrize("lead", ["    ", "\t", " \t"])
def test_an_indented_old_patterns_heading_opens_no_section(lead: str) -> None:
    assert _warned(f"{lead}## Old patterns\ncurrently\n") == [BODY_START + 1]


# --- the heading that closes or opens a section ------------------------------------------------


def test_an_empty_heading_of_a_level_up_to_the_section_closes_it() -> None:
    body = "### Old patterns\ncurrently a\n###\ncurrently b\n"
    assert _warned(body) == [BODY_START + 3]
    body = "## Old patterns\ncurrently a\n#\ncurrently b\n"
    assert _warned(body) == [BODY_START + 3]


def test_a_hash_that_is_no_heading_does_not_close_a_section() -> None:
    assert _warned("## Old patterns\n#hashtag\ncurrently\n") == []
    assert _warned("## Old patterns\n## x\ncurrently\n") == []


def test_a_line_of_seven_hashes_is_no_heading_and_closes_nothing() -> None:
    assert _warned("## Old patterns\n####### x\ncurrently\n") == []
    assert _warned("####### Old patterns\ncurrently\n") == [BODY_START + 1]


def test_a_heading_of_six_hashes_opens_and_closes_like_any_other() -> None:
    assert _warned("###### Old patterns\ncurrently a\n###### Next\ncurrently b\n") == [
        BODY_START + 3
    ]
    assert _warned("## Old patterns\ncurrently a\n###### deeper\ncurrently b\n") == []


def test_a_heading_of_a_lower_level_than_the_section_does_not_close_it() -> None:
    assert _warned("## Old patterns\n### Deeper\ncurrently\n") == []
    assert _warned("## Old patterns\n## Same\ncurrently\n") == [BODY_START + 2]
    assert _warned("### Old patterns\n## Above\ncurrently\n") == [BODY_START + 2]


@pytest.mark.parametrize("blank", [" ", "\t"], ids=["spaces", "tabs"])
def test_every_blank_of_an_old_patterns_heading_may_be_a_space_or_a_tab(blank: str) -> None:
    heading = f"#{blank}Old{blank}patterns{blank}:{blank}##{blank}"
    assert _warned(f"{heading}\ncurrently\n") == []
    wide = f"#{blank * 3}Old{blank * 3}patterns{blank * 3}:{blank * 3}##{blank * 3}"
    assert _warned(f"{wide}\ncurrently\n") == []


@pytest.mark.parametrize(
    "heading",
    [
        "## Oldpatterns",
        "## Old  patterns x",
        "## Old patterns x",
        "##Old patterns",
        "## old-patterns",
    ],
)
def test_a_heading_that_is_not_old_patterns_opens_no_section(heading: str) -> None:
    assert _warned(f"{heading}\ncurrently\n") == [BODY_START + 1]


# --- the <details> tags ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tag",
    ["<details>", "<details >", "<details\t>", "<details open>", "<details\topen>", "<DETAILS>"],
)
def test_a_details_tag_opens_a_block_whatever_blank_or_attribute_follows_the_name(tag: str) -> None:
    assert _warned(f"{tag}\ncurrently\n</details>\ncurrently\n") == [BODY_START + 3]


@pytest.mark.parametrize("tag", ["</details>", "</details >", "</details\t>", "</DETAILS>"])
def test_a_closing_tag_ends_the_block_whatever_blank_follows_its_name(tag: str) -> None:
    assert _warned(f"<details>\ncurrently\n{tag}\ncurrently\n") == [BODY_START + 3]


@pytest.mark.parametrize("tag", ["<detailsx>", "<details-x>", "<detail>", "< details>"])
def test_a_tag_that_is_not_details_opens_no_block(tag: str) -> None:
    assert _warned(f"{tag}\ncurrently\n") == [BODY_START + 1]


# --- the skill file is named as the folder lists it --------------------------------------------

ALL_RULES = ("SK-REF-001", "SK-REF-004", "SK-PORT", "SK-SEC-002", "SK-SEC-003", "SK-CFG-001")
FRONTMATTER = "name: demo\ndescription: Use when asked.\nhooks: x\nfoo: y\nallowed-tools: Bash"
TRIGGERS = (
    "see scripts/ghost.py\n"
    "run scripts\\run.py\n"
    "open /Users/bob/x and ~/x\n"
    "    brew install x\n"
    "currently\n"
    "<!-- yakiire:ignore -->\n"
    "hidden \u200b here\n"
)
EXPECTED_RULES = {
    "SK-REF-001",
    "SK-REF-004",
    "SK-PORT-001",
    "SK-PORT-002",
    "SK-PORT-003",
    "SK-PORT-004",
    "SK-SEC-002",
    "SK-SEC-003",
    "SK-CFG-001",
}


@pytest.mark.parametrize("spelling", ["SKILL.md", "skill.md", "Skill.MD"])
def test_every_finding_anchored_at_the_skill_file_names_it_as_the_folder_lists_it(
    tmp_path: Path, spelling: str
) -> None:
    root = write_files(tmp_path / "demo", {spelling: skill_text(FRONTMATTER, TRIGGERS)})
    result = lint_folder(root, *ALL_RULES)
    assert {item.rule_id for item in result.findings} == EXPECTED_RULES
    assert {item.file for item in result.findings} == {f"skill/{spelling}"}

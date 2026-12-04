"""SK-PORT-002, SK-PORT-003 and SK-PORT-004: text that only holds on one machine, one operating
system or one date (S01 5.4).

PORT-002 reads the whole decoded file, frontmatter included, with real line numbers: a path that
names a user (`/Users/ada`, `/home/ada`, `C:\\Users\\ada`) is a warning and a home-relative `~/` is
an info. PORT-003 reads the lines of fenced and indented code in the body and gives an info for a
command of one operating system at the start of a line (`brew`, `apt-get`, `open -a` and the rest of
the spec list). PORT-004 reads the body outside `<details>` blocks and an Old patterns section and
warns about words that go out of date (`before 2026`, `currently`, `latest version`).
"""

import pytest

from tests.core.lint.helpers import check_of, lint_text, shape, skill_text
from yakiire.core.lint.models import SkillResult
from yakiire.core.lint.rules.portability import RULES, port_002, port_003, port_004

FM = "name: demo\ndescription: Use when the user asks for a demo."
BODY_START = 5
PATH_HINT = "use a path relative to the skill, or ${CLAUDE_SKILL_DIR}"
HOME_HINT = "use a path relative to the skill folder"
OS_HINT = "name the tool and let the model pick the platform's own command"
TIME_HINT = "state the version, or move the old pattern into an Old patterns section"


def _lint(body: str, rule: str, front: str = FM) -> SkillResult:
    return lint_text(skill_text(front, body), rule)


def _found(result: SkillResult) -> list[tuple[int, int, object]]:
    return [(item.line, item.col, item.data["path"]) for item in result.findings]


def test_the_three_text_rules_are_those_of_the_catalog_with_the_input_each_needs() -> None:
    needs = {item.spec.id: (item.needs, item.check) for item in RULES}
    assert needs["SK-PORT-002"] == ("text", port_002)
    assert needs["SK-PORT-003"] == ("body", port_003)
    assert needs["SK-PORT-004"] == ("body", port_004)


# --- SK-PORT-002: paths of a user -------------------------------------------------------------


def test_a_path_of_a_user_is_a_warning_at_its_line_and_column() -> None:
    result = _lint("open /Users/ada/notes/todo.md now\n", "SK-PORT-002")
    (item,) = result.findings
    assert shape(item) == (
        "SK-PORT-002",
        "warn",
        "/Users/ada is an absolute path of one user",
        BODY_START,
        6,
        PATH_HINT,
        {"reason": "absolute_path", "path": "/Users/ada"},
    )
    assert (item.blocking, result.summary.gate) == (False, "pass")


@pytest.mark.parametrize(
    ("text", "path", "col"),
    [
        ("see /home/ada/x", "/home/ada", 5),
        ("see C:\\Users\\ada\\x", "C:\\Users\\ada", 5),
        ("see c:\\Users\\bob", "c:\\Users\\bob", 5),
        ("/Users/a", "/Users/a", 1),
        ("x/Users/ada", "/Users/ada", 2),
        ("`/Users/ada`", "/Users/ada", 2),
    ],
)
def test_every_spelling_of_a_user_path_is_found(text: str, path: str, col: int) -> None:
    (item,) = _lint(f"{text}\n", "SK-PORT-002").findings
    assert (item.col, dict(item.data)["path"]) == (col, path)


@pytest.mark.parametrize(
    "text",
    [
        "/Users/",
        "/Users//x",
        "/Users/ ",
        "/home/",
        "/Usersx/ada",
        "C:\\Users\\",
        "C:\\Users\\ ",
        "users/ada",
        "/users/ada",
        "/HOME/ada",
        "1:\\Users\\ada",
    ],
)
def test_text_that_is_not_a_user_path_is_not_found(text: str) -> None:
    assert _lint(f"{text}\n", "SK-PORT-002").findings == ()


def test_a_drive_letter_before_a_users_path_does_not_hide_the_unix_spelling() -> None:
    assert _found(_lint("D:/Users/ada x\n", "SK-PORT-002")) == [(BODY_START, 3, "/Users/ada")]


def test_a_path_in_the_frontmatter_is_found_at_its_real_line() -> None:
    front = f"{FM}\nmetadata:\n  home: /home/ada/skills"
    (item,) = _lint("body\n", "SK-PORT-002", front).findings
    assert (item.line, item.col) == (5, 9)


def test_every_path_of_a_line_is_a_finding_and_so_is_one_in_a_fenced_block() -> None:
    body = "/Users/ada and /home/bob\n```\ncd /Users/cy\n```\n"
    assert _found(_lint(body, "SK-PORT-002")) == [
        (BODY_START, 1, "/Users/ada"),
        (BODY_START, 16, "/home/bob"),
        (BODY_START + 2, 4, "/Users/cy"),
    ]


def test_a_home_relative_path_is_an_info_that_never_blocks() -> None:
    for tier in ("domain", "core", "always-on"):
        result = lint_text(skill_text(FM, "cat ~/notes.md\n"), "SK-PORT-002", tier=tier)
        (item,) = result.findings
        assert shape(item) == (
            "SK-PORT-002",
            "info",
            "~/ is the home folder of one user",
            BODY_START,
            5,
            HOME_HINT,
            {"reason": "home_path"},
        )
        assert (item.blocking, result.summary.gate, result.summary.infos) == (False, "pass", 1)


@pytest.mark.parametrize(
    ("text", "col"), [("~/a", 1), (" ~/a", 2), ("(~/a)", 2), ("x ~/y ~/z", 3), ("\t~/a", 2)]
)
def test_a_tilde_that_starts_a_word_is_a_home_path(text: str, col: int) -> None:
    (item, *rest) = _lint(f"{text}\n", "SK-PORT-002").findings
    assert (item.col, item.data["reason"]) == (col, "home_path")
    assert len(rest) == text.count("~/") - 1


@pytest.mark.parametrize("text", ["a~/b", "~~/b", ".~/b", "$HOME/b", "~user/b", "x~/", "~"])
def test_a_tilde_that_does_not_start_a_word_is_not_a_home_path(text: str) -> None:
    assert _lint(f"{text}\n", "SK-PORT-002").findings == ()


def test_a_home_path_and_a_user_path_in_one_line_are_two_findings() -> None:
    result = _lint("~/Users/ada\n", "SK-PORT-002")
    assert sorted((item.col, item.severity) for item in result.findings) == [
        (1, "info"),
        (2, "warn"),
    ]


def test_a_line_over_the_regex_limit_is_not_read_and_the_numbers_go_on() -> None:
    long_line = "/Users/ada " * 1_000
    result = _lint(f"/Users/first\n{long_line}\n/Users/last\n", "SK-PORT-002")
    assert [(item.line, dict(item.data)["path"]) for item in result.findings] == [
        (BODY_START, "/Users/first"),
        (BODY_START + 2, "/Users/last"),
    ]


def test_a_path_is_found_in_a_file_with_crlf_at_the_same_lines() -> None:
    text = skill_text(FM, "one\r\n/Users/ada\r\n").replace("\n", "\r\n").replace("\r\r", "\r")
    (item,) = lint_text(text, "SK-PORT-002").findings
    assert (item.line, item.col) == (BODY_START + 1, 1)


def test_a_user_path_can_be_suppressed_on_its_own_line_and_a_home_path_needs_no_comment() -> None:
    comment = '<!-- yakiire:ignore SK-PORT-002 reason="an example of what not to write" -->'
    result = _lint(f"/Users/ada {comment}\n/Users/bob\n", "SK-PORT-002")
    assert [(item.line, item.suppressed) for item in result.findings] == [
        (BODY_START, True),
        (BODY_START + 1, False),
    ]


def test_a_file_that_could_not_be_decoded_gives_no_verdict_on_paths() -> None:
    result = lint_text("", "SK-PORT-002")
    assert check_of(result, "SK-PORT-002").status == "skipped"
    assert result.internal_errors == ()


# --- SK-PORT-003: commands of one operating system ---------------------------------------------

COMMANDS = [
    "brew install jq",
    "pbcopy < out.txt",
    "pbpaste > in.txt",
    "xdg-open report.html",
    "apt-get install jq",
    "apt install jq",
    "yum install jq",
    "choco install jq",
    "osascript -e 'beep'",
    "open -a Safari",
]


@pytest.mark.parametrize("command", COMMANDS)
def test_every_command_of_the_spec_list_is_found_in_a_fenced_block(command: str) -> None:
    result = _lint(f"```bash\n{command}\n```\n", "SK-PORT-003")
    word = "open -a" if command.startswith("open") else command.split()[0]
    (item,) = result.findings
    assert shape(item) == (
        "SK-PORT-003",
        "info",
        f"{word} runs on one operating system only",
        BODY_START + 1,
        1,
        OS_HINT,
        {"reason": "os_command", "command": word},
    )
    assert (item.blocking, result.summary.gate, result.summary.infos) == (False, "pass", 1)


@pytest.mark.parametrize("command", COMMANDS)
def test_every_command_is_found_in_an_indented_code_block(command: str) -> None:
    (item,) = _lint(f"Run:\n\n    {command}\n", "SK-PORT-003").findings
    assert (item.line, item.col) == (BODY_START + 2, 5)


def test_a_prompt_before_the_command_is_allowed_and_the_column_is_the_prompt() -> None:
    (item,) = _lint("```\n$ brew install jq\n  $   apt-get update\n```\n", "SK-PORT-003").findings[
        :1
    ]
    assert (item.line, item.col, dict(item.data)["command"]) == (BODY_START + 1, 1, "brew")
    second = _lint("```\n$ brew install jq\n  $   apt-get update\n```\n", "SK-PORT-003").findings[1]
    assert (second.line, second.col, dict(second.data)["command"]) == (BODY_START + 2, 3, "apt-get")


def test_open_with_the_a_flag_is_named_without_the_spaces_between() -> None:
    (item,) = _lint("```\nopen    -a   Safari\n```\n", "SK-PORT-003").findings
    assert dict(item.data)["command"] == "open -a"
    assert item.message == "open -a runs on one operating system only"


def test_a_tab_may_separate_the_command_from_its_argument() -> None:
    assert len(_lint("```\nbrew\tinstall jq\n```\n", "SK-PORT-003").findings) == 1
    assert len(_lint("```\nopen\t-a Safari\n```\n", "SK-PORT-003").findings) == 1


@pytest.mark.parametrize(
    "line",
    [
        "brew",
        "brewery install",
        "aptitude install jq",
        "sudo apt-get install jq",
        "Brew install jq",
        "echo brew install jq",
        "open -b Safari",
        "open Safari",
        "opener -a x",
        "apt-getx install",
        "# brew install jq",
        "./brew install jq",
        "open  -ax",
    ],
)
def test_a_line_that_does_not_start_with_such_a_command_is_not_found(line: str) -> None:
    assert _lint(f"```\n{line}\n```\n", "SK-PORT-003").findings == ()


def test_a_command_in_prose_in_a_code_span_or_in_the_frontmatter_is_not_code() -> None:
    body = "brew install jq\nrun `brew install jq` first\n  brew install jq\n"
    front = f"{FM}\nmetadata:\n  tip: brew install jq"
    assert _lint(body, "SK-PORT-003", front).findings == ()


def test_three_spaces_are_not_code_and_four_spaces_or_a_tab_are() -> None:
    result = _lint("   brew a\n    brew b\n\tbrew c\n", "SK-PORT-003")
    assert [(item.line, item.col) for item in result.findings] == [
        (BODY_START + 1, 5),
        (BODY_START + 2, 2),
    ]


def test_a_line_that_is_both_fenced_and_indented_is_found_once() -> None:
    result = _lint("```\n    brew install jq\n```\n", "SK-PORT-003")
    assert [(item.line, item.col) for item in result.findings] == [(BODY_START + 1, 5)]


def test_a_tilde_fence_and_an_unclosed_fence_hold_code() -> None:
    assert len(_lint("~~~\nbrew a\n~~~\n", "SK-PORT-003").findings) == 1
    assert len(_lint("```\nbrew a\nbrew b\n", "SK-PORT-003").findings) == 2


def test_the_text_after_a_closed_fence_is_not_code_again() -> None:
    assert _lint("```\nx\n```\nbrew a\n", "SK-PORT-003").findings == ()


def test_every_command_line_of_a_block_is_a_finding_in_line_order() -> None:
    result = _lint("```\nbrew a\nbrew b\n```\n```\nyum c\n```\n", "SK-PORT-003")
    assert [(item.line, dict(item.data)["command"]) for item in result.findings] == [
        (BODY_START + 1, "brew"),
        (BODY_START + 2, "brew"),
        (BODY_START + 5, "yum"),
    ]


def test_a_unicode_space_before_a_command_does_not_make_it_one() -> None:
    assert _lint("```\n\u00a0brew install jq\n```\n", "SK-PORT-003").findings == ()


def test_a_line_over_the_regex_limit_is_not_read_by_the_command_rule() -> None:
    long_line = "brew " + "x" * 10_000
    result = _lint(f"```\n{long_line}\nbrew ok\n```\n", "SK-PORT-003")
    assert [item.line for item in result.findings] == [BODY_START + 2]


def test_the_rule_gives_no_verdict_without_a_body() -> None:
    result = lint_text("---\nname: x\n", "SK-PORT-003")
    assert check_of(result, "SK-PORT-003").status == "skipped"


# --- SK-PORT-004: words that go out of date ----------------------------------------------------


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("before 2026", "before 2026"),
        ("After 2027", "After 2027"),
        ("until 2030", "until 2030"),
        ("since 2024", "since 2024"),
        ("as of 2025", "as of 2025"),
        ("as of March 2026", "as of March 2026"),
        ("before  January  2026", "before  January  2026"),
        ("since\t2024", "since\t2024"),
        ("CURRENTLY", "CURRENTLY"),
        ("currently", "currently"),
        ("the latest version", "latest version"),
        ("Latest Version", "Latest Version"),
        ("after DECEMBER 2099", "after DECEMBER 2099"),
    ],
)
def test_words_that_go_out_of_date_are_found(text: str, match: str) -> None:
    result = _lint(f"x {text} y\n", "SK-PORT-004")
    (item,) = result.findings
    assert shape(item) == (
        "SK-PORT-004",
        "warn",
        f"{match} will go out of date",
        BODY_START,
        3 + text.index(match),
        TIME_HINT,
        {"reason": "time_sensitive", "text": match},
    )
    assert (item.blocking, result.summary.gate) == (False, "pass")


@pytest.mark.parametrize(
    "text",
    [
        "before 1999",
        "since 3024",
        "before 20267",
        "before2026",
        "currentlyx",
        "xcurrently",
        "latest versions",
        "the latest",
        "version",
        "after May",
        "until 202",
        "as of the 2026",
        "since next 2026",
        "before  ",
    ],
)
def test_text_that_does_not_go_out_of_date_is_not_found(text: str) -> None:
    assert _lint(f"{text}\n", "SK-PORT-004").findings == ()


def test_every_match_of_a_line_is_a_finding_and_so_is_one_in_code() -> None:
    body = "since 2024 and currently\n```\nuse the latest version\n```\n"
    assert [(item.line, item.col) for item in _lint(body, "SK-PORT-004").findings] == [
        (BODY_START, 1),
        (BODY_START, 16),
        (BODY_START + 2, 9),
    ]


def test_the_frontmatter_is_not_the_body() -> None:
    front = f"{FM}\nmetadata:\n  when: currently"
    assert _lint("ok\n", "SK-PORT-004", front).findings == ()


def test_a_details_block_is_skipped_from_its_tag_to_its_closing_tag() -> None:
    body = (
        "currently one\n"
        "<details>\n"
        "currently two\n"
        "</details>\n"
        "currently three\n"
        "<DETAILS open><summary>x</summary> currently four </DETAILS>\n"
        "currently five\n"
    )
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [
        BODY_START,
        BODY_START + 4,
        BODY_START + 6,
    ]


def test_nested_details_end_with_the_outer_one() -> None:
    body = "<details>\n<details>\n</details>\ncurrently in\n</details>\ncurrently out\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 5]


def test_a_details_block_that_is_never_closed_skips_to_the_end() -> None:
    assert _lint("<details>\ncurrently\n", "SK-PORT-004").findings == ()


def test_a_closing_tag_with_no_opening_one_changes_nothing() -> None:
    body = "</details>\ncurrently\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 1]


def test_a_details_tag_in_a_fenced_block_does_not_open_a_block() -> None:
    body = "```\n<details>\n```\ncurrently\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 3]


@pytest.mark.parametrize(
    "heading",
    [
        "## Old patterns",
        "# Old patterns",
        "### OLD PATTERNS",
        "## Old patterns:",
        "## Old   patterns",
        "## Old patterns ##",
        "##\tOld patterns",
        "   ## Old patterns",
    ],
)
def test_an_old_patterns_section_is_skipped_up_to_the_next_heading_of_its_level_or_above(
    heading: str,
) -> None:
    level = heading.strip().split()[0].count("#")
    body = (
        "currently a\n"
        f"{heading}\n"
        "currently b\n"
        f"{'#' * (level + 1)} Deeper\n"
        "currently c\n"
        f"{'#' * level} Next\n"
        "currently d\n"
    )
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [
        BODY_START,
        BODY_START + 6,
    ]


def test_an_old_patterns_section_ends_with_a_heading_above_its_level() -> None:
    body = "## Old patterns\ncurrently a\n# Top\ncurrently b\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 3]


def test_an_old_patterns_section_that_is_never_closed_skips_to_the_end() -> None:
    assert _lint("## Old patterns\ncurrently\n", "SK-PORT-004").findings == ()


@pytest.mark.parametrize(
    "heading",
    [
        "## Old patterns (before 2025)",
        "## The old patterns",
        "## Old pattern",
        "Old patterns",
        "## Patterns",
        "#Old patterns",
        "####### Old patterns",
        "    ## Old patterns",
    ],
)
def test_a_line_that_is_not_the_old_patterns_heading_skips_nothing(heading: str) -> None:
    result = _lint(f"{heading}\ncurrently\n", "SK-PORT-004")
    assert BODY_START + 1 in [item.line for item in result.findings]


def test_a_heading_in_a_fenced_block_neither_opens_nor_closes_a_section() -> None:
    body = "## Old patterns\n```\n# comment\n```\ncurrently a\n## Next\ncurrently b\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 6]
    body = "currently a\n```\n## Old patterns\n```\ncurrently b\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [
        BODY_START,
        BODY_START + 4,
    ]


def test_a_section_and_a_details_block_can_overlap() -> None:
    body = (
        "## Old patterns\n<details>\n## Inner\ncurrently a\n</details>\n"
        "currently b\n## Next\ncurrently c\n"
    )
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 7]


def test_a_time_word_can_be_suppressed_on_its_own_line() -> None:
    comment = '<!-- yakiire:ignore SK-PORT-004 reason="a dated changelog entry" -->'
    result = _lint(f"currently {comment}\ncurrently\n", "SK-PORT-004")
    assert [(item.line, item.suppressed) for item in result.findings] == [
        (BODY_START, True),
        (BODY_START + 1, False),
    ]


def test_the_rule_reads_the_body_only_when_there_is_one() -> None:
    result = lint_text("---\nname: x\n", "SK-PORT-004")
    assert check_of(result, "SK-PORT-004").status == "skipped"


def test_a_details_tag_in_a_code_span_does_not_open_a_block() -> None:
    body = "write `<details>` to fold text\ncurrently\nwrite `</details>` to end\ncurrently\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [
        BODY_START + 1,
        BODY_START + 3,
    ]


def test_a_tag_that_only_starts_with_details_is_not_a_details_tag() -> None:
    body = "<detailsx>\ncurrently one\n<details-more>\ncurrently two\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [
        BODY_START + 1,
        BODY_START + 3,
    ]


def test_a_closing_tag_that_only_starts_with_details_does_not_close_a_block() -> None:
    body = "<details>\n</detailsx>\ncurrently\n</details >\ncurrently two\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 4]


def test_a_fenced_block_inside_a_details_block_or_a_section_is_skipped_with_it() -> None:
    body = "<details>\n```\ncurrently\n```\n</details>\ncurrently out\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 5]
    body = "## Old patterns\n```\ncurrently\n```\n## Next\ncurrently out\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 5]


def test_a_fenced_block_outside_a_details_block_and_a_section_is_read() -> None:
    body = "```\ncurrently\n```\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 1]


def test_a_details_tag_right_after_a_code_span_is_a_tag() -> None:
    body = "`code`<details>\ncurrently\n`code`</details>\ncurrently out\n"
    assert [item.line for item in _lint(body, "SK-PORT-004").findings] == [BODY_START + 3]

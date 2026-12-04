"""The helpers every rule family shares (`rules/common.py`, S01 3 and 5.4 notes).

A rule builds its findings with `finding`, reads the body through `body_lines` (CRLF folded, a line
over `MAX_REGEX_LINE_CHARS` left out so a pattern never meets it), asks `fence_line_ranges` which
lines are code, reads Markdown through the cached `markdown_tokens`, anchors a frontmatter finding
with `key_position`, and cuts quoted spans out of a text with `strip_quoted`. The Markdown library
is imported inside the function that needs it. `skill_rule` and `plugin_rule` take the metadata of a
rule from the catalog, so a check never restates it.
"""

import subprocess
import sys
from collections.abc import Iterable

import pytest

from tests.core.lint.helpers import parsed
from tests.support.paths import SRC
from yakiire.core.lint.catalog import BY_ID
from yakiire.core.lint.models import Finding, LintContext, PluginFacts, SkillFacts
from yakiire.core.lint.rules.common import (
    BodyLine,
    body_lines,
    fence_line_ranges,
    finding,
    key_position,
    long_line_count,
    markdown_tokens,
    plugin_rule,
    skill_rule,
    strip_quoted,
)
from yakiire.core.skillfmt.constants import MAX_REGEX_LINE_CHARS

# --- finding ----------------------------------------------------------------------------------


def test_a_built_finding_has_the_defaults_of_a_file_level_finding() -> None:
    made = finding("SK-FM-001", "error", "no frontmatter")
    assert (made.rule_id, made.severity, made.message) == ("SK-FM-001", "error", "no frontmatter")
    assert (made.file, made.line, made.col) == ("SKILL.md", 1, 1)
    assert (made.hint, made.span, made.source) == (None, None, "yakiire")
    assert (made.blocking, made.suppressed) == (False, False)
    assert dict(made.data) == {}


def test_a_built_finding_carries_everything_it_is_given() -> None:
    made = finding(
        "SK-WF-001",
        "warn",
        "step 2",
        file="references/a.md",
        line=8,
        col=3,
        hint="add a check",
        data={"step": 2, "reason": "no_verify_cue"},
        span=(8, 11),
    )
    assert (made.file, made.line, made.col, made.hint) == ("references/a.md", 8, 3, "add a check")
    assert dict(made.data) == {"step": 2, "reason": "no_verify_cue"}
    assert made.span == (8, 11)


def test_a_built_finding_keeps_the_rules_of_a_finding() -> None:
    with pytest.raises(ValueError, match="1-based"):
        finding("SK-FM-001", "error", "x", line=0)


# --- body lines -------------------------------------------------------------------------------


def test_body_lines_are_numbered_from_the_first_body_line() -> None:
    assert body_lines("alpha\nbeta\n\ngamma\n", 5) == (
        BodyLine(5, "alpha"),
        BodyLine(6, "beta"),
        BodyLine(7, ""),
        BodyLine(8, "gamma"),
    )


def test_body_lines_have_no_phantom_line_after_the_last_newline() -> None:
    assert body_lines("a\n", 1) == (BodyLine(1, "a"),)
    assert body_lines("a", 1) == (BodyLine(1, "a"),)
    assert body_lines("a\n\n", 1) == (BodyLine(1, "a"), BodyLine(2, ""))
    assert body_lines("", 1) == ()


def test_body_lines_fold_crlf() -> None:
    assert body_lines("a\r\nb\r\n", 1) == (BodyLine(1, "a"), BodyLine(2, "b"))


def test_a_line_over_the_regex_limit_is_left_out_and_the_numbers_do_not_shift() -> None:
    long = "x" * (MAX_REGEX_LINE_CHARS + 1)
    exact = "y" * MAX_REGEX_LINE_CHARS
    assert body_lines(f"a\n{long}\n{exact}\nb\n", 1) == (
        BodyLine(1, "a"),
        BodyLine(3, exact),
        BodyLine(4, "b"),
    )


def test_the_long_lines_are_counted() -> None:
    long = "x" * (MAX_REGEX_LINE_CHARS + 1)
    assert long_line_count(f"a\n{long}\n{long}\n{'y' * MAX_REGEX_LINE_CHARS}\n") == 2
    assert long_line_count("short\n") == 0
    assert long_line_count("") == 0


# --- fences -----------------------------------------------------------------------------------


def test_a_fenced_block_is_a_range_of_file_lines_with_its_delimiters() -> None:
    body = "text\n```bash\nls\n```\nmore\n~~~\nx\n~~~\n"
    assert fence_line_ranges(body, 10) == ((11, 13), (15, 17))


def test_a_fence_needs_the_same_character_and_at_least_the_length_to_close() -> None:
    body = "````\n```\n~~~~\n````\nafter\n"
    assert fence_line_ranges(body, 1) == ((1, 4),)


def test_an_unclosed_fence_runs_to_the_last_line() -> None:
    assert fence_line_ranges("a\n```\nb\nc\n", 1) == ((2, 4),)


def test_an_indented_fence_counts_and_a_backtick_info_string_does_not() -> None:
    assert fence_line_ranges("  ```\nx\n  ```\n", 1) == ((1, 3),)
    assert fence_line_ranges("```a`b\nx\n", 1) == ()


def test_a_backtick_in_the_info_string_of_a_tilde_fence_does_not_stop_it_opening() -> None:
    assert fence_line_ranges("~~~ a`b\nx\n~~~\n", 1) == ((1, 3),)


def test_a_run_of_two_fence_characters_is_not_a_fence_and_tildes_are_one() -> None:
    assert fence_line_ranges("``\ntext\n``\n", 1) == ()
    assert fence_line_ranges("~~\ntext\n~~\n", 1) == ()
    assert fence_line_ranges("~~~\ntext\n~~~\n", 1) == ((1, 3),)
    assert fence_line_ranges("~~~\ntext\n```\nmore\n", 1) == ((1, 4),)


def test_a_body_without_a_fence_has_no_range() -> None:
    assert fence_line_ranges("plain\ntext\n", 1) == ()
    assert fence_line_ranges("", 1) == ()


def test_a_closing_fence_may_have_trailing_spaces_and_nothing_else() -> None:
    assert fence_line_ranges("```\nx\n```  \ny\n", 1) == ((1, 3),)
    assert fence_line_ranges("```\nx\n``` y\ny\n", 1) == ((1, 4),)


# --- Markdown ---------------------------------------------------------------------------------


def test_the_tokens_of_a_body_include_tables() -> None:
    types = [token.type for token in markdown_tokens("| a | b |\n| - | - |\n| 1 | 2 |\n")]
    assert "table_open" in types
    assert "td_open" in types


def test_the_tokens_of_a_numbered_list_carry_their_numbers() -> None:
    tokens = markdown_tokens("1. one\n2. two\n4. four\n")
    numbers = [token.info for token in tokens if token.type == "list_item_open"]
    assert numbers == ["1", "2", "4"]


def test_the_same_body_is_parsed_once() -> None:
    body = "# Title\n\ntext\n"
    assert markdown_tokens(body) is markdown_tokens(body)
    assert markdown_tokens(body) is not markdown_tokens(body + "\n")


def test_a_fenced_one_dot_line_is_a_fence_and_not_a_list() -> None:
    types = [token.type for token in markdown_tokens("```\n1. x\n2. y\n```\n")]
    assert "fence" in types
    assert "ordered_list_open" not in types


def test_importing_the_helpers_loads_no_markdown_library() -> None:
    code = (
        "import sys\n"
        "import yakiire.core.lint.rules.common\n"
        "print(','.join(m for m in ('markdown_it', 'ruamel') if m in sys.modules))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


# --- where a key sits -------------------------------------------------------------------------


def test_a_frontmatter_key_is_found_where_the_parser_saw_it() -> None:
    skill = parsed("---\nname: demo\ndescription: Use when asked.\n---\nbody\n")
    assert key_position(skill, "name") == (2, 1)
    assert key_position(skill, "description") == (3, 1)


def test_a_key_the_file_does_not_have_is_anchored_at_the_first_frontmatter_line() -> None:
    skill = parsed("---\nname: demo\n---\nbody\n")
    assert key_position(skill, "description") == (2, 1)


def test_a_skill_with_no_frontmatter_anchors_at_the_first_frontmatter_line() -> None:
    assert key_position(parsed("no frontmatter\n"), "name") == (2, 1)


# --- quotes -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text, expected_words",
    [
        ("say `I am here` now", ["say", "now"]),
        ('say "you can" now', ["say", "now"]),
        ("say “we do” now", ["say", "now"]),
        ("say 'my turn' now", ["say", "now"]),
        ("keep it and don't touch", ["keep", "it", "and", "don't", "touch"]),
        ("the user's file is 'x'", ["the", "user's", "file", "is"]),
        ("no quotes at all", ["no", "quotes", "at", "all"]),
    ],
)
def test_quoted_spans_are_cut_out(text: str, expected_words: list[str]) -> None:
    assert strip_quoted(text).split() == expected_words


def test_an_apostrophe_inside_a_word_does_not_open_a_quote() -> None:
    assert strip_quoted("it's fine and that's fine").split() == [
        "it's",
        "fine",
        "and",
        "that's",
        "fine",
    ]


def test_an_unclosed_quote_cuts_nothing() -> None:
    assert strip_quoted('say "you can now').split() == ["say", '"you', "can", "now"]
    assert strip_quoted("one `tick only").split() == ["one", "`tick", "only"]


def test_the_cut_leaves_a_space_so_the_neighbours_do_not_join() -> None:
    assert strip_quoted("a`b`c") == "a c"


# --- rules from the catalog -------------------------------------------------------------------


def _skill_check(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    return ()


def _plugin_check(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
    return ()


def test_a_skill_rule_takes_its_spec_from_the_catalog() -> None:
    made = skill_rule("SK-WF-001", _skill_check, needs="body")
    assert made.spec is BY_ID["SK-WF-001"]
    assert made.check is _skill_check
    assert made.needs == "body"
    assert made.plugin_check is None


def test_a_rule_that_runs_on_both_scopes_brings_its_plugin_check() -> None:
    made = skill_rule("SK-SEC-001", _skill_check, plugin_check=_plugin_check)
    assert made.spec is BY_ID["SK-SEC-001"]
    assert made.plugin_check is _plugin_check
    with pytest.raises(ValueError, match="plugin_check"):
        skill_rule("SK-SEC-001", _skill_check)


def test_a_plugin_rule_takes_its_spec_from_the_catalog() -> None:
    made = plugin_rule("SK-PLG-001", _plugin_check)
    assert made.spec is BY_ID["SK-PLG-001"]
    assert made.check is _plugin_check


def test_a_rule_of_the_wrong_scope_or_one_the_catalog_lacks_is_refused() -> None:
    with pytest.raises(ValueError, match="scope"):
        skill_rule("SK-PLG-001", _skill_check)
    with pytest.raises(ValueError, match="scope"):
        plugin_rule("SK-FM-001", _plugin_check)
    with pytest.raises(ValueError, match="catalog"):
        skill_rule("SK-NOPE-001", _skill_check)
    with pytest.raises(ValueError, match="catalog"):
        plugin_rule("SK-NOPE-001", _plugin_check)

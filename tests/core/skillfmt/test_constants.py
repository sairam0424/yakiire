"""Every constant and regex of S01 5.1, pinned (RULESET_VERSION 1.0.0).

The spec says the regexes are "tuned only with a ruleset bump", so each pattern string is pinned
by a digest: the sha256 of the string, taken from the spec's own code block by executing it (the
long patterns are split in the source to fit the line length, and the digest proves the pieces
join to the spec's text). Behaviour is pinned next to it with positive and negative examples,
including the spec's oracle 5: `Helps with PDFs.` fails TRIGGER_RE and matches VAGUE_RE.
"""

import hashlib
import re
from typing import Any, get_args

import pytest

from yakiire.core.skillfmt import constants
from yakiire.core.skillfmt import ignore_grammar as base_ignore
from yakiire.core.skillfmt.constants import (
    ABS_PATH_RE,
    ACTION_VERBS,
    BACKSLASH_RE,
    BOOLEAN_STRINGS,
    CLAUDE_CODE_FIELDS,
    CMD_SPAN_RE,
    CONTEXT_VALUES,
    EFFORT_VALUES,
    ERR_HEADING_RE,
    GENERIC_NAME_SEGMENTS,
    HOME_RE,
    HOOK_IF_EVENTS,
    IGNORE_RE,
    INTERACTIVE_RE,
    NAME_RE,
    NONPROC_RE,
    OS_CMD_RE,
    OUT_LANGS,
    PATH_REF_RE,
    PRONOUN_RE,
    RESERVED_NAMES,
    RESERVED_SUBSTRINGS,
    RETRY_ONLY_RE,
    SEVERITIES,
    SHELL_LANGS,
    SHELL_VALUES,
    SPEC_FIELDS,
    STEP_HEAD_RE,
    TARGET_FIELDS,
    TARGETS,
    TIER_RANK,
    TIERS,
    TIME_RE,
    TRIGGER_RE,
    VAGUE_RE,
    VERIFY_CUES,
    VERIFY_RE,
    Severity,
    Target,
    Tier,
    build_verify_re,
)
from yakiire.core.skillfmt.split import DEFAULT_MAX_FRONTMATTER_BYTES


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


# --- numbers and words ----------------------------------------------------------------------

NUMBERS = [
    ("RULESET_VERSION", "1.0.0"),
    ("MAX_NAME_LEN", 64),
    ("MAX_DESC_CHARS", 1024),
    ("MAX_COMPAT_CHARS", 500),
    ("CC_LISTING_DESC_CAP", 1536),
    ("MAX_SKILL_LINES_EXCLUSIVE", 500),
    ("MAX_BODY_TOKENS", 5000),
    ("STAGE1_TARGET_TOKENS", 100),
    ("STAGE1_WARN_TOKENS", 150),
    ("BYTES_PER_TOKEN", 4),
    ("MAX_SKILL_MD_BYTES", 1_048_576),
    ("MAX_FRONTMATTER_BYTES", 65_536),
    ("MAX_FLOW_DEPTH", 32),
    ("MAX_INDENT", 64),
    ("MAX_REGEX_LINE_CHARS", 10_000),
    ("DISCOVERY_ENTRY_CAP", 500),
    ("REF_TOC_MIN_LINES", 100),
    ("MIN_DESC_CHARS", 40),
    ("MAX_ACTIONS_PER_STEP", 3),
    ("MIN_TABLE_DATA_ROWS", 2),
    ("MIN_FIX_WORDS", 2),
    ("HOOK_MAX_COUNT", 1024),
    ("HOOK_MAX_MATCHER_CHARS", 16_384),
    # our own additions beyond the spec (plan D10): a run deadline and a findings cap per skill
    ("LINT_TIME_BUDGET_S", 60),
    ("MAX_FINDINGS_PER_SKILL", 10_000),
]


@pytest.mark.parametrize(("name", "value"), NUMBERS)
def test_the_constant_has_the_spec_value(name: str, value: object) -> None:
    actual = getattr(constants, name)
    assert actual == value
    assert type(actual) is type(value)


def test_the_frontmatter_limit_is_the_splitters_default_so_the_two_cannot_drift() -> None:
    assert constants.MAX_FRONTMATTER_BYTES == DEFAULT_MAX_FRONTMATTER_BYTES


def test_the_stage1_warning_threshold_is_above_the_target() -> None:
    assert constants.STAGE1_WARN_TOKENS > constants.STAGE1_TARGET_TOKENS


def test_the_ignore_comment_grammar_is_the_base_one_not_a_copy() -> None:
    assert IGNORE_RE is base_ignore.IGNORE_RE


def test_the_hook_events_that_accept_an_if_are_the_six_of_the_spec() -> None:
    assert (
        frozenset(
            {
                "PreToolUse",
                "PostToolUse",
                "PostToolUseFailure",
                "PermissionRequest",
                "PermissionDenied",
                "PreSkillShellCommand",
            }
        )
        == HOOK_IF_EVENTS
    )


def test_the_reserved_names_and_substrings() -> None:
    assert frozenset({"synced", "anthropic-skills"}) == RESERVED_NAMES
    assert set(RESERVED_SUBSTRINGS) == {"anthropic", "claude"}


def test_the_generic_name_segments() -> None:
    assert (
        frozenset({"helper", "utils", "tools", "documents", "data", "files"})
        == GENERIC_NAME_SEGMENTS
    )


def test_the_twenty_claude_code_fields() -> None:
    assert len(CLAUDE_CODE_FIELDS) == 20
    assert (
        frozenset(
            [
                "name",
                "description",
                "when_to_use",
                "argument-hint",
                "arguments",
                "disable-model-invocation",
                "user-invocable",
                "allowed-tools",
                "disallowed-tools",
                "model",
                "effort",
                "context",
                "agent",
                "background",
                "hooks",
                "paths",
                "shell",
                "metadata",
                "license",
                "compatibility",
            ]
        )
        == CLAUDE_CODE_FIELDS
    )


def test_the_six_spec_fields() -> None:
    assert (
        frozenset({"name", "description", "license", "allowed-tools", "metadata", "compatibility"})
        == SPEC_FIELDS
    )
    assert SPEC_FIELDS <= CLAUDE_CODE_FIELDS


def test_the_target_field_sets_follow_the_spec_row_for_row() -> None:
    assert dict(TARGET_FIELDS) == {
        "claude-code": CLAUDE_CODE_FIELDS,
        "agent-skills": SPEC_FIELDS,
        "claude-ai": SPEC_FIELDS,
        "codex": SPEC_FIELDS,
        "cursor": SPEC_FIELDS | {"paths", "disable-model-invocation", "icon", "color"},
        "opencode": SPEC_FIELDS | {"disable-model-invocation"},
        "gemini": frozenset({"name", "description"}),
    }


def test_there_is_a_field_set_for_every_target_and_nothing_else() -> None:
    assert set(TARGET_FIELDS) == set(TARGETS)
    assert get_args(Target.__value__) == TARGETS
    assert len(TARGETS) == 7


def test_the_enumerated_frontmatter_values() -> None:
    assert EFFORT_VALUES == ("low", "medium", "high", "xhigh", "max")
    assert CONTEXT_VALUES == ("fork",)
    assert SHELL_VALUES == ("bash", "powershell")


def test_the_boolean_like_strings_are_lower_case_and_complete() -> None:
    assert frozenset({"yes", "no", "on", "off", "true", "false", "1", "0"}) == BOOLEAN_STRINGS


def test_the_tiers_rank_domain_below_core_below_always_on() -> None:
    assert TIER_RANK == {"domain": 0, "core": 1, "always-on": 2}
    assert TIERS == ("domain", "core", "always-on")
    assert get_args(Tier.__value__) == TIERS
    assert [TIER_RANK[tier] for tier in TIERS] == [0, 1, 2]


def test_the_severities() -> None:
    assert SEVERITIES == ("error", "warn", "info")
    assert get_args(Severity.__value__) == SEVERITIES


def _store(target: Any, key: str, value: object) -> None:
    target[key] = value


def test_the_mappings_are_read_only_and_the_sets_are_frozen() -> None:
    with pytest.raises(TypeError):
        _store(TIER_RANK, "extra", 3)
    with pytest.raises(TypeError):
        _store(TARGET_FIELDS, "extra", frozenset())
    for value in (
        HOOK_IF_EVENTS,
        RESERVED_NAMES,
        GENERIC_NAME_SEGMENTS,
        CLAUDE_CODE_FIELDS,
        SPEC_FIELDS,
        BOOLEAN_STRINGS,
        SHELL_LANGS,
        OUT_LANGS,
        ACTION_VERBS,
        *TARGET_FIELDS.values(),
    ):
        assert isinstance(value, frozenset)


def test_the_fence_language_sets() -> None:
    assert (
        frozenset(
            {
                "bash",
                "sh",
                "shell",
                "zsh",
                "console",
                "shell-session",
                "sh-session",
                "powershell",
                "pwsh",
                "bat",
                "cmd",
                "!",
            }
        )
        == SHELL_LANGS
    )
    assert frozenset({"text", "output", "expected", "stdout", "txt"}) == OUT_LANGS


def test_the_action_verbs_are_63_lower_case_words_and_no_verification_verb() -> None:
    assert len(ACTION_VERBS) == 63
    assert all(verb.isalpha() and verb == verb.lower() for verb in ACTION_VERBS)
    assert _digest("\n".join(sorted(ACTION_VERBS))) == "de1d3027f28ca16d"
    single_word_cues = {cue for cue in VERIFY_CUES if " " not in cue}
    assert not ACTION_VERBS & single_word_cues


def test_the_verify_cues_are_the_46_of_the_spec_in_the_spec_order() -> None:
    assert len(VERIFY_CUES) == 46
    assert len(set(VERIFY_CUES)) == 46
    assert _digest("\n".join(VERIFY_CUES)) == "f030027a5a287f1f"
    assert VERIFY_CUES[0] == "verify"
    assert VERIFY_CUES[-1] == "ok"


# --- the regex strings, pinned by digest ----------------------------------------------------

PATTERN_DIGESTS = [
    ("NAME_RE", NAME_RE, "8cfd8337f988ffe5"),
    ("TRIGGER_RE", TRIGGER_RE, "16887e7ea491e3a5"),
    ("PRONOUN_RE", PRONOUN_RE, "301ac888027ee0e0"),
    ("VAGUE_RE", VAGUE_RE, "945d8f53b924aa20"),
    ("TIME_RE", TIME_RE, "b4c45764c3e138dd"),
    ("ABS_PATH_RE", ABS_PATH_RE, "bdef7f6679c958f1"),
    ("HOME_RE", HOME_RE, "1c2e057f897ec731"),
    ("OS_CMD_RE", OS_CMD_RE, "97ccd219385be7ad"),
    ("INTERACTIVE_RE", INTERACTIVE_RE, "a9ac26665102338a"),
    ("PATH_REF_RE", PATH_REF_RE, "e21ae45b5da14acd"),
    ("BACKSLASH_RE", BACKSLASH_RE, "cfd881205750c18d"),
    ("IGNORE_RE", IGNORE_RE, "ace44c05b86c8887"),
    ("STEP_HEAD_RE", STEP_HEAD_RE, "32c4cd877dd575de"),
    ("NONPROC_RE", NONPROC_RE, "f1a3fed31151988e"),
    ("ERR_HEADING_RE", ERR_HEADING_RE, "5a294399765681b6"),
    ("RETRY_ONLY_RE", RETRY_ONLY_RE, "d12e583e426b8f98"),
    ("CMD_SPAN_RE", CMD_SPAN_RE, "1d78881d3980ab27"),
]


@pytest.mark.parametrize(("name", "pattern", "digest"), PATTERN_DIGESTS)
def test_the_pattern_text_is_the_spec_text(
    name: str, pattern: re.Pattern[str], digest: str
) -> None:
    assert _digest(pattern.pattern) == digest, name


@pytest.mark.parametrize(("name", "pattern", "digest"), PATTERN_DIGESTS)
def test_every_pattern_is_a_compiled_text_pattern(
    name: str, pattern: re.Pattern[str], digest: str
) -> None:
    assert isinstance(pattern, re.Pattern), name
    assert isinstance(pattern.pattern, str), name


# --- the regexes, by behaviour --------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("pdf-processing", True),
        ("a", True),
        ("a1-b2-c3", True),
        ("0", True),
        ("PDF-Processing", False),
        ("-pdf", False),
        ("pdf-", False),
        ("pdf--processing", False),
        ("a_b", False),
        ("a b", False),
        ("café", False),
        ("", False),
    ],
)
def test_name_re_accepts_lower_case_ascii_words_joined_by_single_hyphens(
    name: str, expected: bool
) -> None:
    assert (NAME_RE.fullmatch(name) is not None) is expected


def test_name_re_dollar_accepts_a_trailing_newline_so_callers_must_use_fullmatch() -> None:
    assert NAME_RE.match("pdf\n") is not None
    assert NAME_RE.fullmatch("pdf\n") is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Use when the user asks for a PDF.", True),
        ("Use this skill when summarising logs.", True),
        ("use for quick checks", True),
        ("Use if the build fails", True),
        ("Helps when the user wants a report", True),
        ("Triggers on any mention of invoices", True),
        ("Invoke when a migration is needed", True),
        ("Helps with PDFs.", False),
        ("Processes Excel files and generates reports", False),
        ("Useful for PDFs", False),
        ("Please reuse for later", False),
    ],
)
def test_trigger_re_finds_a_when_to_use_phrase(text: str, expected: bool) -> None:
    assert (TRIGGER_RE.search(text) is not None) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("I can help you process Excel files", True),
        ("You can use this to process Excel files", True),
        ("We will merge them. Our tool is fast", True),
        ("Ask me about it", True),
        ("I'm a helper", True),
        ("Processes Excel files and generates reports", False),
        ("Reviews pull requests", False),
        ("Idle time is measured", False),
        ("mean youth", False),
    ],
)
def test_pronoun_re_finds_first_and_second_person(text: str, expected: bool) -> None:
    assert (PRONOUN_RE.search(text) is not None) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Helps with PDFs.", True),
        ("helps with anything", True),
        ("Assists with code review", True),
        ("Processes data", True),
        ("Handles files quickly", True),
        ("manages documents", True),
        ("Does stuff", True),
        ("does stuff with all sorts of things", True),
        ("  Helps with PDFs", True),
        ("Helps with extracting tables from scanned PDF reports for the finance team today", False),
        ("Processes Excel files and generates reports", False),
        ("Checks API health", False),
    ],
)
def test_vague_re_matches_only_a_whole_short_vague_description(text: str, expected: bool) -> None:
    assert (VAGUE_RE.match(text) is not None) is expected


def test_oracle_5_helps_with_pdfs_is_vague_and_has_no_trigger() -> None:
    text = "Helps with PDFs."
    assert len(text) == 16
    assert TRIGGER_RE.search(text) is None
    assert VAGUE_RE.match(text) is not None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("available before August 2025", True),
        ("until 2026", True),
        ("as of January 2026", True),
        ("since 2024", True),
        ("after 2025", True),
        ("currently supported", True),
        ("the latest version", True),
        ("Before 1999", False),
        ("in 2024", False),
        ("a currency", False),
        ("latest versions", False),
        ("after the 2025 release", False),
    ],
)
def test_time_re_finds_a_statement_that_will_go_stale(text: str, expected: bool) -> None:
    assert (TIME_RE.search(text) is not None) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("see /Users/alice/notes", True),
        ("open /home/bob/project", True),
        ("C:\\Users\\carol\\Desktop", True),
        ("/usr/local/bin/tool", False),
        ("~/notes", False),
        ("/Users/", False),
        ("relative/Users/x", True),
    ],
)
def test_abs_path_re_finds_a_user_specific_absolute_path(text: str, expected: bool) -> None:
    assert (ABS_PATH_RE.search(text) is not None) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("copy to ~/notes", True),
        ("~/", True),
        ("a ~/b", True),
        ("path~/b", False),
        ("a.~/b", False),
        ("a ~~/b", False),
        ("no home here", False),
    ],
)
def test_home_re_finds_a_home_relative_path(text: str, expected: bool) -> None:
    assert (HOME_RE.search(text) is not None) is expected


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("brew install jq", True),
        ("  $ brew install jq", True),
        ("$ pbcopy < file", True),
        ("pbpaste", False),
        ("xdg-open index.html", True),
        ("apt-get update", True),
        ("apt install curl", True),
        ("yum install x", True),
        ("choco install x", True),
        ("osascript -e 'beep'", True),
        ("open -a Safari", True),
        ("open index.html", False),
        ("aptitude install x", False),
        ("echo brew install", False),
        ("brewing", False),
    ],
)
def test_os_cmd_re_matches_a_line_that_starts_with_an_os_specific_command(
    line: str, expected: bool
) -> None:
    assert (OS_CMD_RE.match(line) is not None) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("name = input('who? ')", True),
        ("input (", True),
        ("import getpass", True),
        ("read -p 'continue? ' ans", True),
        ("import inquirer", True),
        ("inputs are read from stdin", False),
        ("the input file", False),
        ("reading input", False),
    ],
)
def test_interactive_re_finds_a_prompt_for_input(text: str, expected: bool) -> None:
    assert (INTERACTIVE_RE.search(text) is not None) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("see scripts/missing.py", ["scripts/missing.py"]),
        ("run ./scripts/a.sh now", ["./scripts/a.sh"]),
        ("[guide](references/guide.md).", ["references/guide.md"]),
        ("assets/logo.png and scripts/b.py.", ["assets/logo.png", "scripts/b.py"]),
        ("${CLAUDE_SKILL_DIR}/scripts/run.sh", ["${CLAUDE_SKILL_DIR}/scripts/run.sh"]),
        ("scripts/../../etc/passwd", ["scripts/../../etc/passwd"]),
        ("scripts/dir/deep/file.py", ["scripts/dir/deep/file.py"]),
        ("myscripts/x.py", []),
        ("a/scripts/b.py", []),
        ("../scripts/a.py", []),
        ("scripts/", []),
        ("scripts", []),
        ("see the references folder", []),
    ],
)
def test_path_ref_re_finds_references_into_the_three_stage3_folders(
    text: str, expected: list[str]
) -> None:
    assert [match.group(0) for match in PATH_REF_RE.finditer(text)] == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("scripts\\helper.py", True),
        ("see references\\sub\\guide.md", True),
        ("assets\\logo.png", True),
        ("scripts/helper.py", False),
        ("myscripts\\x", False),
        ("scripts\\", False),
    ],
)
def test_backslash_re_finds_a_windows_style_reference(text: str, expected: bool) -> None:
    assert (BACKSLASH_RE.search(text) is not None) is expected


@pytest.mark.parametrize(
    ("text", "number"),
    [
        ("Step 1: Install", "1"),
        ("step2 run", "2"),
        ("Phase 3", "3"),
        ("Stage 4 - deploy", "4"),
        ("1. Do it", "1"),
        ("  12) Then this", "12"),
    ],
)
def test_step_head_re_reads_the_step_number(text: str, number: str) -> None:
    match = STEP_HEAD_RE.match(text)
    assert match is not None
    assert (match.group(1) or match.group(2)) == number


@pytest.mark.parametrize("text", ["Steps", "Install", "1.Do it", "1. ", "Step one", "v1. x"])
def test_step_head_re_rejects_a_heading_that_is_not_a_step(text: str) -> None:
    assert STEP_HEAD_RE.match(text) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("When to use", True),
        ("Use when", True),
        ("Triggers", True),
        ("Trigger", True),
        ("Prerequisites", True),
        ("Requirement", True),
        ("Inputs", True),
        ("Outputs", True),
        ("Examples", True),
        ("Options", True),
        ("Notes", True),
        ("References", True),
        ("Gotchas", True),
        ("Checklist", True),
        ("Error recovery", True),
        ("Troubleshooting", True),
        ("Failure modes", True),
        ("Install the tool", False),
        ("Run the tests", False),
        ("Step 1", False),
    ],
)
def test_nonproc_re_marks_headings_whose_lists_are_not_procedures(
    text: str, expected: bool
) -> None:
    assert (NONPROC_RE.match(text) is not None) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Error recovery", True),
        ("Error handling", True),
        ("Troubleshooting", True),
        ("Failure mode", True),
        ("Failure modes", True),
        ("Common errors", True),
        ("Common failures and fixes", True),
        ("Common problems and remedies", True),
        ("Failures and fixes", True),
        ("Failure and remedies", True),
        ("Recovery", True),
        ("error recovery", True),
        ("Error recovery steps", False),
        ("Recovery plan", False),
        ("Errors", False),
    ],
)
def test_err_heading_re_matches_a_whole_error_recovery_heading(text: str, expected: bool) -> None:
    assert (ERR_HEADING_RE.match(text) is not None) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Try again.", True),
        ("Retry.", True),
        ("retry", True),
        ("Please try again", True),
        ("Please just try again!", True),
        ("Re-run it.", True),
        ("rerun", True),
        ("Run it again.", True),
        ("run again", True),
        ("Try it once more later.", True),
        ("Try again later", True),
        ("Try again with a corrected URL", False),
        ("Check the URL spelling, then run step 2 again.", False),
        ("Retry with --verbose", False),
        ("Read stderr and retry", False),
    ],
)
def test_retry_only_re_matches_a_fix_that_says_nothing_but_to_retry(
    text: str, expected: bool
) -> None:
    assert (RETRY_ONLY_RE.match(text) is not None) is expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("git status", True),
        ("git", True),
        ("$ git status", True),
        ("python3 scripts/check_url.py", True),
        ("curl -s https://example.test", True),
        ("yakiire lint check .", True),
        ("pytest -q", True),
        ("./run.sh", True),
        ("../bin/tool", True),
        ("/usr/bin/env python", True),
        ("scripts/report.py --format markdown", True),
        ("references/guide.md", True),
        ("${CLAUDE_SKILL_DIR}/scripts/run.sh", True),
        ("${CLAUDE_PLUGIN_ROOT}/bin/tool", True),
        ("mcp__server__tool", True),
        ("gitx status", False),
        ("the git status", False),
        ("hello world", False),
        ("python3x script", False),
        ("", False),
    ],
)
def test_cmd_span_re_recognises_something_a_shell_would_run(text: str, expected: bool) -> None:
    assert (CMD_SPAN_RE.match(text) is not None) is expected


# --- VERIFY_RE ------------------------------------------------------------------------------


def test_verify_re_is_built_by_build_verify_re_and_ignores_case() -> None:
    rebuilt = build_verify_re()
    assert rebuilt.pattern == VERIFY_RE.pattern
    assert rebuilt.flags == VERIFY_RE.flags
    assert VERIFY_RE.flags & re.IGNORECASE


@pytest.mark.parametrize("cue", VERIFY_CUES)
def test_verify_re_finds_every_cue_in_a_sentence(cue: str) -> None:
    assert VERIFY_RE.search(f"Then {cue}.") is not None
    assert VERIFY_RE.search(f"THEN {cue.upper()}!") is not None
    assert VERIFY_RE.search(f"({cue})") is not None


@pytest.mark.parametrize("cue", [cue for cue in VERIFY_CUES if " " in cue])
def test_a_space_in_a_cue_matches_any_run_of_whitespace(cue: str) -> None:
    assert VERIFY_RE.search("a " + cue.replace(" ", "   ") + " b") is not None
    assert VERIFY_RE.search("a " + cue.replace(" ", "\n") + " b") is not None
    assert VERIFY_RE.search("a " + cue.replace(" ", "") + " b") is None


@pytest.mark.parametrize(
    "text",
    [
        "checking the output",
        "okay",
        "token",
        "ok-ish",
        "pre-check",
        "non zero",
        "unverified",
        "return value",
        "outputs_dir",
        "",
        "Done.",
        "Move on.",
    ],
)
def test_verify_re_needs_whole_words(text: str) -> None:
    assert VERIFY_RE.search(text) is None


@pytest.mark.parametrize(
    "text",
    [
        "Expect `200`; any other code means the service is unhealthy.",
        "It exits 0 and prints `SMOKE OK` when every endpoint passes.",
        "Confirm the output names each failing endpoint.",
        "The script exits 0 for a well-formed URL",
        "This returns non-zero on failure",
    ],
)
def test_verify_re_finds_the_cues_of_the_clean_fixture(text: str) -> None:
    assert VERIFY_RE.search(text) is not None

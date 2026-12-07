"""What is said about one step (S01 5.5 steps 4 to 7): its actions, its soft-verify cue, its
concrete command and the check of its result.

The prose of a step is its text with each fence cut out as a boundary and each inline code span put
away as a placeholder, so that the words of a command are never read as the words of the author. A
sentence ends at `.`, `?`, `!` or `:` followed by blank space; the connectives `then`, `next`,
`now`, `finally`, `also`, `first`, `and` and `after that` are stripped from its front; it counts as
an action when its first word is one of `ACTION_VERBS`. A cue before the command is no result check.
"""

import pytest

from tests.core.lint.workflow_helpers import first_step
from yakiire.core.lint.rules.workflow_steps import (
    Step,
    count_actions,
    find_command,
    has_result_check,
    has_verify_cue,
)
from yakiire.core.skillfmt.constants import ACTION_VERBS, OUT_LANGS, SHELL_LANGS, VERIFY_CUES

PROGRAMS = [
    "git",
    "uv",
    "uvx",
    "pip",
    "python",
    "python3",
    "node",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "bun",
    "cargo",
    "go",
    "make",
    "docker",
    "kubectl",
    "gh",
    "claude",
    "yakiire",
    "yk",
    "aifx",
    "curl",
    "jq",
    "rg",
    "grep",
    "sed",
    "awk",
    "cat",
    "ls",
    "cd",
    "mkdir",
    "rm",
    "cp",
    "mv",
    "chmod",
    "bash",
    "sh",
    "ruff",
    "mypy",
    "pytest",
    "terraform",
    "aws",
    "az",
    "gcloud",
    "helm",
    "bazel",
]


def _step(*item: str) -> Step:
    """The first step of a list whose first item is the given lines (the first is the marker's
    line, the others are indented into the item)."""
    head, *rest = item
    body = f"1. {head}\n" + "".join(f"   {line}\n" for line in rest) + "2. next\n"
    return first_step(body)


def _fenced(lang: str, content: str, *, before: str = "Do it:", after: str = "") -> Step:
    block = [before, "", f"```{lang}", *content.split("\n"), "```"]
    return _step(*block, *(["", after] if after else []))


# --- count_actions ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "count"),
    [
        ("Open the file. Edit it. Save it.", 3),
        ("Open the file. Edit it. Save it. Run it.", 4),
        ("Open the terminal. Set the variable. Write the URL. Run the probe:", 4),
        ("Run it", 1),
        ("Run", 1),
        ("", 0),
        ("Probe it. Render it. Look at it. Reply to it.", 0),
        ("The tool will run it. We then open it.", 0),
        ("Do not run it.", 0),
        ("Verify the build. Check it. Confirm it. Validate it. Ensure it. Assert it.", 0),
        ("RUN it. run it. Run it.", 3),
        ("Open a! Open b? Open c: Open d. Open e", 5),
        ("Open a.Open b", 1),
        ("Open a:Open b", 1),
        ("Open a.  \tOpen b", 2),
        ("Run `a` and `b`.", 1),
        ("Run `a`. Run `b`.", 2),
        ("`open` the file.", 0),
        ("(run it)", 1),
        ('"Run" it.', 1),
        ("Runs it. Opened it.", 0),
    ],
)
def test_the_actions_are_the_sentences_that_start_with_an_action_verb(
    text: str, count: int
) -> None:
    assert count_actions(_step(text)) == count


@pytest.mark.parametrize("verb", sorted(ACTION_VERBS))
def test_every_action_verb_counts_in_any_case_and_its_other_forms_do_not(verb: str) -> None:
    assert count_actions(_step(f"{verb} the thing.")) == 1
    assert count_actions(_step(f"{verb.upper()} the thing.")) == 1
    assert count_actions(_step(f"{verb.capitalize()} the thing.")) == 1
    assert count_actions(_step(f"{verb}ing the thing.")) == 0
    assert count_actions(_step(f"x{verb} the thing.")) == 0


@pytest.mark.parametrize(
    "text",
    [
        "Then run x.",
        "then run x.",
        "THEN run x.",
        "Next, run x.",
        "Next run x.",
        "Now run x.",
        "Finally, run x.",
        "Also run x.",
        "First run x.",
        "First, run x.",
        "And run x.",
        "After that, run x.",
        "After   that run x.",
        "First, and then run x.",
        "Then, next, now, finally, also, first, and, run x.",
        "Then   \t run x.",
    ],
)
def test_a_connective_in_front_of_the_verb_is_stripped_however_many(text: str) -> None:
    assert count_actions(_step(text)) == 1


@pytest.mark.parametrize(
    "text",
    ["Afterwards run x.", "Thence run x.", "Nowhere run x.", "Android run x.", "Firstly run x."],
)
def test_a_word_that_only_starts_like_a_connective_is_the_first_word(text: str) -> None:
    assert count_actions(_step(text)) == 0


@pytest.mark.parametrize(
    "text",
    [
        "Thenrun x.",
        "Nextrun x.",
        "Nowrun x.",
        "Finallyrun x.",
        "Alsorun x.",
        "Firstrun x.",
        "Andrun x.",
        "After thatrun x.",
        "Then, nowrun x.",
    ],
)
def test_a_connective_glued_to_a_verb_is_one_word_and_no_action(text: str) -> None:
    assert count_actions(_step(text)) == 0


@pytest.mark.parametrize(
    "text",
    [
        "`a` run it.",
        "`a` `b` run it.",
        "Then `a` run it.",
        "(`a`) run it.",
        '"`a`" run it.',
        "- `a` run it.",
    ],
)
def test_a_sentence_that_starts_with_a_code_span_has_no_first_word(text: str) -> None:
    assert count_actions(_step(text)) == 0


def test_a_connective_alone_is_not_an_action() -> None:
    assert count_actions(_step("Then.")) == 0
    assert count_actions(_step("And then, finally.")) == 0


def test_the_four_actions_of_the_spec_example_are_four_and_three_are_three() -> None:
    assert count_actions(_step("Open it. Set it. Write it.")) == 3
    assert count_actions(_step("Open it. Set it. Write it. Run it.")) == 4


def test_a_fence_ends_a_sentence_and_the_text_after_it_starts_a_new_one() -> None:
    assert count_actions(_fenced("bash", "y", before="Run x:", after="Then open z.")) == 2
    assert count_actions(_fenced("bash", "y", before="Run x", after="open z")) == 2


def test_the_words_inside_a_fence_are_no_actions() -> None:
    assert count_actions(_fenced("bash", "run it. open it. save it. write it. add it.")) == 0
    assert count_actions(_fenced("", "Run it. Open it. Save it. Write it. Add it.")) == 0


def test_the_items_of_a_nested_list_are_sentences_of_their_own() -> None:
    step = _step("Open the app:", "- Set a", "- Add b", "- Run c")
    assert count_actions(step) == 4


def test_paragraphs_are_sentences_of_their_own_but_a_line_break_is_not() -> None:
    assert count_actions(_step("Open a", "", "Edit b")) == 2
    assert count_actions(_step("Open a", "Edit b")) == 1


def test_a_cell_of_a_table_in_a_step_is_read_as_text() -> None:
    step = _step("Fill in:", "", "| Run a |", "|---|", "| Add b |")
    assert count_actions(step) == 2


def test_a_heading_step_counts_its_heading_too() -> None:
    step = first_step("## Step 1: Install the tool\n\nRun it. Open it.\n\n## Step 2: x\n")
    assert count_actions(step) == 3


def test_a_comment_in_a_step_is_not_read() -> None:
    assert count_actions(_step("Run it. <!-- Open it. Save it. Write it. -->")) == 1


# --- has_verify_cue -----------------------------------------------------------------------------


@pytest.mark.parametrize("cue", VERIFY_CUES)
def test_every_cue_is_found_whole_in_any_case(cue: str) -> None:
    assert has_verify_cue(_step(f"The tool {cue} here."))
    assert has_verify_cue(_step(f"The tool {cue.upper()} here."))
    assert has_verify_cue(_step(f"The tool {cue.capitalize()}."))
    assert has_verify_cue(_step(f"({cue})"))
    assert has_verify_cue(_step(f"{cue}"))


@pytest.mark.parametrize("cue", [cue for cue in VERIFY_CUES if " " in cue])
def test_a_cue_of_two_words_takes_any_blank_run_between_them(cue: str) -> None:
    assert has_verify_cue(_step(f"Then {cue.replace(' ', '   ')} now."))
    assert has_verify_cue(_step(f"Then {cue.replace(' ', chr(9))} now."))
    assert not has_verify_cue(_step(f"Then {cue.replace(' ', '_')} now."))


@pytest.mark.parametrize(
    "text",
    [
        "checkpoint",
        "pre-check",
        "re-verify",
        "recheck",
        "check-in",
        "okay",
        "token",
        "unchecked",
        "verifying",
        "xverify",
        "verifyx",
        "snake_check",
        "check_it",
        "Reply with the text.",
        "Do it.",
        "",
    ],
)
def test_a_word_that_only_holds_a_cue_is_not_one(text: str) -> None:
    assert not has_verify_cue(_step(text))


def test_a_cue_next_to_punctuation_or_a_code_span_is_found() -> None:
    assert has_verify_cue(_step("It should print `x`."))
    assert has_verify_cue(_step("Check`x`"))
    assert has_verify_cue(_step("`x`check"))  # the code span is put away; nothing joins it
    assert has_verify_cue(_step("Stop, check."))


def test_a_cue_in_code_is_no_cue() -> None:
    assert not has_verify_cue(_step("Run `check` and `verify`."))
    assert not has_verify_cue(_fenced("bash", "check\nverify\nexit code"))
    assert not has_verify_cue(_fenced("", "expect ok"))
    assert not has_verify_cue(_fenced("python", "assert x"))


@pytest.mark.parametrize("lang", sorted(OUT_LANGS))
def test_a_fence_of_expected_output_is_a_cue(lang: str) -> None:
    assert has_verify_cue(_fenced(lang, "ok"))
    assert has_verify_cue(_fenced(lang.upper(), "ok"))
    assert has_verify_cue(_fenced(f"{lang} title=x", "ok"))


@pytest.mark.parametrize("lang", ["bash", "python", "json", "", "textual", "outputs", "te xt"])
def test_a_fence_of_another_language_is_no_cue(lang: str) -> None:
    assert not has_verify_cue(_fenced(lang, "ok"))


def test_a_cue_in_a_comment_is_no_cue() -> None:
    assert not has_verify_cue(_step("Run it <!-- check -->"))


def test_the_heading_of_a_heading_step_can_hold_the_cue() -> None:
    steps = [
        first_step("## Step 1: Verify the build\n\n## Step 2: x\n"),
        first_step("## Step 2: x\n\nbody\n\n## Step 3: Verify\n"),
    ]
    assert has_verify_cue(steps[0])
    assert not has_verify_cue(steps[1])


def test_a_cue_in_a_nested_item_or_a_later_paragraph_is_found() -> None:
    assert has_verify_cue(_step("Run it:", "- then expect ok"))
    assert has_verify_cue(_step("Run it:", "", "", "Confirm it."))


# --- find_command -------------------------------------------------------------------------------


@pytest.mark.parametrize("lang", sorted(SHELL_LANGS))
def test_a_fence_of_a_shell_language_is_a_command_whatever_it_holds(lang: str) -> None:
    for content in ("anything at all", "echo hi", ""):
        step = _fenced(lang, content)
        found = find_command(step)
        assert found is not None
        assert step.parts[found].kind == "fence"
        assert step.parts[found].lang == lang
    assert find_command(_fenced(lang.upper(), "x")) is not None


@pytest.mark.parametrize("lang", ["python", "json", "yaml", "text", "output", "bashx", "xbash"])
def test_a_fence_of_another_language_is_no_command_even_with_a_command_in_it(lang: str) -> None:
    assert find_command(_fenced(lang, "git status")) is None
    assert find_command(_fenced(lang, "$ uv sync")) is None


@pytest.mark.parametrize("program", PROGRAMS)
def test_a_fence_without_a_language_is_a_command_when_it_starts_with_a_program(
    program: str,
) -> None:
    assert find_command(_fenced("", f"{program} --help")) is not None
    assert find_command(_fenced("", program)) is not None
    assert find_command(_fenced("", f"$ {program} x")) is not None
    assert find_command(_fenced("", f"  {program} x")) is not None
    assert find_command(_fenced("", f"{program}-x --help")) is None
    assert find_command(_fenced("", f"xx{program} --help")) is None


@pytest.mark.parametrize(
    "first",
    [
        "./run.sh",
        "../run.sh",
        "/usr/bin/env x",
        "scripts/run.sh",
        "references/x.md",
        "assets/x",
        "${CLAUDE_SKILL_DIR}/scripts/x",
        "${CLAUDE_PLUGIN_ROOT}/x",
        "mcp__server__tool",
    ],
)
def test_a_fence_that_starts_with_a_path_or_a_tool_is_a_command(first: str) -> None:
    assert find_command(_fenced("", first)) is not None


@pytest.mark.parametrize(
    "first",
    ["echo hi", "export X=1", "ls-files", "gitx status", "{}", "x", "# git status", "-- git"],
)
def test_a_fence_without_a_language_that_starts_with_anything_else_is_no_command(
    first: str,
) -> None:
    assert find_command(_fenced("", first)) is None


def test_the_first_line_that_is_not_blank_is_the_one_read() -> None:
    assert find_command(_fenced("", "\n\n  git status")) is not None
    assert find_command(_fenced("", " \n\t\ngit status")) is not None
    assert find_command(_fenced("", "echo x\ngit status")) is None
    assert find_command(_fenced("", " \n \n")) is None
    assert find_command(_fenced("", "")) is None


@pytest.mark.parametrize("program", ["uv sync", "git status", "$ ls", "pytest -q", "./x.sh"])
def test_an_inline_code_span_that_starts_with_a_command_is_one(program: str) -> None:
    step = _step(f"Run `{program}` now.")
    found = find_command(step)
    assert found == 1
    assert step.parts[found].kind == "code"


@pytest.mark.parametrize("code", ["200", "https://x", "SMOKE OK", "x", "echo hi", "--flag", "a/b"])
def test_an_inline_code_span_that_is_no_command_is_none(code: str) -> None:
    assert find_command(_step(f"Expect `{code}` now.")) is None


def test_blanks_around_the_code_of_a_span_do_not_hide_the_command() -> None:
    assert find_command(_step("Run `  uv sync  ` now.")) is not None
    assert find_command(_step("Run `uv sync   ` now.")) is not None
    assert find_command(_step("Run ` \t` now.")) is None
    assert find_command(_step("Run ` ` now.")) is None


def test_the_first_command_of_the_step_is_found_whether_a_span_or_a_fence() -> None:
    inline_first = _step("Use `git x` first:", "", "```bash", "y", "```")
    found = find_command(inline_first)
    assert found is not None
    assert inline_first.parts[found].kind == "code"
    fence_first = _step("Do:", "", "```bash", "y", "```", "", "Then `git x`.")
    found = find_command(fence_first)
    assert found is not None
    assert fence_first.parts[found].kind == "fence"


def test_a_step_with_no_code_has_no_command() -> None:
    assert find_command(_step("Do the thing.")) is None
    assert find_command(first_step("1.\n2. x\n")) is None


def test_a_heading_with_a_command_is_a_command() -> None:
    step = first_step("## Step 1: Run `uv sync`\n\n## Step 2: x\n")
    assert find_command(step) == 1


# --- has_result_check ---------------------------------------------------------------------------


def _checked(step: Step) -> bool:
    command = find_command(step)
    assert command is not None
    return has_result_check(step, command)


def test_a_cue_after_the_command_is_a_result_check() -> None:
    assert _checked(_fenced("bash", "x", after="Expect `200`."))
    assert _checked(_fenced("bash", "x", after="It exits 0 and prints `OK` when it passes."))
    assert _checked(_fenced("bash", "x", after="Confirm the output."))


def test_a_cue_before_the_command_is_not_a_result_check() -> None:
    step = _fenced("bash", "x", before="Expect `200` from:")
    assert has_verify_cue(step)
    assert not _checked(step)
    assert not _checked(_fenced("bash", "x", before="Check it:", after="Done."))


def test_a_step_that_ends_with_the_command_has_no_result_check() -> None:
    assert not _checked(_fenced("bash", "x"))
    assert not _checked(_fenced("bash", "x", after="Done."))
    assert not _checked(_fenced("bash", "x", after=""))


@pytest.mark.parametrize("lang", sorted(OUT_LANGS))
def test_a_fence_of_expected_output_after_the_command_is_a_result_check(lang: str) -> None:
    step = _step("Run it:", "", "```bash", "x", "```", "", f"```{lang}", "ok", "```")
    assert _checked(step)


@pytest.mark.parametrize("lang", sorted(OUT_LANGS))
def test_a_fence_of_expected_output_before_the_command_does_not_count(lang: str) -> None:
    step = _step("It shows:", "", f"```{lang}", "ok", "```", "", "```bash", "x", "```")
    command = find_command(step)
    assert command is not None
    assert step.parts[command].lang == "bash"
    assert has_verify_cue(step)
    assert not has_result_check(step, command)


def test_an_inline_command_is_checked_by_what_follows_it_in_the_sentence() -> None:
    assert _checked(_step("Run `uv sync` and check the exit code."))
    assert _checked(_step("Run `uv sync`", "", "Confirm it."))
    assert not _checked(_step("Check `uv sync`."))
    assert not _checked(_step("Run `uv sync`."))


def test_the_text_after_a_later_code_span_is_part_of_what_follows() -> None:
    assert _checked(_step("Run `uv sync` then `ls`; expect ok."))
    assert _checked(_step("Run `uv sync`, then `ls` and check."))


def test_only_the_first_command_decides_where_the_result_check_starts() -> None:
    step = _step("Do:", "", "```bash", "a", "```", "", "```bash", "b", "```", "", "Expect x.")
    assert _checked(step)
    step = _step("Expect x:", "", "```bash", "a", "```", "", "```bash", "b", "```", "", "Done.")
    assert not _checked(step)


def test_a_cue_in_code_after_the_command_is_no_result_check() -> None:
    assert not _checked(_step("Run `uv sync`, then `check`."))
    assert not _checked(_step("Do:", "", "```bash", "a", "```", "", "```python", "check", "```"))


def test_a_cue_in_a_comment_after_the_command_is_no_result_check() -> None:
    assert not _checked(_step("Run `uv sync` <!-- check -->"))


def test_a_cue_at_the_start_of_the_text_right_after_the_command_is_found() -> None:
    assert _checked(_step("Run `uv sync`check"))
    assert _checked(_step("Run `uv sync` check"))


def test_a_cue_inside_a_word_after_the_command_is_none() -> None:
    assert not _checked(_step("Run `uv sync` and see the checkpoint."))

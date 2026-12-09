"""Where a suppression comment must sit: real `lint check` runs, held against the README.

A well-formed `yakiire:ignore` comment in the wrong place silences nothing and nothing says so, so
the README has to say where each kind of finding looks for its comment. The rules of the code
(`yakiire.core.lint.suppress`) are three. A finding about a step is silenced by a comment inside
the lines of that step and by nothing outside them. Any other finding of the body is silenced by a
comment on the same line. A finding that no comment can sit next to (one about the frontmatter, one
reported at the start of the file, one in another file, every `SK-WF-003`) is silenced by any
comment of its rule in the body. A comment inside a code span or a fenced block is not read.

Each case builds a skill folder in `tmp_path` and runs the real command, so a change of the code
that moves a place turns a case red, and a change of the README turns the claims red.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.test_docs_support import Claim, missing_claims, read_docs, run_in_repo

README: Final = "README.md"
SKILL: Final = "place"
TRIGGER: Final = f"Use when the user asks for the {SKILL} skill. Replies with a fixed marker."
NO_TRIGGER: Final = "Replies with a fixed marker for a test harness."
FENCE: Final = "`" * 3
STEP_RULE: Final = "SK-WF-002"
STEP_MESSAGE: Final = "step {number}: no concrete command"
NO_STEPS: Final = "no numbered steps found"
PATH_RULE: Final = "SK-PORT-002"
SCRIPT_RULE: Final = "SK-SCRIPT-001"
DESCRIPTION_RULE: Final = "SK-DESC-004"
ERROR_TABLE_RULE: Final = "SK-WF-003"
MALFORMED_RULE: Final = "SK-CFG-001"
REASON: Final = 'reason="a reason that the test gives"'
ABSOLUTE_PATH: Final = "/Users/alice/notes.txt"
FRONTMATTER_END: Final = 4  # the line of the closing `---` that `run_lint` writes


def comment(rule: str) -> str:
    return f"<!-- yakiire:ignore {rule} {REASON} -->"


@dataclass(frozen=True, slots=True)
class Seen:
    """A finding of a real run: rule, message, file and whether a comment silenced it."""

    rule_id: str
    message: str
    file: str
    line: int
    suppressed: bool


@dataclass(frozen=True, slots=True)
class LintRun:
    """What `lint check --json` printed for one skill, and what it wrote to standard error."""

    findings: tuple[Seen, ...]
    stderr: str


def run_lint(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    body: str,
    *,
    description: str = TRIGGER,
    scripts: dict[str, str] | None = None,
) -> LintRun:
    """Write the skill `place` with `body` (and the files of `scripts`) and lint it."""
    folder = tmp_path / SKILL
    folder.mkdir()
    head = f"---\nname: {SKILL}\ndescription: {description}\n---\n\n"
    (folder / "SKILL.md").write_text(head + body, encoding="utf-8")
    for relative, text in (scripts or {}).items():
        target = folder / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    printed = run_in_repo(monkeypatch, tmp_path, "lint", "check", str(folder), "--json")
    assert printed.exit_code == 0, printed.stdout
    rows = json.loads(printed.stdout)["skills"][0]["findings"]
    found = tuple(
        Seen(row["rule_id"], row["message"], Path(row["file"]).name, row["line"], row["suppressed"])
        for row in rows
    )
    return LintRun(found, printed.stderr)


def silenced(run: LintRun, rule: str) -> tuple[str, ...]:
    """The messages of the findings of `rule` that a comment silenced, in report order."""
    return tuple(each.message for each in run.findings if each.rule_id == rule and each.suppressed)


def printed_messages(run: LintRun, rule: str) -> tuple[str, ...]:
    """The messages of every finding of `rule`, silenced or not."""
    return tuple(each.message for each in run.findings if each.rule_id == rule)


def steps(*numbers: int) -> tuple[str, ...]:
    return tuple(STEP_MESSAGE.format(number=number) for number in numbers)


# --- a finding about a step ---------------------------------------------------------------------


def numbered(*, above: str = "", on_two: str = "", under_two: str = "", after: str = "") -> str:
    """Three numbered steps with no command, and a place for a comment around step 2."""
    lines = ["# Place", ""]
    if above:
        lines += [above, ""]
    lines += [
        "1. Reply with the text PLACE and nothing else.",
        f"2. Say that the work is done in a short sentence of your own.{on_two}",
    ]
    if under_two:
        lines.append(under_two)
    lines.append("3. Tell the user the result in prose.")
    if after:
        lines += ["", after]
    return "\n".join(lines) + "\n"


def headed(*, before_two: str = "", in_two: str = "", in_detail: str = "") -> str:
    """Three steps written as headings, with a place for a comment around step 2."""
    detail = f"### Detail\n\nMore on the second thing.\n{in_detail}\n" if in_detail else ""
    return (
        "# Place\n\n## Step 1: first\n\nSay the first thing.\n"
        f"{before_two}\n## Step 2: second\n\nSay the second thing.\n{in_two}\n{detail}"
        "## Step 3: third\n\nSay the third thing.\n"
    )


STEP_RULE_COMMENT: Final = comment(STEP_RULE)
CODE_BLOCK: Final = f"\n   {FENCE}text\n   {STEP_RULE_COMMENT}\n   {FENCE}"
STEP_CASES: Final = {
    "on the line of the step": (numbered(on_two=f" {STEP_RULE_COMMENT}"), steps(2)),
    "on a line under the step that belongs to it": (
        numbered(under_two=f"   {STEP_RULE_COMMENT}"),
        steps(2),
    ),
    "under the heading of the step": (headed(in_two=STEP_RULE_COMMENT), steps(2)),
    "under a lower heading inside the step": (headed(in_detail=STEP_RULE_COMMENT), steps(2)),
    "above a heading, which closes the step before it": (
        headed(before_two=STEP_RULE_COMMENT),
        steps(1),
    ),
    "above the first step": (numbered(above=STEP_RULE_COMMENT), ()),
    "after the last step": (numbered(after=STEP_RULE_COMMENT), ()),
    "in a code span of the step": (numbered(on_two=f" `{STEP_RULE_COMMENT}`"), ()),
    "in a code block of the step": (numbered(under_two=CODE_BLOCK), ()),
}


@pytest.mark.parametrize("label", STEP_CASES)
def test_a_finding_about_a_step_is_silenced_by_a_comment_inside_its_lines_only(
    label: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    body, expected = STEP_CASES[label]
    run = run_lint(monkeypatch, tmp_path, body)
    assert len(printed_messages(run, STEP_RULE)) == 3
    assert silenced(run, STEP_RULE) == expected, label
    assert silenced(run, "SK-WF-001") == (), "a comment silences the rule it names, no other"


def test_a_comment_in_the_wrong_place_is_not_reported_and_the_finding_is_printed_as_it_was(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    run = run_lint(monkeypatch, tmp_path, numbered(above=STEP_RULE_COMMENT))
    assert run.stderr == ""
    assert MALFORMED_RULE not in {each.rule_id for each in run.findings}
    assert silenced(run, STEP_RULE) == ()
    assert printed_messages(run, STEP_RULE) == steps(1, 2, 3)


# --- any other finding of the body --------------------------------------------------------------


def path_body(*, above: str = "", same: str = "", below: str = "") -> str:
    lines = ["# Place", ""]
    if above:
        lines += [above, ""]
    lines.append(f"Read {ABSOLUTE_PATH} now.{same}")
    if below:
        lines += ["", below]
    lines += ["", "1. Reply with the text PLACE and nothing else."]
    return "\n".join(lines) + "\n"


PATH_COMMENT: Final = comment(PATH_RULE)
PATH_CASES: Final = {
    "on the same line": (path_body(same=f" {PATH_COMMENT}"), True),
    "on the line above": (path_body(above=PATH_COMMENT), False),
    "on the line below": (path_body(below=PATH_COMMENT), False),
}


@pytest.mark.parametrize("label", PATH_CASES)
def test_a_finding_that_names_no_step_is_silenced_by_a_comment_on_its_own_line_only(
    label: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    body, expected = PATH_CASES[label]
    run = run_lint(monkeypatch, tmp_path, body)
    found = [each for each in run.findings if each.rule_id == PATH_RULE]
    assert [each.suppressed for each in found] == [expected], label


# --- a finding that no comment can sit next to --------------------------------------------------


def test_a_finding_about_the_frontmatter_is_silenced_by_a_comment_anywhere_in_the_body(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    body = numbered(after=comment(DESCRIPTION_RULE))
    run = run_lint(monkeypatch, tmp_path, body, description=NO_TRIGGER)
    assert [each.suppressed for each in run.findings if each.rule_id == DESCRIPTION_RULE] == [True]


def test_a_finding_about_the_absence_of_steps_is_silenced_by_a_comment_anywhere_in_the_body(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    body = f"# Place\n\nSay the thing in prose.\n\n{STEP_RULE_COMMENT}\n"
    run = run_lint(monkeypatch, tmp_path, body)
    assert printed_messages(run, STEP_RULE) == (NO_STEPS,)
    assert silenced(run, STEP_RULE) == (NO_STEPS,)
    assert silenced(run, "SK-WF-001") == ()


def test_the_finding_about_the_error_table_is_silenced_by_a_comment_anywhere_in_the_body(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    body = numbered(above=comment(ERROR_TABLE_RULE))
    run = run_lint(monkeypatch, tmp_path, body)
    assert [each.suppressed for each in run.findings if each.rule_id == ERROR_TABLE_RULE] == [True]


def test_a_finding_about_an_error_section_with_no_table_is_silenced_far_from_its_heading(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    body = (
        "# Place\n\n1. Reply with the text PLACE and nothing else.\n\n## Error recovery\n\n"
        f"There is no table here.\n\n{comment(ERROR_TABLE_RULE)}\n"
    )
    run = run_lint(monkeypatch, tmp_path, body)
    found = [each for each in run.findings if each.rule_id == ERROR_TABLE_RULE]
    assert [(each.line, each.suppressed) for each in found] == [(10, True)]
    assert found[0].line > FRONTMATTER_END


def test_a_finding_in_another_file_is_silenced_by_a_comment_anywhere_in_the_body(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    body = (
        "# Place\n\n1. Run `bash scripts/ask.sh` and confirm that it prints ASKED.\n\n"
        f"{comment(SCRIPT_RULE)}\n"
    )
    script = '#!/bin/bash\necho one\necho two\necho three\necho four\nread -p "Name: " NAME\n'
    run = run_lint(monkeypatch, tmp_path, body, scripts={"scripts/ask.sh": script})
    found = [each for each in run.findings if each.rule_id == SCRIPT_RULE]
    assert [(each.file, each.suppressed) for each in found] == [("ask.sh", True)]
    assert found[0].line > FRONTMATTER_END


# --- what the README says -----------------------------------------------------------------------


def test_the_readme_says_where_each_kind_of_finding_looks_for_its_comment() -> None:
    claims = (
        Claim(
            README,
            "a well-formed comment in the wrong place silences nothing, and no note says that "
            "it was not used",
            "a comment in the wrong place is not reported",
        ),
        Claim(
            README,
            "is silenced only by a comment inside the lines of that step, and only for that "
            "rule and that step",
            "a finding about a step",
        ),
        Claim(
            README,
            "or, for a step written as a heading, the lines down to the next heading of the "
            "same or a higher level",
            "the lines of a step that is a heading",
        ),
        Claim(README, "A comment above the step, or after it, is not enough.", "outside the step"),
        Claim(
            README,
            "is silenced only by a comment on the same line as the finding",
            "any other finding of the body",
        ),
        Claim(
            README,
            "is silenced by a comment of its rule anywhere in the body",
            "a finding that no comment can sit next to",
        ),
        Claim(
            README,
            "A comment inside a code block or a code span is not read.",
            "code is not read for comments",
        ),
    )
    assert not missing_claims(claims, read_docs(README))

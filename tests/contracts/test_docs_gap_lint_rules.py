"""Two behaviours of `lint check` that the documents say as limits: `SK-REF-001` and `--ignore`.

`SK-REF-001` takes every path that begins with `scripts/`, `references/` or `assets/` for a file of
the skill, wherever the body writes it. An illustrative path in a sentence or a code block is an
error when no such file is there, and no comment silences an error. Only two ways of writing a path
are left alone in running text and in code: a folder in front of it (`my-skill/scripts/x.py`) and a
folder written with a slash and no name after it (`scripts/`). The target of a link is looked up
whatever it looks like.

A rule that `--ignore` leaves out, and a rule that the `ignore` of a `yakiire-lint.toml` leaves out
at tier domain, is mentioned nowhere on the screen. The JSON report lists it under `checks` with the
status `n/a`, which is also the status of a rule that `--select` did not choose. The file is the
nearest one found from the first path upward, so one in a folder that the user does not own can
lower the number of warnings; `--config` names the file to read instead.

Each is a real run on a small folder under `tmp_path`, with the controls that show the cause.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    Sandbox,
    as_list,
    as_object,
    as_text,
    lint_findings,
    skill_text,
)
from tests.contracts.test_docs_scoped import (
    CHANGELOG,
    LINT,
    README,
    Scoped,
    check,
    in_bullet,
    in_section,
)

RULE: Final = "SK-REF-001"
WORKFLOW_WARNINGS: Final = ("SK-WF-001", "SK-WF-002", "SK-WF-003")
GATE_FAILED: Final = 1
CLEAN: Final = 0
NOT_APPLICABLE: Final = "n/a"
CONFIG_IGNORING_THE_WORKFLOW_RULES: Final = 'ignore = ["SK-WF-001", "SK-WF-002", "SK-WF-003"]\n'
COMMENT_BELOW: Final = (
    '<!-- yakiire:ignore SK-REF-001 reason="an illustrative path, not a file" -->'
)


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Sandbox:
    return Sandbox.create(tmp_path, monkeypatch)


# --- SK-REF-001: which paths are counted --------------------------------------------------------

COUNTED: Final = {
    "a sentence": "1. See scripts/helper.py for the details.\n",
    "a code span": "1. Run `scripts/helper.py` and check it.\n",
    "a code block": "1. Run it:\n\n```\nscripts/helper.py\n```\n",
    "a dot and a slash": "1. See ./scripts/helper.py for the details.\n",
    "the skill folder variable": "1. See ${CLAUDE_SKILL_DIR}/scripts/helper.py for it.\n",
    "a folder that is not there": "1. See references/guides for the details.\n",
    "a link": "1. See [the helper](scripts/helper.py) for the details.\n",
    "a link with a folder in front": "1. See [it](my-skill/scripts/helper.py) for it.\n",
    "a link to a bare folder": "1. See [the folder](scripts/) for the details.\n",
    "a comment below": f"1. See scripts/helper.py for it.\n\n{COMMENT_BELOW}\n",
    "a comment on the line": f"1. See scripts/helper.py for it. {COMMENT_BELOW}\n",
}
LEFT_ALONE: Final = {
    "a folder in front, in a sentence": "1. See my-skill/scripts/helper.py for the details.\n",
    "a folder in front, in a code span": "1. Run `my-skill/scripts/helper.py` and check it.\n",
    "a bare folder, in a sentence": "1. See the scripts/ folder for the details.\n",
    "a bare folder, in a code span": "1. See the `references/` and `assets/` folders.\n",
    "a bare folder, in a code block": "1. Look in:\n\n```\nscripts/\n```\n",
}


def _references(box: Sandbox, body: str) -> list[dict[str, object]]:
    box.write({"demo/SKILL.md": skill_text("demo", body)})
    ran = box.run("lint", "check", "demo", "--select", RULE, "--json")
    return [item for item in lint_findings(ran) if as_text(item["rule_id"]) == RULE]


@pytest.mark.parametrize("body", COUNTED.values(), ids=COUNTED.keys())
def test_a_path_written_like_this_is_an_error_when_the_file_is_not_there(
    box: Sandbox, body: str
) -> None:
    found = _references(box, body)
    assert len(found) == 1
    assert as_text(found[0]["severity"]) == "error"
    assert as_text(found[0]["message"]).endswith(" does not exist in the skill folder")
    assert found[0].get("suppressed") is not True


@pytest.mark.parametrize("body", LEFT_ALONE.values(), ids=LEFT_ALONE.keys())
def test_a_path_written_like_this_is_not_counted_in_running_text_or_code(
    box: Sandbox, body: str
) -> None:
    assert _references(box, body) == []


def test_the_same_path_is_no_finding_when_the_file_is_there(box: Sandbox) -> None:
    box.write({"demo/scripts/helper.py": b"print(1)\n"})
    assert _references(box, COUNTED["a sentence"]) == []


def test_a_comment_does_not_silence_the_error_and_the_run_fails_the_gate(box: Sandbox) -> None:
    box.write({"demo/SKILL.md": skill_text("demo", COUNTED["a comment below"])})
    ran = box.run("lint", "check", "demo", "--select", RULE)
    assert ran.exit_code == GATE_FAILED
    assert "suppressed" not in ran.stdout
    assert "error SK-REF-001 scripts/helper.py does not exist" in ran.stdout


REF_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        LINT,
        "**Paths in the text.** `SK-REF-001` takes a path that begins with `scripts/`, "
        "`references/` or `assets/` for a file of the skill wherever the body writes it, in a "
        "sentence, a code span or a code block, and it is an error when that file is not there; "
        "a comment cannot silence it. A path with a folder in front of it "
        "(`my-skill/scripts/x.py`) is not counted, nor is a folder written with a slash and no "
        "name after it (`scripts/`), so that is how to write an illustrative path; the target of "
        "a link is looked up whatever it looks like.",
        "which paths SK-REF-001 counts and how to write one that is only an example",
    ),
    in_bullet(
        CHANGELOG,
        "- `SK-REF-001` counts a path",
        "that begins with `scripts/`, `references/` or `assets/` as a reference wherever the "
        "body writes it (a sentence, a code span, a code block, a link), and its error cannot "
        "be suppressed by a comment; a path with a folder in front of it and a bare `scripts/` "
        "are not counted outside a link",
        "the changelog line on the paths that SK-REF-001 counts",
    ),
)


@pytest.mark.parametrize("claim", REF_CLAIMS, ids=lambda claim: claim.document)
def test_the_documents_say_which_paths_are_counted_and_how_to_write_an_example(
    claim: Scoped,
) -> None:
    assert check((claim,)) == []


# --- --ignore and a config file: rules left out without a note ----------------------------------


def _clean(name: str) -> str:
    """A skill that has the three workflow warnings and no other: its description is long enough."""
    description = f"Use when asked to run the {name} helper on a folder of files."
    return f"---\nname: {name}\ndescription: {description}\n---\n# Demo\n"


def _skills(box: Sandbox) -> None:
    box.write(
        {
            "plain/SKILL.md": _clean("plain"),
            "withcfg/SKILL.md": _clean("withcfg"),
            "withcfg/yakiire-lint.toml": CONFIG_IGNORING_THE_WORKFLOW_RULES,
            "own.toml": "",
        }
    )


def _warnings(stdout: str) -> int:
    return sum(" warn " in line for line in stdout.splitlines())


def _status_of(box: Sandbox, folder: str, rule: str, *options: str) -> str:
    ran = box.run("lint", "check", folder, "--json", *options)
    skill = as_object(as_list(ran.document["skills"])[0])
    rows = [as_object(each) for each in as_list(skill["checks"])]
    return as_text(next(row["status"] for row in rows if as_text(row["rule_id"]) == rule))


def test_a_folder_that_has_no_config_is_reported_with_its_warnings(box: Sandbox) -> None:
    _skills(box)
    ran = box.run("lint", "check", "plain")
    assert (ran.exit_code, ran.stderr) == (CLEAN, "")
    assert [rule for rule in WORKFLOW_WARNINGS if f" {rule} " in ran.stdout] == [*WORKFLOW_WARNINGS]


def test_the_config_of_the_checked_folder_leaves_rules_out_with_no_note_on_the_screen(
    box: Sandbox,
) -> None:
    _skills(box)
    ran = box.run("lint", "check", "withcfg")
    assert (ran.exit_code, ran.stderr) == (CLEAN, "")
    assert (
        ran.stdout
        == "1 skill, 0 errors, 0 warnings, 0 infos; blocking 0; gate PASS (tier domain)\n"
    )
    assert all(rule not in ran.stdout for rule in WORKFLOW_WARNINGS)


def test_the_ignore_flag_leaves_a_rule_out_with_no_note_on_the_screen(box: Sandbox) -> None:
    _skills(box)
    ran = box.run("lint", "check", "plain", "--ignore", "SK-WF-001")
    assert (ran.exit_code, ran.stderr) == (CLEAN, "")
    assert _warnings(ran.stdout) == len(WORKFLOW_WARNINGS) - 1
    assert " SK-WF-001 " not in ran.stdout


@pytest.mark.parametrize("rule", WORKFLOW_WARNINGS)
def test_the_json_report_shows_a_rule_that_the_config_left_out_as_not_applicable(
    box: Sandbox, rule: str
) -> None:
    _skills(box)
    assert _status_of(box, "withcfg", rule) == NOT_APPLICABLE
    assert _status_of(box, "plain", rule) != NOT_APPLICABLE


def test_a_rule_that_select_did_not_choose_has_the_same_status(box: Sandbox) -> None:
    _skills(box)
    assert _status_of(box, "plain", "SK-WF-001", "--select", "SK-WF-002") == NOT_APPLICABLE


def test_the_config_is_found_from_the_first_path_and_not_from_the_second(box: Sandbox) -> None:
    _skills(box)
    first = box.run("lint", "check", "withcfg", "plain")
    assert _warnings(first.stdout) == 0
    second = box.run("lint", "check", "plain", "withcfg")
    assert _warnings(second.stdout) == len(WORKFLOW_WARNINGS) * 2


def test_the_config_option_names_the_file_to_read_instead_of_the_one_in_the_folder(
    box: Sandbox,
) -> None:
    _skills(box)
    ran = box.run("lint", "check", "withcfg", "--config", "own.toml")
    assert _warnings(ran.stdout) == len(WORKFLOW_WARNINGS)


IGNORE_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        LINT,
        "A rule that `--ignore` leaves out, or that the `ignore` of a file leaves out at tier "
        "domain, is mentioned nowhere on the screen: the JSON report lists it under `checks` as "
        "`n/a`, as it does a rule that `--select` did not choose. A `yakiire-lint.toml` that "
        "sits in the first folder you check, or above it, can therefore switch off warn and "
        "info rules and lower the number of warnings, also when you did not write it: name your "
        "own file with `--config` to know which one is read.",
        "what --ignore and a config file leave unsaid",
    ),
    in_bullet(
        CHANGELOG,
        "- `--ignore`, and the `ignore` of",
        "`--ignore`, and the `ignore` of a `yakiire-lint.toml` in the first folder checked (or "
        "above it), leave rules out without a note on the screen; the JSON report lists them "
        "under `checks` as `n/a`.",
        "the changelog line on rules that are left out without a note",
    ),
)


@pytest.mark.parametrize("claim", IGNORE_CLAIMS, ids=lambda claim: claim.document)
def test_the_documents_say_that_ignored_rules_leave_no_note(claim: Scoped) -> None:
    assert check((claim,)) == []

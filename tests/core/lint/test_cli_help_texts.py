"""The help of the lint commands says what exists and what each command does not do.

Each sentence is written out here on purpose: the help is the first documentation a person reads,
and the docs wave quotes it, so a change of one word is a change a test must notice. The terminal
is made 200 columns wide by the helper, and `plain` folds the white space of the box the help is
drawn in, so a sentence that was wrapped over two rows is found whole.
"""

import pytest

from tests.core.lint.cli_helpers import WIDE, lint, plain, runner
from yakiire.cli import app

CHECK_SENTENCES = [
    "Check skills against the 46 format rules and say whether they pass the gate.",
    "Reads the files under each PATH and never runs or imports any of them; uses no network.",
    "Writes only what --output and --record name.",
    "The text report goes to standard output and every note to standard error.",
    "Exit codes: 0 the gate passes and the coverage is complete, 1 a gate fails, "
    "2 a usage error, 3 the coverage is partial or a rule failed to run.",
    "A skill folder, a folder named skills, a plugin root or a repository.",
    "The gate to apply (default: domain).",
    "A client the skills must work with; repeat it (default: claude-code and agent-skills).",
    "Run only this rule id, this prefix ending at a hyphen (SK-FM) or this tag (@spec); repeat it.",
    "Leave this rule out; repeat it. Only a warn or info rule, and only at tier domain.",
    "Write the report to this file (private, replaced atomically) instead of printing it.",
    "What makes the exit code 1: a failed gate (blocking), any error finding (error), "
    "or any warn or error finding (warn).",
    "Also run claude plugin validate on each plugin root (needs claude on the path; "
    "off by default).",
    "Record the run in the database under the state folder (off by default).",
    "With --record: the state folder, an absolute path (default: $YAKIIRE_HOME, else ~/.yakiire).",
    "Read the settings from this file instead of the nearest yakiire-lint.toml.",
    "Print at most this many findings in the text report; the summary counts all of them "
    "and the JSON report lists all of them.",
]

COMMAND_SENTENCES = [
    (
        ["rules", "--help"],
        [
            "List the rules with their severity, the tier they block at and their tags.",
            "Only the rules with this tag: @spec, @uber, @uber-derived, @platform or @ours.",
        ],
    ),
    (
        ["explain", "--help"],
        [
            "Say why a rule exists, what fails and passes it, and how to fix it.",
            "A rule id, like SK-WF-003.",
        ],
    ),
    (
        ["stages", "--help"],
        [
            "Show how much each skill loads at its three stages; no rule is run.",
            "Stage 1 is the name and description listed in every session, stage 2 the body that "
            "loads when the skill runs, stage 3 the files read on demand.",
            "Reads the files under each PATH and never runs any of them.",
            "A skill folder, a folder named skills, a plugin root or a repository.",
        ],
    ),
]


@pytest.mark.parametrize("sentence", CHECK_SENTENCES)
def test_the_check_help_has_this_sentence(sentence: str) -> None:
    assert sentence in plain(lint("check", "--help").stdout)


@pytest.mark.parametrize(("args", "sentences"), COMMAND_SENTENCES)
def test_the_help_of_the_other_commands_has_these_sentences(
    args: list[str], sentences: list[str]
) -> None:
    shown = plain(lint(*args).stdout)
    for sentence in sentences:
        assert sentence in shown, sentence


def test_the_group_is_described_in_the_root_help() -> None:
    shown = plain(runner.invoke(app, ["--help"], env={"COLUMNS": WIDE}).stdout)
    assert "lint Check a skill against the format rules." in shown

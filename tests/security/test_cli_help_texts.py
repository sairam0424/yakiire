"""The words of the scan commands: the help of each, and the messages of an empty path and an
unknown rule.

test_cli.py holds that the help says what the commands do not do and what each exit code means, by
sentence, and a sentence that has a word added after its full stop still passes that check. Here
the whole description of each command is pinned: it must sit between two blanks in the help (which
Typer prints between the usage line and the first table), so a changed, shortened, lengthened or
emptied sentence fails. Each argument and option text is pinned the same way, with the type and
default that Typer prints around it left out.
"""

import re
from pathlib import Path
from typing import Final

import pytest

from tests.security import fixtures
from tests.security.cli_helpers import build, flat, run

STATIC: Final = (
    "This is a static scan: it only reads, never runs or imports what it reads, uses no network "
    "and calls no model. A result with no findings means no static finding, not that the thing "
    "is safe."
)
EXIT_OF_FOLDERS: Final = (
    "Exit status: 0 when no result reaches --fail-on and every file was read; 1 when some result "
    "reaches it; 3 when none does but some scan was incomplete; 2 for a usage error, a path that "
    "cannot be scanned or an internal error (2 wins over 1, and 1 over 3)."
)
FOLDER_NOTE: Final = (
    "That holds unless you pass an option that does more: --skillspector starts the optional "
    "scanner SkillSpector, which may send hashes to OSV, and --output and --record write."
)
EXIT_OF_SKILL_MORE: Final = (
    "The status is also 3 when a baseline is stale or has no verified approval, or when a "
    "requested SkillSpector run failed; it is also 2 when an option is refused: --home or "
    "--baseline without what it needs, --skillspector while it is off in the home config, an "
    "unsafe home, a baseline that cannot be read, or an --output that cannot be written."
)
ORDER_OF_REPORTS: Final = (
    "One report for each distinct folder, in the order given: text, or with --json one line of "
    "JSON each."
)
DESCRIPTIONS: Final = {
    "skill": " ".join(
        [
            "Scan skill folders for hidden text, injected instructions, remote execution and "
            "credential reads.",
            STATIC,
            FOLDER_NOTE,
            ORDER_OF_REPORTS,
            EXIT_OF_FOLDERS,
            EXIT_OF_SKILL_MORE,
        ]
    ),
    "plugin": " ".join(
        [
            "Scan plugin folders: the whole tree as a plugin, and each skills/NAME folder as a "
            "skill.",
            STATIC,
            FOLDER_NOTE,
            "The recommendation is the worst of the tree and its skills, and the scan is "
            "complete only when all of them are.",
            ORDER_OF_REPORTS,
            EXIT_OF_FOLDERS,
            EXIT_OF_SKILL_MORE,
        ]
    ),
    "text": " ".join(
        [
            "Scan a text with the eight text rules: standard input, or FILE when one is given.",
            STATIC,
            "At most 4 x --max-chars + 4 bytes are read. A text over --max-chars characters, or "
            "one that is not UTF-8, is not scanned at all (never a prefix) and the scan is "
            "incomplete.",
            "Exit status: 0 for a clean and complete text, 1 for any finding, 3 for an "
            "incomplete scan with no finding, 2 for a usage error or a file that cannot be read.",
        ]
    ),
    "rules": " ".join(
        [
            "List the static scan rules, with severity, confidence and where each one looks.",
            "This prints the built-in catalogue of ruleset 1.0.0. It reads no folder and writes "
            "nothing; the scan itself is static, offline and never runs the code it reads.",
        ]
    ),
    "explain": " ".join(
        [
            "Explain one scan rule: what it detects and how, its regexes, its examples.",
            "A static, read-only description from the built-in catalogue: it reads no folder and "
            "writes nothing. An id that is not a scan rule exits with 2.",
        ]
    ),
}
# What a table row says of an argument or an option; `\S+` stands for the type Typer prints there.
FOLDERS_ARGUMENT: Final = r"\* PATH \S+ Folders to scan, each distinct one once\. \[required\]"
FAIL_ON_OPTION: Final = (
    r"--fail-on \S+ The lowest recommendation that makes the exit status 1: caution, or "
    r"do-not-install\. \[default: do-not-install\]"
)
SKILL_OPTION_ROWS: Final = [
    r"--output \S+ Write the report to this file instead of standard output\.",
    r"--record \S+ Store this run in the yakiire home\.",
    r"--home \S+ The yakiire home folder that --record, --baseline and --skillspector use\.",
    r"--baseline \S+ A baseline file; it needs --tier and counts only with a verified approval\.",
    r"--tier <always-on\|core\|domain\|e",
    r"scanned: a baseline counts for some\.",
    r"--skillspector \S+ Also run SkillSpector, if the home config turns it on\.",
]
TABLE_ROWS: Final = {
    "skill": [FOLDERS_ARGUMENT, FAIL_ON_OPTION, *SKILL_OPTION_ROWS],
    "plugin": [FOLDERS_ARGUMENT, FAIL_ON_OPTION, *SKILL_OPTION_ROWS],
    "text": [
        r"FILE \S+ A text file; with none, standard input is read\. Options",
        r"--surface \S+ Where the text comes from: instruction \(prose\) or code\. "
        r"\[default: instruction\]",
        r"--max-chars .+? The most characters to scan; a longer text is not scanned at all\. "
        r"\[default: 1048576\]",
    ],
    "rules": [],
    "explain": [
        r"\* rule \S+ A rule id such as SCAN-EXEC-001, in any letter case\. \[required\]",
    ],
}
USAGE_ARGUMENTS: Final = {
    "skill": "[OPTIONS] {PATH}...",
    "plugin": "[OPTIONS] {PATH}...",
    "text": "[OPTIONS] [FILE]",
    "rules": "[OPTIONS]",
    "explain": "[OPTIONS] {rule}",
}
EMPTY_PATH_ERROR: Final = (
    "error: empty path: name a folder to scan (use . for the working folder)\n"
)


@pytest.mark.parametrize("command", list(DESCRIPTIONS))
def test_the_description_of_a_command_is_its_words_between_the_usage_and_the_tables(
    command: str,
) -> None:
    shown = flat(run(command, "--help").output)
    assert f" {DESCRIPTIONS[command]} " in shown


@pytest.mark.parametrize("command", list(USAGE_ARGUMENTS))
def test_the_usage_line_names_the_arguments_of_the_command(command: str) -> None:
    shown = flat(run(command, "--help").output)
    assert shown.startswith(f"Usage: root scan {command} {USAGE_ARGUMENTS[command]} ")


@pytest.mark.parametrize(
    ("command", "row"),
    [
        pytest.param(command, row, id=f"{command}-{number}")
        for command, rows in TABLE_ROWS.items()
        for number, row in enumerate(rows)
    ],
)
def test_the_text_of_each_argument_and_option_is_its_words_and_nothing_after_them(
    command: str, row: str
) -> None:
    assert re.search(row, flat(run(command, "--help").output))


@pytest.mark.parametrize("command", ["skill", "plugin"])
def test_an_empty_path_says_what_to_do_instead_and_that_is_all_it_says(
    command: str, tmp_path: Path
) -> None:
    result = run(command, "")
    assert (result.exit_code, result.stdout, result.stderr) == (2, "", EMPTY_PATH_ERROR)
    folder = build(fixtures.f01(), tmp_path, "clean")
    with_others = run(command, "", folder, "--json")
    assert with_others.exit_code == 2
    assert with_others.stderr == EMPTY_PATH_ERROR


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ("nope", "error: unknown rule 'nope': run 'yakiire scan rules' for the list\n"),
        (" nope ", "error: unknown rule ' nope ': run 'yakiire scan rules' for the list\n"),
        (
            "SK-FM-003",
            "error: unknown rule 'SK-FM-003': that is a lint rule, "
            "see 'yakiire lint explain SK-FM-003'\n",
        ),
        (
            "sk-fm-003",
            "error: unknown rule 'sk-fm-003': that is a lint rule, "
            "see 'yakiire lint explain sk-fm-003'\n",
        ),
    ],
    ids=["unknown", "blanks-kept-as-typed", "lint-rule", "lint-rule-in-lower-case"],
)
def test_an_unknown_rule_is_named_as_typed_and_told_where_to_look(rule: str, message: str) -> None:
    result = run("explain", rule)
    assert (result.exit_code, result.stdout, result.stderr) == (2, "", message)

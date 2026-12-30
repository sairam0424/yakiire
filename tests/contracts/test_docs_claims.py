"""What the three documents say about `lint` and `scan`, as phrases that have to be there.

The numbers are in `test_docs_numbers.py`, each taken from the constant that sets it. Here are the
facts without a number: what each tool reads and never does, what a clean result means, which rule
reports a link or a broken comment, the eight forms the scanner's frontmatter reader misses, and
what is not built yet. Some sentences are also tested away: the ones that said no command uses
the redaction helper (which stopped being true when `scan` began to use it), the install lines for
a package that has not been published, and the labels of the build plan (wave A and B, the
unpublished design documents), which a reader of the repository cannot look up.
"""

import re
from typing import Final

import pytest

from tests.contracts.test_docs_support import (
    RUNNER,
    Claim,
    missing_claims,
    option_names,
    read_doc,
    read_docs,
    section,
    squash,
)
from yakiire.cli import app
from yakiire.core.lint.render import NOTE_PREFIX
from yakiire.security.cli import PARTIAL_NOTE

README: Final = "README.md"
CHANGELOG: Final = "CHANGELOG.md"
SECURITY: Final = "SECURITY.md"
DOCUMENTS: Final = (README, CHANGELOG, SECURITY)
INTERNAL_ERROR: Final = "error: internal error ("
EIGHT_FORMS: Final = (
    "one flow mapping",
    "an escape",
    "explicit",
    "node properties",
    "an alias for a value",
    "an alias used as a key",
    "merge key",
    "a double-quoted value of `allowed-tools`",
)
DEFERRED: Final = (
    "records or withdraws the approval of a baseline",
    "is the default folder",
    "confidence interval",
)
CLAIMS: Final = (
    Claim(README, "never runs or imports what it reads", "lint reads and never runs"),
    Claim(README, "The scan never runs or imports what it reads", "scan reads and never runs"),
    Claim(README, "makes no network connection", "lint opens no connection"),
    Claim(README, "it uses no network and calls no model", "scan opens no connection"),
    Claim(README, "findings can be listed under it", "a SAFE result can still list findings"),
    Claim(README, "It does not mean that the skill is safe", "SAFE is not safe"),
    Claim(README, "`gate PASS` means that no finding blocks", "what a passing lint means"),
    Claim(README, f"starts with `{NOTE_PREFIX}`", "the prefix of every lint note"),
    Claim(README, f"(`{PARTIAL_NOTE}` on standard error)", "the stderr line of exit 3"),
    Claim(README, INTERNAL_ERROR, "the line of an unexpected exception"),
    Claim(README, "yakiire-lint.toml", "the file that sets the lint defaults"),
    Claim(
        README,
        "To keep a report without any of them, redirect standard output",
        "a scan report is kept by redirecting standard output",
    ),
    Claim(
        README,
        "`lint check`, `scan skill` and `scan plugin` write a report file if you pass `--output`",
        "the opening paragraph names the commands that can write a report",
    ),
    Claim(
        README,
        "counts only when the ledger of the state folder holds a verified approval for exactly "
        "that file, that tier and the running ruleset",
        "a baseline counts only with a verified approval",
    ),
    Claim(
        README,
        "not that it is the default folder",
        "the home check proves ownership and privacy, not the default folder",
    ),
    Claim(
        README,
        "SkillSpector may send hashes of what it reads to the OSV service",
        "the optional scanner may send hashes to OSV",
    ),
    Claim(
        README,
        "the `scan` commands write only what `--output` and `--record` name",
        "scan writes only what it is asked to write",
    ),
    Claim(
        README,
        "that gives other users any permission",
        "a state folder with any permission for group or others is refused",
    ),
    Claim(
        README,
        "a baseline file that cannot be read or is not valid, `--home` on its own",
        "the exit table names an invalid baseline file and a --home that nothing uses",
    ),
    Claim(README, "SCAN-AST-003", "a link the scan does not follow"),
    Claim(README, "different rules, on purpose", "lint and scan list a plugin's skills apart"),
    Claim(README, "matched in any letter case", "scan folds the case of the skills folder"),
    Claim(README, "`SCAN-INJ-003` reports it", "a comment over two lines is no allow-list"),
    Claim(README, "`SK-CFG-001` reports it as malformed", "a comment over two lines"),
    Claim(README, "Do not run `python -m yakiire` from inside it", "the unsafe way to start"),
    Claim(README, "(`SK-FM` for the rules `SK-FM-001` and on)", "the --select prefix spelling"),
    Claim(README, "Not built yet", "what is left out of this version"),
    Claim(CHANGELOG, "yakiire lint check", "lint is in the changelog"),
    Claim(CHANGELOG, "yakiire scan skill", "scan skill is in the changelog"),
    Claim(CHANGELOG, "yakiire scan plugin", "scan plugin is in the changelog"),
    Claim(CHANGELOG, "yakiire scan text", "scan text is in the changelog"),
    Claim(CHANGELOG, "yakiire scan rules", "scan rules is in the changelog"),
    Claim(CHANGELOG, "yakiire scan explain", "scan explain is in the changelog"),
    Claim(CHANGELOG, "SCAN-SECRET-001", "the rule that uses the redaction helper"),
    Claim(CHANGELOG, "yakiire.core.redact", "the helper that scan now uses"),
    Claim(CHANGELOG, "`lint check --record` uses it", "lint uses the helper too"),
    Claim(CHANGELOG, INTERNAL_ERROR, "the line of an unexpected exception"),
    Claim(SECURITY, "SCAN-AST-003", "a link the scan reports and does not follow"),
    Claim(SECURITY, "SCAN-AST-004", "a file that could not be scanned"),
    Claim(SECURITY, "SCAN-SECRET-001", "the rule that inherits the helper's limits"),
    Claim(SECURITY, "SK-CFG-001", "a suppression comment over several lines"),
    Claim(SECURITY, "SCAN-INJ-003", "a long comment that nothing allow-lists"),
    Claim(SECURITY, "SK-LAY-003", "a link that leaves the repository"),
    Claim(SECURITY, "SK-FM-003", "an alias in the frontmatter is refused by lint"),
    Claim(SECURITY, "Do not run `python -m yakiire`", "the unsafe way to start the program"),
    Claim(SECURITY, INTERNAL_ERROR, "the line of an unexpected exception"),
    Claim(SECURITY, "The scan is static analysis", "what the scanner is"),
    Claim(SECURITY, "not YAML", "the scan reader of the frontmatter"),
    Claim(SECURITY, "hexadecimal key", "a secret the helper does not see"),
    Claim(SECURITY, "1 in 64", "a secret the helper exempts as a path"),
    Claim(SECURITY, "never the value", "the excerpt of a secret"),
    Claim(SECURITY, "the scan stores nothing", "the scan writes nothing"),
    Claim(SECURITY, "`__pycache__` in any letter case", "what lint skips"),
    Claim(SECURITY, "a `.GIT` folder is walked", "the exact name of the skipped folder"),
)


def test_every_phrase_the_documents_must_hold_is_there() -> None:
    assert not missing_claims(CLAIMS, read_docs(*DOCUMENTS))


@pytest.mark.parametrize("form", EIGHT_FORMS)
def test_security_names_each_of_the_eight_forms_the_scan_reader_misses(form: str) -> None:
    assert form in squash(section(read_doc(SECURITY), "What the scanner cannot see"))


@pytest.mark.parametrize("item", DEFERRED)
def test_the_readme_says_what_is_not_built_yet(item: str) -> None:
    assert item in squash(section(read_doc(README), "Limits you should know"))


def test_the_readme_says_what_the_install_gate_does() -> None:
    readme = read_doc(README)
    assert "install gate" not in squash(section(readme, "Limits you should know"))
    assert (
        "Everything that is installed passes the install gate, and an item that was not scanned "
        "is refused."
    ) in squash(readme)


@pytest.mark.parametrize("words", [("scan", "doctor")])
def test_what_the_readme_says_is_not_built_is_not_a_command(words: tuple[str, ...]) -> None:
    result = RUNNER.invoke(app, list(words))
    assert result.exit_code == 2 and "No such command" in result.output


@pytest.mark.parametrize("name", DOCUMENTS)
def test_no_document_says_that_no_command_uses_the_redaction_helper(name: str) -> None:
    text = squash(read_doc(name)).lower()
    for phrase in ("no command uses", "not used by any command", "protects nothing"):
        assert phrase not in text, f"{name}: {phrase!r}"


@pytest.mark.parametrize("name", DOCUMENTS)
def test_no_document_offers_an_install_of_a_package_that_does_not_exist(name: str) -> None:
    text = read_doc(name)
    pattern = r"pip install yakiire|pipx install yakiire|uv tool install yakiire|uvx yakiire|pypi"
    assert re.search(pattern, text, re.IGNORECASE) is None, name


@pytest.mark.parametrize("name", DOCUMENTS)
def test_no_document_uses_a_label_of_the_build_plan(name: str) -> None:
    text = read_doc(name)
    assert re.search(r"\bwave [AB123]\b", text, re.IGNORECASE) is None, name
    for unpublished in ("KNOWN-SPEC-DEFECTS", "BUILD-SPEC", "DOCFACTS"):
        assert unpublished not in text, f"{name}: {unpublished}"


def _long_options(*words: str) -> set[str]:
    return {name for name in option_names(*words) if name.startswith("--") and name != "--help"}


@pytest.mark.parametrize(
    "words",
    [("lint", "check"), ("lint", "rules"), ("scan", "skill"), ("scan", "plugin"), ("scan", "text")],
    ids=" ".join,
)
def test_the_readme_names_every_option_of_the_commands_it_describes(words: tuple[str, ...]) -> None:
    text = read_doc(README)
    missing = sorted(option for option in _long_options(*words) if option not in text)
    assert not missing, words


def _exit_rows(title: str) -> dict[int, str]:
    """The rows of the `exit status` table under the heading `title`, by status."""
    rows = re.findall(r"^\| ([0-3]) \| (.+) \|$", section(read_doc(README), title), re.MULTILINE)
    return {int(status): squash(meaning) for status, meaning in rows}


def test_the_exit_table_of_lint_names_the_four_statuses_and_their_causes() -> None:
    rows = _exit_rows("Check a skill folder")
    assert sorted(rows) == [0, 1, 2, 3]
    assert "gate passes" in rows[0] and "coverage is complete" in rows[0]
    assert "a gate fails" in rows[1] and "--fail-on error" in rows[1]
    assert "usage error" in rows[2] and INTERNAL_ERROR in rows[2]
    assert "coverage is partial" in rows[3] and "SK-LAY-003" in rows[3]


def test_the_exit_table_of_scan_names_the_four_statuses_and_their_causes() -> None:
    rows = _exit_rows("Scan a skill")
    assert sorted(rows) == [0, 1, 2, 3]
    assert "reaches `--fail-on`" in rows[0] and "every file was read" in rows[0]
    assert "band reaches `--fail-on`" in rows[1] and "--fail-on caution" in rows[1]
    assert "usage error" in rows[2] and INTERNAL_ERROR in rows[2]
    assert "incomplete" in rows[3] and "scan_status fail" in rows[3]

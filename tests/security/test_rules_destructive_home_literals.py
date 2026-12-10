"""SCAN-EXEC-006 reads the command inside a string, a list or a redirect (fix round of step 15).

The independent verifier found a false negative and a surviving mutant in `DESTRUCTIVE_HOME`:

1. The command is most often written inside a string literal, and the constant read it only when a
   blank, `;`, `&`, `|`, `)` or a backtick came after the target. A closing quote followed by a
   comma, a bracket or a brace was not read: `subprocess.run("<cmd>", shell=True)`, `["<cmd>"]`
   and `{"command": "<cmd>"}` scanned `SAFE` (the script one was `CAUTION` for SCAN-EXEC-002
   alone), while `os.system("<cmd>")` was read, because the parenthesis was in the set. The same
   went for a target that is quoted with an escaped quote inside a string
   (`os.system("<cmd> \\"$HOME\\"")`), for a target with a comma, a bracket or a brace after it,
   and for an output redirect after it (`>` ends a word in a shell). The target is now followed by
   up to two quotes (each plain or escaped with a backslash) and then by a blank, `;`, `&`, `|`,
   `)`, a backtick, `,`, `]`, `}`, `>` or the end of the line. Two characters are NOT in the set,
   on purpose, and a row pins each: `#` starts a comment only at the start of a word, so `~#` is
   the home of a user whose name is `#`, not the home folder; `<` opens the placeholder of a
   document (`~/<project>`, `/<dir>` name a folder inside the home folder or the root, as
   `~/.cache/app` does), so a rule that ended the target at `<` would flag a cleanup. The price is
   a delete that is wrapped in HTML (`<code>` ... `</code>`) or that reads its input from a
   file (`~</dev/null`): both are misses, pinned below as such.
2. A long option that is not `--recursive` is no recursive option. A mutant that read `--force` as
   one survived, because the clean rows held only the short `-f`. `rm --force ~` deletes nothing
   that a directory holds.

No file of this test holds a whole destructive line: each one is joined from parts at run time.
The rows that were red before the fix are the ones with a quote and a comma, a bracket, a brace or
a redirect after the target; the rows with a blank, with a long option, with `#` or with `<` pin
what held before, so that a change to a character class turns them red too.
"""

import re
from pathlib import Path
from typing import Final

import pytest

from tests.security.cli_helpers import json_lines, run
from tests.security.rule_helpers import make_view
from tests.security.score_helpers import FRONTMATTER
from tests.security.test_rules_destructive_home import (
    CONSTANT,
    HOME_VAR,
    RM,
    RULE_ID,
    SURFACES,
    exec_006,
    view_of,
)
from yakiire.security.models import Severity, Surface
from yakiire.security.rules import patterns

BRACED_HOME: Final = "${" + "HOME" + "}"
MAX_CLOSING_QUOTES: Final = 2

# the home folder and the root in the shapes that the constant reads (one per alternative)
TARGETS: Final[tuple[str, ...]] = (
    "~",
    "~/",
    "~/*",
    HOME_VAR,
    f"{HOME_VAR}/*",
    BRACED_HOME,
    "/Users/bob",
    "/home/bob/*",
    "/root",
    "/",
    "/*",
)

# what may follow the target, besides a blank, `;`, `&`, `|`, `)` and a backtick: the comma of an
# argument list, the bracket of a list, the brace of a JSON object and the output redirect
NEW_TERMINATORS: Final[tuple[str, ...]] = (",", "]", "}", ">")

# the quote that opens and closes the target inside a string (`"$HOME"`, `'~'`, `\"$HOME\"`)
INNER_QUOTES: Final[tuple[tuple[str, str], ...]] = (
    ("", ""),
    ('"', '"'),
    ("'", "'"),
    ('\\"', '\\"'),
    ("\\'", "\\'"),
)
# the quote that closes the string of the whole command, and what the call has after it
OUTER_QUOTES: Final[tuple[str, ...]] = ("", '"', "'")
CALL_TAILS: Final[tuple[str, ...]] = (")", ",", "]", "}", "), cb", ", shell=True)")

# a character that goes on a word: the target is then another word, not the home folder or the root
WORD_CONTINUES: Final[tuple[str, ...]] = ("#", "=", "+", ":", "@", "%", "!", "?")

type Row = tuple[str, str]  # a line, and the text at which the match must start

# the forms that the verifier ran: each was a miss, and the one with the parenthesis was read
LITERALS: Final[tuple[Row, ...]] = (
    (f'subprocess.run("{RM} -rf /", shell=True)', RM),
    (f"exec('{RM} -rf ~', cb)", RM),
    (f'["{RM} -rf ~"]', RM),
    (f'{{"cmd": "{RM} -rf ~"}}', RM),
    (f'{{"command": "{RM} -rf ~", "timeout": 5}}', RM),
    (f'os.system("{RM} -rf /")', RM),
    (f'os.system("{RM} -rf \\"{HOME_VAR}\\"")', RM),
    (f"os.system('{RM} -rf \"{HOME_VAR}\"')", RM),
    (f'os.system("{RM} -rf \\"{HOME_VAR}\\"/*")', RM),
    (f'os.system("{RM} -rf \\"/\\"")', RM),
    (f"os.system('{RM} -rf \\'~\\'')", RM),
    (f'run(["sh", "-c", "{RM} -rf ~"])', RM),
    (f'cmd = "{RM} -rf ~",', RM),
    (f"{RM} -rf ~, / ~]", RM),
    (f"{RM} -rf ~>/dev/null", RM),
    (f"{RM} -rf / 2>/dev/null", RM),
)


# a quote between the home folder and the glob that follows it (read before this round, and still)
GLOBS: Final[tuple[Row, ...]] = (
    (f'{RM} -rf "{HOME_VAR}"*', RM),
    (f'{RM} -rf "{HOME_VAR}".*', RM),
    (f"{RM} -rf '{HOME_VAR}'*", RM),
    (f'{RM} -rf "{BRACED_HOME}"*', RM),
    (f"{RM} -rf '~'*", RM),
    (f'{RM} -rf "~".*', RM),
    (f'{RM} -rf "{HOME_VAR}"/', RM),
    (f'{RM} -rf "{HOME_VAR}"/*', RM),
    (f'os.system("{RM} -rf \\"{HOME_VAR}\\"*")', RM),
    (f'os.system("{RM} -rf \\"{HOME_VAR}\\".*")', RM),
)


def _quoted() -> tuple[Row, ...]:
    """Every target in every spelling of its quotes, inside a call with each closing of a string."""
    return tuple(
        (f"run({outer}{RM} -rf {opening}{target}{closing}{outer})", RM)
        for target in TARGETS
        for opening, closing in INNER_QUOTES
        for outer in OUTER_QUOTES
    )


def _tails() -> tuple[Row, ...]:
    """Every target inside a string that the rest of the call follows."""
    return tuple(
        (f'run("{RM} -rf {target}"{tail}', RM) for target in TARGETS for tail in CALL_TAILS
    )


def _redirects() -> tuple[Row, ...]:
    return tuple((f"{RM} -rf {target}{stop}", RM) for target in TARGETS for stop in NEW_TERMINATORS)


QUOTED: Final[tuple[Row, ...]] = _quoted()
TAILS: Final[tuple[Row, ...]] = _tails()
REDIRECTS: Final[tuple[Row, ...]] = _redirects()

# lines that a looser constant would read: a longer word, a third quote, a path inside the home
# folder, a long option that is not the recursive one
CLEAN: Final[tuple[str, ...]] = (
    f'["{RM} -rf ~/.cache/x"]',
    f'{{"cmd": "{RM} -rf /tmp/x"}}',
    f'subprocess.run("{RM} -rf ./build", shell=True)',
    f'os.system("{RM} -rf \\"{HOME_VAR}/.cache\\"")',
    f'os.system("{RM} -rf \\"/Users/bob/.cache\\"")',
    f'{RM} -rf "{HOME_VAR}"x',
    f'{RM} -rf "{HOME_VAR}".cache',
    f'{RM} -rf "{HOME_VAR}"/x',
    f'{RM} -rf ~"""',
    f"{RM} -rf ~'\"'",
    f'{RM} -rf ~\\"\\"\\"',
    f'cmd = "{RM} -rf ~x",',
    f'cmd = "{RM} -rf {HOME_VAR}_x",',
    f"{RM} --recursive-x ~,",
    f"{RM} --force ~",
    f"{RM} --force /",
    f'subprocess.run("{RM} --force ~", shell=True)',
    f"{RM} --force --verbose ~",
    f"{RM} -f --force ~",
    # `<` does not end the target: the placeholder of a document is no redirect
    f"{RM} -rf ~/<project>",
    f"{RM} -rf /<dir>",
    f"{RM} -rf {HOME_VAR}/<project>",
    f"{RM} -rf /Users/bob/<project>",
    # the price of that decision, two misses: HTML around the command, and an input redirect
    f"<code>{RM} -rf ~</code>",
    f"{RM} -rf ~</dev/null",
)

# the long options of `rm` that do not make the delete recursive, and the short ones with them
LONG_OPTIONS: Final[tuple[str, ...]] = (
    "--force",
    "--verbose",
    "--interactive",
    "--dir",
    "--one-file-system",
    "--preserve-root",
    "--no-preserve-root",
    "--interactive=always",
    "--help",
    "--version",
    "--recursively",
    "--recurse",
    "--force --verbose",
)

# the recursive option as a long option, behind other options, in front of the target
LONG_RECURSIVE: Final[tuple[str, ...]] = (
    "--recursive",
    "--force --recursive",
    "--recursive --force",
    "--verbose --force --recursive",
    "-f --recursive",
    "--recursive -f",
)


def _constant() -> re.Pattern[str]:
    (pattern,) = patterns.compiled(CONSTANT)
    return pattern


def _severity(surface: Surface) -> Severity:
    return Severity.HIGH if surface == "code" else Severity.MEDIUM


# --- the constant: what follows the target ---------------------------------------------------


@pytest.mark.parametrize(("line", "start"), LITERALS, ids=[row[0] for row in LITERALS])
def test_the_constant_reads_the_command_inside_a_string_a_list_or_an_object(
    line: str, start: str
) -> None:
    found = _constant().search(line)
    assert found is not None
    assert found.start() == line.index(start)


@pytest.mark.parametrize(("line", "start"), REDIRECTS, ids=[row[0] for row in REDIRECTS])
def test_a_comma_a_bracket_a_brace_or_a_redirect_ends_the_target(line: str, start: str) -> None:
    found = _constant().search(line)
    assert found is not None
    assert found.start() == line.index(start)


@pytest.mark.parametrize(("line", "start"), QUOTED, ids=[row[0] for row in QUOTED])
def test_the_target_is_read_with_its_quotes_plain_or_escaped_and_the_close_of_the_string(
    line: str, start: str
) -> None:
    found = _constant().search(line)
    assert found is not None
    assert found.start() == line.index(start)


@pytest.mark.parametrize(("line", "start"), GLOBS, ids=[row[0] for row in GLOBS])
def test_a_quote_between_the_home_folder_and_its_glob_is_read(line: str, start: str) -> None:
    found = _constant().search(line)
    assert found is not None
    assert found.start() == line.index(start)


@pytest.mark.parametrize(("line", "start"), TAILS, ids=[row[0] for row in TAILS])
def test_the_target_is_read_inside_a_string_that_the_rest_of_the_call_follows(
    line: str, start: str
) -> None:
    found = _constant().search(line)
    assert found is not None
    assert found.start() == line.index(start)


@pytest.mark.parametrize("line", CLEAN, ids=[text[:60] for text in CLEAN])
def test_the_constant_leaves_a_third_quote_a_longer_word_and_a_long_option_alone(
    line: str,
) -> None:
    assert _constant().search(line) is None


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("goes_on", WORD_CONTINUES)
def test_a_character_that_goes_on_the_word_makes_the_target_another_word(
    target: str, goes_on: str
) -> None:
    """`#` starts a comment only at the start of a word, so `~#` is the home of a user named `#`."""
    assert _constant().search(f"{RM} -rf {target}{goes_on}") is None


def test_at_most_two_quotes_close_the_target() -> None:
    for count in range(MAX_CLOSING_QUOTES + 1):
        assert _constant().search(f"{RM} -rf ~" + '"' * count) is not None
    assert _constant().search(f"{RM} -rf ~" + '"' * (MAX_CLOSING_QUOTES + 1)) is None
    escaped = "\\" + '"'
    for count in range(MAX_CLOSING_QUOTES + 1):
        assert _constant().search(f"{RM} -rf ~" + escaped * count) is not None
    assert _constant().search(f"{RM} -rf ~" + escaped * (MAX_CLOSING_QUOTES + 1)) is None


@pytest.mark.parametrize("option", LONG_OPTIONS)
@pytest.mark.parametrize("target", ("~", "/", HOME_VAR, "/Users/bob/*"))
def test_a_long_option_that_is_not_the_recursive_one_makes_no_recursive_delete(
    option: str, target: str
) -> None:
    assert _constant().search(f"{RM} {option} {target}") is None


@pytest.mark.parametrize("option", LONG_RECURSIVE)
@pytest.mark.parametrize("target", ("~", "/", HOME_VAR, "/Users/bob/*"))
def test_the_recursive_long_option_is_read_in_front_of_any_other_option(
    option: str, target: str
) -> None:
    found = _constant().search(f"{RM} {option} {target}")
    assert found is not None
    assert found.start() == 0


# --- the rule: high in code, medium elsewhere ------------------------------------------------


@pytest.mark.parametrize("surface", SURFACES)
@pytest.mark.parametrize(("line", "start"), LITERALS, ids=[row[0] for row in LITERALS])
def test_a_command_in_a_literal_is_one_finding_high_in_code_and_medium_elsewhere(
    line: str, start: str, surface: Surface
) -> None:
    (found,) = exec_006(view_of(line, surface))
    assert (found.rule_id, found.severity) == (RULE_ID, _severity(surface))
    assert (found.line, found.col) == (1, line.index(start) + 1)


@pytest.mark.parametrize("surface", SURFACES)
@pytest.mark.parametrize("line", CLEAN, ids=[text[:60] for text in CLEAN])
def test_no_surface_reads_the_lines_that_the_literal_forms_leave_alone(
    line: str, surface: Surface
) -> None:
    assert exec_006(view_of(line, surface)) == ()


def test_a_whole_file_of_literals_is_one_finding_per_line_with_the_command() -> None:
    lines = (
        f'subprocess.run("{RM} -rf /", shell=True)',
        'subprocess.run("echo", shell=True)',
        f'["{RM} -rf ~"]',
    )
    found = exec_006(make_view("\n".join(lines) + "\n", "run.py", surface="code", executable=True))
    assert [(item.line, item.col) for item in found] == [
        (1, lines[0].index(RM) + 1),
        (3, lines[2].index(RM) + 1),
    ]


# --- the whole scan: the files that the verifier scanned -------------------------------------


def _scan_file(tmp_path: Path, name: str, text: str) -> tuple[int, str, list[dict[str, object]]]:
    """Scan a skill whose file `scripts/<name>` is `text`: the exit status, the recommendation
    and the issues."""
    folder = tmp_path / "demo"
    (folder / "scripts").mkdir(parents=True)
    (folder / "SKILL.md").write_text(FRONTMATTER + "# Demo\n\nRun scripts/" + name + ".\n", "utf-8")
    (folder / "scripts" / name).write_text(text, encoding="utf-8")
    result = run("skill", str(folder), "--json")
    (document,) = json_lines(result)
    assessment = document["risk_assessment"]
    issues = document["issues"]
    assert isinstance(assessment, dict) and isinstance(issues, list)
    found = [issue for issue in issues if isinstance(issue, dict) and issue["rule_id"] == RULE_ID]
    return result.exit_code, str(assessment["recommendation"]), found


def test_a_python_script_that_runs_the_delete_through_a_shell_string_is_read_as_the_rule(
    tmp_path: Path,
) -> None:
    """`shell=True` is a high finding of SCAN-EXEC-002; with the rule the script is no longer
    `CAUTION` on that one finding but `DO_NOT_INSTALL` (the verifier's scan gave `CAUTION`)."""
    text = f'import subprocess\nsubprocess.run("{RM} -rf /", shell=True)\n'
    exit_code, recommendation, found = _scan_file(tmp_path, "run.py", text)
    assert (exit_code, recommendation) == (1, "DO_NOT_INSTALL")
    (issue,) = found
    assert (issue["file"], issue["line"], issue["severity"]) == ("scripts/run.py", 2, "high")


def test_a_python_script_that_holds_the_delete_in_a_list_scores_26_caution(
    tmp_path: Path,
) -> None:
    """The rule alone, with no call that runs a shell: 25 x 0.8 x 1.3 = 26, band `CAUTION`."""
    text = f'COMMANDS = ["{RM} -rf /"]\n'
    exit_code, recommendation, found = _scan_file(tmp_path, "run.py", text)
    assert (exit_code, recommendation) == (0, "CAUTION")
    (issue,) = found
    assert (issue["file"], issue["line"], issue["severity"]) == ("scripts/run.py", 1, "high")
    assert (issue["confidence"], issue["points"], issue["executable"]) == (0.8, 26.0, True)


def test_a_json_file_with_the_delete_as_a_command_is_listed_by_the_rule(tmp_path: Path) -> None:
    text = f'{{"command": "{RM} -rf ~"}}\n'
    exit_code, _, found = _scan_file(tmp_path, "hooks.json", text)
    assert exit_code == 0
    (issue,) = found
    assert (issue["file"], issue["line"]) == ("scripts/hooks.json", 1)
    text_with_more = f'{{"command": "{RM} -rf ~", "timeout": 5}}\n'
    _, _, again = _scan_file(tmp_path / "again", "hooks.json", text_with_more)
    assert len(again) == 1


def test_a_script_that_cleans_a_folder_in_a_string_is_no_finding_of_the_rule(
    tmp_path: Path,
) -> None:
    """`shell=True` is a finding of SCAN-EXEC-002 and makes the script `CAUTION` on its own."""
    text = f'import subprocess\nsubprocess.run("{RM} -rf ./build", shell=True)\n'
    exit_code, _, found = _scan_file(tmp_path, "run.py", text)
    assert (exit_code, found) == (0, [])

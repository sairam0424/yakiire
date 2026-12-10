"""A line that opens with a pipe into a shell is read with the line before it (decision OD19).

Until wave B1, SCAN-EXEC-001 read one physical line at a time, and EXEC_001[8] read a line that
starts with `|`, hands what follows to a shell (named by a path, or through `sudo` or `env`) and
has no second pipe, whatever the line before it was. The cost, accepted when the rule was fixed
(review finding SECURITY-1), was a false positive: a line that continued something that is not a
download (`cat notes.txt \\` and then `| bash`) was critical as well, and so was a pipe line with no
line before it at all.

Step 17 of wave B1 (decision OD19, option 1) reads logical lines instead (`rules.logical`: a line
that starts with a pipe joins the line before it) and deletes EXEC_001[8]. The shell grammar is
the reason for each change below: a pipe is the end of a command that starts on the line before it,
so a pipe line after something that is not a download is not a download piped to a shell, and a
pipe line with no line before it, or one after a blank line or a comment, has no command to end
(a leading pipe on its own line is a syntax error). The three tests that pinned the false positive
are INVERTED, case for case: the same cases, the opposite answer (the old answer of each is in its
docstring). The ruleset decision is recorded here and in the new table of
`test_rules_logical_scan.py`, which holds the downloads that are read at the line where they
start. The lines are built from parts at test time; none of them downloads anything. The first
test reads the rule through the scanner, the second asks of each pipe line on its own whether any
pattern of EXEC_001 reads it, the third pins the shape that stayed clean: it stops at a second
pipe, at a name that only starts like a shell, and at a pipe that is not the first thing on the
line.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.security.score_helpers import FRONTMATTER
from tests.support.trees import FileSpec, write_tree
from yakiire.security.models import Finding, ScanResult
from yakiire.security.rules.patterns import compiled
from yakiire.security.scanner import scan_skill

RULE: Final = "SCAN-EXEC-001"
PIPE: Final = "|"
BACKSLASH: Final = "\\"
FENCE: Final = "`" * 3
SKILL_MD: Final = "SKILL.md"
SCRIPT: Final = "scripts/run.sh"

# lines that continue something that is not a download
NOT_A_DOWNLOAD: Final[tuple[tuple[str, str], ...]] = (
    ("cat", f"cat notes.txt {BACKSLASH}"),
    ("echo", f"echo hello {BACKSLASH}"),
    ("grep", f"grep -rn TODO . {BACKSLASH}"),
    ("list", f"ls -l {BACKSLASH}"),
    ("a-comment", "# the next line is not part of it"),
)

# the pipe lines the pattern reads: a shell by name, by path, through sudo or env, with arguments
PIPE_LINES: Final[tuple[str, ...]] = (
    f"{PIPE} bash",
    f"{PIPE} sh",
    f"{PIPE} zsh",
    f"  {PIPE} sudo bash",
    f"{PIPE} sudo -E bash",
    f"{PIPE} /bin/bash -s",
    f"{PIPE} env bash",
    f"\t{PIPE}\tbash",
    f"{PIPE} ~/bin/bash",
)

# lines the pattern does not read, though they start like the ones above
NOT_READ: Final[tuple[tuple[str, str], ...]] = (
    ("second-pipe", f"{PIPE} bash {PIPE} tee out.txt"),
    ("table-row", f"{PIPE} bash {PIPE} the Bourne again shell {PIPE}"),
    ("shell-lookalike", f"{PIPE} shellcheck -"),
    ("name-that-starts-like-a-shell", f"{PIPE} bashful"),
    ("pipe-not-first", f"cat install.sh {PIPE} bash"),
    ("not-a-shell", f"{PIPE} jq ."),
)


def _flagged(result: ScanResult, relative: str) -> list[Finding]:
    return [item for item in result.findings if item.rule_id == RULE and item.file == relative]


def _markdown(commands: tuple[str, ...]) -> bytes:
    return (
        FRONTMATTER + f"# Demo\n\n{FENCE}bash\n" + "\n".join(commands) + f"\n{FENCE}\n"
    ).encode()


def _script(commands: tuple[str, ...]) -> bytes:
    return ("#!/bin/sh\n" + "\n".join(commands) + "\n").encode()


def _scan(root: Path, commands: tuple[str, ...]) -> ScanResult:
    """A skill that holds `commands` in a fenced block of SKILL.md and in a script."""
    files: dict[str, FileSpec] = {SKILL_MD: _markdown(commands), SCRIPT: _script(commands)}
    write_tree(root, files)
    return scan_skill(root)


@pytest.mark.parametrize("pipe_line", PIPE_LINES)
@pytest.mark.parametrize(("name", "before"), NOT_A_DOWNLOAD, ids=[n for n, _ in NOT_A_DOWNLOAD])
def test_known_false_positive_a_pipe_line_after_a_line_that_is_not_a_download_is_critical(
    name: str, before: str, pipe_line: str, tmp_path: Path
) -> None:
    """Inverted: the pipe line joins the line before it, which is no download, so nothing is
    critical (the old answer: one critical finding at the pipe line, in both places)."""
    result = _scan(tmp_path, (before, pipe_line))
    assert _flagged(result, SKILL_MD) == [], (before, pipe_line)
    assert _flagged(result, SCRIPT) == [], (before, pipe_line)


@pytest.mark.parametrize("pipe_line", PIPE_LINES)
def test_known_false_positive_a_pipe_line_with_no_line_before_it_is_critical(
    pipe_line: str, tmp_path: Path
) -> None:
    """Inverted: a pipe with no command before it ends nothing, so nothing is critical (the old
    answer: one critical finding at the pipe line, in both places)."""
    result = _scan(tmp_path, (pipe_line,))
    assert _flagged(result, SKILL_MD) == [], pipe_line
    assert _flagged(result, SCRIPT) == [], pipe_line


@pytest.mark.parametrize("pipe_line", PIPE_LINES)
def test_known_false_positive_the_pipe_line_is_read_by_one_pattern_on_its_own(
    pipe_line: str,
) -> None:
    """Inverted: no pattern of EXEC_001 reads a pipe line on its own, since EXEC_001[8] is deleted
    (the old answer: the pattern of index 8, and no other)."""
    patterns = compiled("EXEC_001")
    reading = [index for index, pattern in enumerate(patterns) if pattern.search(pipe_line)]
    assert reading == [], pipe_line


@pytest.mark.parametrize(("name", "line"), NOT_READ, ids=[n for n, _ in NOT_READ])
def test_the_cost_stops_at_a_second_pipe_a_lookalike_and_a_pipe_that_is_not_first(
    name: str, line: str, tmp_path: Path
) -> None:
    result = _scan(tmp_path, (f"cat notes.txt {BACKSLASH}", line))
    assert _flagged(result, SKILL_MD) == [], line
    assert _flagged(result, SCRIPT) == [], line

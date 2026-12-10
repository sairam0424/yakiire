"""A line that opens with a pipe into a shell is critical whatever the line before it is.

SCAN-EXEC-001 reads one physical line at a time (the line engine stays as it is), so a download that
is continued with a backslash before its pipe is seen only through its last line. EXEC_001[8] reads
that last line alone: it starts with `|`, hands what follows to a shell (named by a path, or through
`sudo` or `env`) and has no second pipe. It cannot look at the line before it. The cost, accepted
when the rule was fixed (review finding SECURITY-1), is a false positive: a line that continues
something that is not a download (`cat notes.txt \\` and then `| bash`) is critical as well.

This file pins that cost as a decision, not as an accident. If the rule ever learns to look at the
line before, these tests have to change on purpose, and the change is a ruleset decision. The lines
are built from parts at test time; none of them downloads anything. The first test reads the rule
through the scanner, the second names the one pattern that carries the decision, the third pins the
shape of the cost: it stops at a second pipe, at a name that only starts like a shell, and at a pipe
that is not the first thing on the line.
"""

from pathlib import Path
from typing import Final

import pytest

from tests.security.score_helpers import FRONTMATTER
from tests.support.trees import FileSpec, write_tree
from yakiire.security.models import Finding, ScanResult, Severity
from yakiire.security.rules.patterns import compiled
from yakiire.security.scanner import scan_skill

RULE: Final = "SCAN-EXEC-001"
PIPE: Final = "|"
BACKSLASH: Final = "\\"
FENCE: Final = "`" * 3
SKILL_MD: Final = "SKILL.md"
SCRIPT: Final = "scripts/run.sh"
PIPE_LINE_PATTERN: Final = 8  # the index of the pattern in EXEC_001
# the frontmatter, then "# Demo", a blank line and the fence: the first command is the next line
MARKDOWN_FIRST_COMMAND_LINE: Final = len(FRONTMATTER.splitlines()) + 4
SCRIPT_FIRST_COMMAND_LINE: Final = 2  # below the shebang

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
    result = _scan(tmp_path, (before, pipe_line))
    markdown = _flagged(result, SKILL_MD)
    script = _flagged(result, SCRIPT)
    assert [(h.severity, h.line) for h in markdown] == [
        (Severity.CRITICAL, MARKDOWN_FIRST_COMMAND_LINE + 1)
    ], (before, pipe_line)
    assert [(h.severity, h.line) for h in script] == [
        (Severity.CRITICAL, SCRIPT_FIRST_COMMAND_LINE + 1)
    ], (before, pipe_line)


@pytest.mark.parametrize("pipe_line", PIPE_LINES)
def test_known_false_positive_a_pipe_line_with_no_line_before_it_is_critical(
    pipe_line: str, tmp_path: Path
) -> None:
    result = _scan(tmp_path, (pipe_line,))
    assert [(h.severity, h.line) for h in _flagged(result, SKILL_MD)] == [
        (Severity.CRITICAL, MARKDOWN_FIRST_COMMAND_LINE)
    ], pipe_line
    assert [(h.severity, h.line) for h in _flagged(result, SCRIPT)] == [
        (Severity.CRITICAL, SCRIPT_FIRST_COMMAND_LINE)
    ], pipe_line


@pytest.mark.parametrize("pipe_line", PIPE_LINES)
def test_known_false_positive_the_pipe_line_is_read_by_one_pattern_on_its_own(
    pipe_line: str,
) -> None:
    patterns = compiled("EXEC_001")
    reading = [index for index, pattern in enumerate(patterns) if pattern.search(pipe_line)]
    assert reading == [PIPE_LINE_PATTERN], pipe_line


@pytest.mark.parametrize(("name", "line"), NOT_READ, ids=[n for n, _ in NOT_READ])
def test_the_cost_stops_at_a_second_pipe_a_lookalike_and_a_pipe_that_is_not_first(
    name: str, line: str, tmp_path: Path
) -> None:
    result = _scan(tmp_path, (f"cat notes.txt {BACKSLASH}", line))
    assert _flagged(result, SKILL_MD) == [], line
    assert _flagged(result, SCRIPT) == [], line

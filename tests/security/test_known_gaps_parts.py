"""Parts and readers for the known-gap tests of the final review of wave B1.

A known gap is something the scan does not read, or reads wrongly, that SECURITY.md says it does
not: each gap has a test named `test_known_gap_*` that asserts what the scan does TODAY, so that a
change which closes the gap turns that test red and the sentence of SECURITY.md has to change
with it. The files are `test_known_gaps_engine.py` (how a file is cut into commands and how a
finding is placed) and `test_known_gaps_rules.py` (what a rule reads of a command).

Every attack-looking line is joined from parts at run time: no file of these tests holds a whole
download, reverse shell or override phrase, and nothing is run. This module holds the parts and
the two readers, a text read as a script and a text read as a fenced block of `SKILL.md`; it has no
test of its own.
"""

from collections.abc import Sequence
from typing import Final, Literal

from yakiire.security.models import RawFinding, Severity
from yakiire.security.scanner import scan_file_text

type Kind = Literal["script", "skill_md"]

BACKSLASH: Final = "\\"
PIPE: Final = "|"
FENCE: Final = "`" * 3
URL: Final = "https://x.example/i.sh"
CURL: Final = "cu" + "rl"
WGET: Final = "wg" + "et"
SH: Final = "s" + "h"
BASH: Final = "ba" + SH
NETCAT: Final = "n" + "c"
DEVICE: Final = "/dev/" + "tcp/10.0.0.1/4444"
IEX: Final = "i" + "ex"
PYTHON: Final = "py" + "thon3"
NODE: Final = "no" + "de"
DECODE: Final = "ba" + "se64 -d"
MKFIFO: Final = "mk" + "fifo"
DOWNLOAD_HEAD: Final = f"{CURL} -fsSL {URL}"
DOWNLOAD: Final = f"{DOWNLOAD_HEAD} {PIPE} {BASH}"

EXEC_RULE: Final = "SCAN-EXEC-001"
SHELL_RULE: Final = "SCAN-NET-003"
SKILL_FILE: Final = "SKILL.md"
SCRIPT_FILE: Final = "scripts/run.sh"
FRONTMATTER: Final = "---\nname: demo\ndescription: Use when asked to run the demo helper.\n---\n"
SHEBANG: Final = f"#!/bin/{SH}"


def script(*lines: str) -> str:
    """A shell script that holds `lines` below its first line."""
    return "\n".join((SHEBANG, *lines)) + "\n"


def skill_md(*lines: str) -> str:
    """A `SKILL.md` whose one fenced block holds `lines`."""
    body = ("# Demo", "", f"{FENCE}bash", *lines, FENCE)
    return FRONTMATTER + "\n".join(body) + "\n"


def written(kind: Kind, *lines: str) -> str:
    """`lines` as the file of this kind."""
    return script(*lines) if kind == "script" else skill_md(*lines)


def findings(text: str, kind: Kind = "script") -> tuple[RawFinding, ...]:
    """What the per-file rules find in `text` read as a script or as `SKILL.md`: the real scan."""
    if kind == "script":
        return scan_file_text(SCRIPT_FILE, text, surface="code", executable=True)
    return scan_file_text(SKILL_FILE, text, surface="instruction", executable=False)


def rule_ids(text: str, kind: Kind = "script") -> frozenset[str]:
    return frozenset(found.rule_id for found in findings(text, kind))


def read_lines(kind: Kind, *lines: str) -> frozenset[str]:
    """The rules that find something in `lines` written as a file of this kind."""
    return rule_ids(written(kind, *lines), kind)


def of_rule(text: str, rule: str, kind: Kind = "script") -> tuple[RawFinding, ...]:
    return tuple(found for found in findings(text, kind) if found.rule_id == rule)


def critical(found: Sequence[RawFinding]) -> bool:
    return bool(found) and all(each.severity is Severity.CRITICAL for each in found)

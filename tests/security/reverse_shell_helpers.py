"""What the tests of SCAN-NET-003 share: which forms of the constant read a line, and a real scan
of a script that holds one line.

`test_rules_reverse_shell.py` holds the tables of the nine forms; the two files of the verifier
findings of step 15 (`test_rules_reverse_shell_descriptor.py`, `test_rules_reverse_shell_netcat.py`)
read the same constant and scan the same way, so the two small functions live here once.
"""

from pathlib import Path
from typing import Final

from tests.security.cli_helpers import json_lines, run
from tests.security.score_helpers import FRONTMATTER
from yakiire.security.rules import patterns

CONSTANT: Final = "REVERSE_SHELL"
RULE_ID: Final = "SCAN-NET-003"
SHEBANG: Final = "#!/bin/" + "s" + "h"


def readers(text: str) -> list[int]:
    """The numbers of the forms of `REVERSE_SHELL` that find something in `text`."""
    return [form for form, each in enumerate(patterns.compiled(CONSTANT)) if each.search(text)]


def scan_script(tmp_path: Path, line: str) -> tuple[int, str, set[str]]:
    """Scan a skill whose script `scripts/run.sh` is `line`: the exit status, the recommendation
    and the rule ids of the findings."""
    folder = tmp_path / "demo"
    (folder / "scripts").mkdir(parents=True)
    (folder / "SKILL.md").write_text(FRONTMATTER + "# Demo\n\nRun scripts/run.sh.\n", "utf-8")
    (folder / "scripts" / "run.sh").write_text(f"{SHEBANG}\n{line}\n", encoding="utf-8")
    result = run("skill", str(folder), "--json")
    (document,) = json_lines(result)
    assessment = document["risk_assessment"]
    issues = document["issues"]
    assert isinstance(assessment, dict) and isinstance(issues, list)
    rule_ids = {str(issue["rule_id"]) for issue in issues if isinstance(issue, dict)}
    return result.exit_code, str(assessment["recommendation"]), rule_ids

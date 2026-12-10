"""Builders for the tests of the workflow rules (SK-WF-001 to SK-WF-004, S01 5.5).

`steps_of` and `first_step` give the steps of a body written inline; `run_wf` lints a body as the
skill file of a one-line description (the four rules of the family by default); `fixture_text` and
`fixture_variant` start from the `checking-api-health` fixture, which passes every rule, and change
its text the way the workflow oracles of the spec do.
"""

from collections.abc import Sequence
from pathlib import Path
from typing import Final

from tests.core.lint.folders import FM
from tests.core.lint.helpers import copy_skill, lint_folder, lint_text, skill_text
from tests.support.paths import FIXTURES
from yakiire.core.lint.models import SkillResult
from yakiire.core.lint.rules.workflow_steps import Step, StepExtraction, extract_steps
from yakiire.core.skillfmt.constants import Tier

FIXTURE_FILE: Final = FIXTURES / "skills" / "checking-api-health" / "SKILL.md"
WF_RULES: Final = ("SK-WF-001", "SK-WF-002", "SK-WF-003", "SK-WF-004")
SECTION: Final = "### Error recovery"
STEP_1: Final = "1. Validate the base URL:"
STEP_2: Final = "2. Probe the health endpoint:"
STEP_3: Final = "3. Run the bundled smoke script:"
STEP_4: Final = "4. Render the report:"
STEP_1_SENTENCE: Final = (
    "   The script exits 0 for a well-formed `https://` URL; "
    "any non-zero exit means stop and ask the user for a corrected URL."
)
STEP_3_SENTENCE: Final = "   It exits 0 and prints `SMOKE OK` when every endpoint passes."
STEP_4_COMMAND: Final = "   ```bash\n   python3 scripts/report.py --format markdown\n   ```\n\n"
HEADING: Final = "# Checking API health"
FIX_ROW_1: Final = "Check the URL spelling, then run step 2 again with the corrected `BASE_URL`."
FIX_ROW_2: Final = (
    "Read stderr, fix the endpoint named there in `references/endpoints.md`, then re-run step 3."
)


def fixture_text() -> str:
    """The text of the `checking-api-health` fixture."""
    return FIXTURE_FILE.read_text(encoding="utf-8")


def fixture_variant(*edits: tuple[str, str]) -> str:
    """The fixture text with each `(old, new)` replaced once; an `old` that is not there fails."""
    text = fixture_text()
    for old, new in edits:
        assert old in text, old
        text = text.replace(old, new, 1)
    return text


def lint_variant(text: str, *select: str, tier: Tier = "domain") -> SkillResult:
    """The rules `select` (the workflow family by default) on the skill file `text`; the skill
    is named `checking-api-health` like its folder."""
    return lint_text(text, *(select or ("SK-WF",)), dir_name="checking-api-health", tier=tier)


def steps_of(body: str, first_line: int = 1) -> StepExtraction:
    """The steps of `body`, whose first line is `first_line` of the file."""
    return extract_steps(body, first_line)


def first_step(body: str) -> Step:
    """The first step of `body` (the body must have one)."""
    found = extract_steps(body, 1).steps
    assert found, body
    return found[0]


def numbers_of(body: str) -> list[int]:
    """The step numbers the author wrote, in order."""
    return [step.number for step in extract_steps(body, 1).steps]


def run_wf(body: str, *select: str, tier: Tier = "domain", front: str = FM) -> SkillResult:
    """The rules `select` (the workflow family by default) on a skill whose body is `body`."""
    return lint_text(skill_text(front, body), *(select or ("SK-WF",)), tier=tier)


def reasons(result: SkillResult, rule_id: str) -> list[object]:
    """`data.reason` of every finding of the rule, in report order."""
    return [item.data.get("reason") for item in result.findings if item.rule_id == rule_id]


def folder_run(tmp_path: Path, text: str, *select: str, tier: Tier = "domain") -> SkillResult:
    """The rules `select` on a copy of the fixture folder whose SKILL.md is `text`."""
    root = copy_skill(tmp_path)
    (root / "SKILL.md").write_text(text, encoding="utf-8")
    return lint_folder(root, *(select or ("SK-WF",)), tier=tier)


def lines(*parts: str) -> str:
    """The parts as lines of one text, each ended with a line feed."""
    return "".join(f"{part}\n" for part in parts)


def numbered(count: int, text: str = "Run it.") -> str:
    """A list of `count` items numbered from 1."""
    return lines(*(f"{number}. {text}" for number in range(1, count + 1)))


def rows(pairs: Sequence[tuple[str, str]]) -> str:
    """The data rows of a two-column table."""
    return lines(*(f"| {failure} | {fix} |" for failure, fix in pairs))

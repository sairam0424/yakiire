"""Generators and runners for the property tests of the lint lane (S01 6, P1 to P8).

`skill_dir` makes a skill folder in a temporary directory and removes it at the end of the block,
because a hypothesis test must not take a function-scoped fixture. `lint_folder_all` runs the whole
registry (every rule, not a selection) on one folder through `lint_paths`, the way the command line
does, with a clock that stands still. The strategies build the input of the properties: bytes and
text of any kind, and SKILL.md files that are mostly well formed so that the rules, and not only the
parser, have something to say about them.
"""

import json
import os
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Final

from hypothesis import strategies as st

from tests.support.trees import write_tree
from yakiire.core.clock import FixedClock
from yakiire.core.lint.engine import lint_paths
from yakiire.core.lint.models import LintContext, LintReport
from yakiire.core.skillfmt.constants import TIERS, Tier

FIXED_MS: Final = 1_795_000_000_000
SKILL_FOLDER: Final = "skill"
EXAMPLES: Final = 50
TIER_STRATEGY: Final = st.sampled_from(TIERS)

NAMES: Final = (
    "skill",
    "demo",
    "pdf-processing",
    "PDF-Processing",
    "-lead",
    "trail-",
    "two--hyphens",
    "claude-helper",
    "synced",
    "a" * 65,
    "café",
    "x",
)
SENTENCES: Final = (
    "Use when the user asks for a demo.",
    "Helps with PDFs.",
    "I can help you process Excel files.",
    "Processes Excel files and generates reports. Use when the user mentions a spreadsheet.",
    "Checks whether an HTTP API is healthy. Use when the user asks if a service is up.",
    "A description with <angle> brackets that goes on and on for a good while, to be long.",
    "x",
)
EXTRA_KEYS: Final = (
    "argument-hint: a file\n",
    "effort: extreme\n",
    "effort: high\n",
    "metadata: {version: 1}\n",
    "metadata: [a, b]\n",
    "allowed-tools: Bash\n",
    "allowed-tools: Bash(ls *) Read\n",
    "disable-model-invocation: maybe\n",
    "disable-model-invocation: yes\n",
    "x-custom: 1\n",
    "compatibility: Needs python3\n",
    "when_to_use: When a file is named.\n",
)
BODY_BLOCKS: Final = (
    "# Title",
    "## Usage",
    "### Error recovery",
    "1. Run the checks.\n\n   ```bash\n   make test\n   ```\n\n   Expect `ok`.",
    "1. Open it.\n2. Close it.\n4. Skip a number.",
    (
        "| Failure | Fix |\n|---|---|\n| no host | Check the URL spelling. |\n"
        "| exit 1 | Re-run step 2. |"
    ),
    "| Failure | Fix |\n|---|---|\n| bad | Try again. |",
    "See [the guide](references/guide.md) and scripts/missing.py.",
    "Read C:\\Users\\me\\notes.md or /Users/me/notes.md first.",
    "Run `Get-ChildItem` in PowerShell or `dir` on Windows.",
    "As of 2026 this is the latest version.",
    '<!-- yakiire:ignore SK-WF-002 reason="user-facing summary, no command" -->',
    '<!-- yakiire:ignore SK-WF-003 reason="nothing can fail" -->',
    "A zero\u200bwidth space hides here.",
    "```\n1. a\n2. b\n```",
    "Just a paragraph of prose with nothing else to say.",
    "x" * 30,
)

type Files = Mapping[str, bytes]


@contextmanager
def skill_dir(files: Files, name: str = SKILL_FOLDER) -> Iterator[Path]:
    """A folder `name` holding `files` (path -> bytes) in a temporary directory that is removed
    when the block ends; the folder is what a test passes to the linter."""
    with tempfile.TemporaryDirectory() as raw:
        yield write_tree(Path(raw) / name, files)


def context_for(tier: Tier = "domain") -> LintContext:
    """A context for every rule of the registry, with a clock that stands still."""
    return LintContext(tier=tier, clock=FixedClock(FIXED_MS), cwd=Path(os.sep))


def lint_folder_all(root: Path, tier: Tier = "domain") -> LintReport:
    """Every rule on the one skill folder `root`, through `lint_paths`."""
    return lint_paths([root], context_for(tier))


# --- what is written in SKILL.md ----------------------------------------------------------------

arbitrary_bytes = st.binary(max_size=4096)
arbitrary_text = st.text(max_size=2000).map(lambda text: text.encode("utf-8"))


@st.composite
def skill_files(draw: st.DrawFn) -> Files:
    """A skill that is mostly well formed: a frontmatter of a name, a description and some of the
    keys of the catalogue (some of them wrong), a body of blocks of Markdown, and a reference file
    that is sometimes there."""
    name = draw(st.sampled_from(NAMES))
    description = json.dumps(draw(st.sampled_from(SENTENCES)))
    extras = "".join(draw(st.lists(st.sampled_from(EXTRA_KEYS), unique=True, max_size=4)))
    body = "\n\n".join(draw(st.lists(st.sampled_from(BODY_BLOCKS), max_size=8)))
    text = f"---\nname: {json.dumps(name)}\ndescription: {description}\n{extras}---\n\n{body}\n"
    files: dict[str, bytes] = {"SKILL.md": text.encode("utf-8")}
    if draw(st.booleans()):
        files["references/guide.md"] = b"# Guide\n\nSome words.\n"
    return files


structured_files = skill_files()

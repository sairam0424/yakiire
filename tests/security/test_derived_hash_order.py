"""The findings of DOC-001 come in a fixed order, whatever the hash seed of the interpreter.

The capabilities that a script uses and its `SKILL.md` never mentions are a set, and the order of
a set of strings changes with `PYTHONHASHSEED`. With two capabilities the unsorted order is right
for half the seeds, so a test in one process would pass or fail by chance if the sort were lost.
Here the rule runs in a process of its own for each of four seeds, two of which put `network`
before `credentials` in a set, and the findings must come out as `credentials`, `network` in all.
"""

import json
import os
import subprocess
import sys
from typing import Final

import pytest

from tests.support.paths import REPO_ROOT

SEEDS: Final = (0, 1, 3, 4)
PROBE: Final = (
    "import json\n"
    "from tests.security.rule_helpers import make_ctx\n"
    "from tests.security.score_helpers import raw, skill_text\n"
    "from yakiire.security.models import Severity\n"
    "from yakiire.security.rules.derived import SkillDoc, doc_001\n"
    "text = skill_text('# Demo\\nDoes things.\\n')\n"
    "doc = SkillDoc('SKILL.md', text, '0' * 64)\n"
    "used = [\n"
    "    raw(rule, Severity.MEDIUM, 0.6, file='scripts/run.sh', surface='code', executable=True)\n"
    "    for rule in ('SCAN-NET-001', 'SCAN-CRED-001')\n"
    "]\n"
    "notes = [found.note for found in doc_001(used, [doc], make_ctx())]\n"
    "plain = list({'network', 'credentials'} - set())\n"
    "print(json.dumps([notes, plain]))\n"
)


def _run(seed: int) -> tuple[list[str], list[str]]:
    env = {**os.environ, "PYTHONHASHSEED": str(seed)}
    done = subprocess.run(
        [sys.executable, "-c", PROBE],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        env=env,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    notes, plain = json.loads(done.stdout)
    return notes, plain


@pytest.fixture(scope="module")
def runs() -> list[tuple[list[str], list[str]]]:
    return [_run(seed) for seed in SEEDS]


def test_the_findings_of_doc_001_are_in_alphabetical_order_for_every_seed(
    runs: list[tuple[list[str], list[str]]],
) -> None:
    assert [notes for notes, _ in runs] == [["credentials", "network"]] * len(SEEDS)


def test_the_seeds_above_do_put_a_set_of_the_two_capabilities_in_both_orders(
    runs: list[tuple[list[str], list[str]]],
) -> None:
    """Without this the test above could pass for a rule that never sorts."""
    assert {tuple(plain) for _, plain in runs} == {
        ("network", "credentials"),
        ("credentials", "network"),
    }

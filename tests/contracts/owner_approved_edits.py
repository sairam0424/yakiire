"""The edits of existing files that the owner approved for wave B1: the closed allow-list.

Approval. The diff guards of wave A (IC-20 in `test_ic_20_judge_not_weakened.py`, and A2 to A4 in
`test_static_guards.py` with `guards_b.py`) fail on any modification or deletion of an existing test
and on any modification of an existing source file outside the eight A2 paths, measured from the
merge base with `main`. Wave A is on `main`, so every premise edit of a wave-A test that wave B1
must make, and every edit of a wave-A scanner source file, would fail them by design (decision OD7
of the B1 plan, `scratch-pad/yakiire-wave-b/PLAN-B1.json`, `decisionsForOwner`). On 10 December 2026
the owner answered that question with `Owner-approved allow-list (Recommended)`: the guards accept
EXACTLY the list below and nothing else. The same day the owner issued decision OD1 (option A) for
the lanes C (config and doctor) and X (scanner): premise edits of existing wave-A tests under a
closed list, each one asserting the new behaviour, red before and green after.

What the lists are. Each is a read-only mapping from a repository path (relative to the root, with
`/`) to a short reason that begins with the id of the decision that allows it.

- `TEST_EDITS`: the existing files under `tests/` that may be MODIFIED (status M, measured from the
  diff base). The guards never accept one of them as deleted, renamed away or changed in type, and
  never accept a file of `.github/`. `OD1` rows are the premise edits: the tests that
  `scratch-pad/yakiire-wave-b1/RED-SET.md` names in its `By file` table and in its per-test blocks,
  and the leading path of each `existingTestsAffected` entry of each step of the plan. `OD7` rows
  are the three judge files that this change itself edits.
- `SRC_EDITS`: the existing files under `src/` that lane X may modify beyond the eight A2 paths
  (lane C edits only `src/yakiire/cli.py`, which is an A2 path).

How they were made, and how that is kept honest. `test_owner_approved_edits.py` re-derives both
lists from RED-SET.md and the plan and fails when a row has no source, a source has no row or a
reason differs; it also pins the digest of each list, so a hand edit fails even where the planning
folder is not at hand. The lists are therefore not edited here by hand: a change to them is a
judge change that the owner approves again.

What may never be on a list: `NEVER_ALLOWED_PREFIXES` and `NEVER_ALLOWED_FILES` (the workflows, the
support modules, the fixtures and the helpers of the judge that the guards are built from), and the
protected source files of A3. A path that is not in the diff base (a new file) is not an edit and
does not belong here.

When wave B1 is merged into `main` the diff base moves to the merge, none of these paths differs
from it any more, and the lists are to be emptied by a step the owner approves.
"""

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

# What the reason of a row begins with: the id of the decision that allows it, `OD1: ...`.
DECISION_ID: Final = re.compile(r"^OD\d+: \S")
NEVER_ALLOWED_PREFIXES: Final = (".github/", "tests/support/", "tests/fixtures/")
NEVER_ALLOWED_FILES: Final = frozenset(
    {
        "tests/contracts/ratio_b.py",
        "tests/contracts/diff_base.py",
        "tests/contracts/need_base.py",
        "tests/contracts/diff_base_repos.py",
    }
)

_LANE_X: Final = "OD1: edited by lane X-scanner (plan ownedPaths)"
_JUDGE: Final = "OD7: the judge change approved by the owner"

TEST_EDITS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "tests/contracts/test_docs_claims.py": "OD1: RED-SET.md; plan step 12",
        "tests/contracts/test_docs_examples.py": "OD1: RED-SET.md; plan step 12",
        "tests/contracts/test_docs_gap_exec_reads.py": "OD1: RED-SET.md",
        "tests/contracts/test_docs_gap_scan_blind.py": "OD1: RED-SET.md",
        "tests/contracts/test_docs_gap_scan_names.py": "OD1: RED-SET.md; plan step 19",
        "tests/contracts/test_docs_ledger.py": "OD1: RED-SET.md",
        "tests/contracts/test_docs_ledger_helpers.py": "OD1: RED-SET.md; plan step 12",
        "tests/contracts/test_docs_ledger_numbers_changelog.py": "OD1: RED-SET.md",
        "tests/contracts/test_docs_ledger_numbers_readme.py": "OD1: RED-SET.md; plan step 15",
        "tests/contracts/test_docs_ledger_numbers_security.py": "OD1: RED-SET.md; plan step 19",
        "tests/contracts/test_docs_ledger_tokens_changelog.py": "OD1: RED-SET.md; plan step 12",
        "tests/contracts/test_docs_ledger_tokens_readme_more.py": "OD1: RED-SET.md; plan step 12",
        "tests/contracts/test_docs_ledger_tokens_security.py": "OD1: RED-SET.md",
        "tests/contracts/test_hostile_matrix.py": "OD1: RED-SET.md",
        "tests/contracts/test_ic_02_namespaces.py": "OD1: RED-SET.md; plan step 15",
        "tests/contracts/test_ic_03_registry_counts.py": "OD1: RED-SET.md; plan step 15",
        "tests/contracts/test_ic_16_hostile_matrix.py": "OD1: RED-SET.md",
        "tests/contracts/test_ratio_tripwire.py": "OD1: RED-SET.md; plan steps 14, 15, 17",
        "tests/security/test_catalog.py": "OD1: RED-SET.md; plan step 15",
        "tests/security/test_catalog_text.py": "OD1: RED-SET.md; plan steps 14, 15, 17, 18",
        "tests/security/test_cli.py": "OD1: RED-SET.md",
        "tests/security/test_cli_golden.py": "OD1: RED-SET.md",
        "tests/security/test_cli_rules.py": "OD1: RED-SET.md; plan steps 15, 17, 18",
        "tests/security/test_derived.py": "OD1: RED-SET.md",
        "tests/security/test_filescan.py": "OD1: RED-SET.md; plan step 15",
        "tests/security/test_filescan_passes.py": "OD1: RED-SET.md; plan step 15",
        "tests/security/test_patterns_golden.py": "OD1: RED-SET.md; plan steps 14, 16, 17",
        "tests/security/test_patterns_oracles.py": "OD1: RED-SET.md; plan step 16",
        "tests/security/test_render_text.py": "OD1: RED-SET.md",
        "tests/security/test_rfix_exec_001_continued_pin.py": "OD1: RED-SET.md; plan step 17",
        "tests/security/test_rfix_exec_001_forms.py": "OD1: RED-SET.md; plan steps 16, 17",
        "tests/security/test_rules_code.py": "OD1: RED-SET.md; plan step 15",
        "tests/security/test_rules_regression.py": "OD1: RED-SET.md; plan step 16",
        "tests/contracts/test_ic_20_judge_not_weakened.py": _JUDGE,
        "tests/contracts/test_static_guards.py": _JUDGE,
        "tests/contracts/guards_b.py": _JUDGE,
    }
)

SRC_EDITS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "src/yakiire/security/catalog.py": _LANE_X,
        "src/yakiire/security/catalog_examples.py": _LANE_X,
        "src/yakiire/security/filescan.py": _LANE_X,
        "src/yakiire/security/rules/code.py": _LANE_X,
        "src/yakiire/security/rules/derived.py": _LANE_X,
        "src/yakiire/security/rules/lines.py": _LANE_X,
        "src/yakiire/security/rules/patterns.py": _LANE_X,
        "src/yakiire/security/text.py": _LANE_X,
    }
)

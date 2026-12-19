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
  apart from the blocks of kind NOT-A-PREMISE-EDIT (the timing limits of `test_hostile_matrix.py`
  and `test_ic_16_hostile_matrix.py`, which flake under load: such a flake is re-run on a quiet
  machine, never edited, so neither file is a row), and the leading path of each
  `existingTestsAffected` entry of each step of the plan. `OD7` rows are the three judge files that
  this change itself edits.
- `SRC_EDITS`: the existing files under `src/` that lane X may modify beyond the eight A2 paths
  (lane C edits only `src/yakiire/cli.py`, which is an A2 path).

How they were made, and how that is kept honest. `test_owner_approved_edits.py` re-derives both
lists from RED-SET.md and the plan and fails when a row has no source, a source has no row or a
reason differs; it also pins the digest of each list, so a hand edit fails even where the planning
folder is not at hand. The lists are therefore not edited here by hand: a change to them is a
judge change that the owner approves again.

What that pin is, and what it is not. It stops accidental drift, a bad merge and a re-pin of one
file only (a list changed without its digest, or a digest without its list). It does not stop a
deliberate edit of a list and of its pin in the same diff, because the guards read both from the
branch under test and the derivation that would catch it runs only where the planning folder is at
hand, which CI does not have. The gate for that case is the owner's review of that diff. From the
wave after this one lands the guards could read the list from the diff base (`git show
BASE:tests/contracts/owner_approved_edits.py`), which would close it, and that is a later judge step
for the owner.

What may never be on a list: `NEVER_ALLOWED_PREFIXES` and `NEVER_ALLOWED_FILES` (the workflows, the
support modules, the fixtures and the helpers of the judge that the guards are built from), and the
protected source files of A3. A path that is not in the diff base (a new file) is not an edit and
does not belong here. Nor does a file that decides how the tests are found, hooked and run
(`conftest.py`, the pytest configuration files): the guards refuse one that is added or changed
whatever a list says (`guards_b.JUDGE_FILE_NAMES`).

`LATE_TEST_EDITS`, the rows after the plan. A row of `TEST_EDITS` must have a source in RED-SET.md
or in the plan, which `test_owner_approved_edits.py` re-derives and which must stay strict. A file
that the owner approved AFTER the plan has no such source, so it is not in `TEST_EDITS`: it is a row
of `LATE_TEST_EDITS`, a separate read-only mapping that the derivation does not read, with the same
shape as the others (an existing test, never a workflow, a fixture, a support module, a helper of
the judge, a `conftest.py` or an absolute or `..` path), pinned by its own row count and digest in
`test_judge_j3_late_rows.py`, and disjoint from `TEST_EDITS`. `APPROVED_TEST_EDITS` is the two
together: the mapping that IC-20 and A2 read. A row enters `LATE_TEST_EDITS` only by an answer of
the owner, and its reason begins `OD7: owner-approved <date>` and records what the answer was for.
The one row is the owner's answer of 12 December 2026 to the question on three things, `One judge
step, all three (Recommended)`: the late row of `tests/contracts/test_docs_gap_scan_budget.py` (the
docs lane of the final review, DOCS-3, measured that a file of blank lines costs about 24 seconds
per MiB, not 10, and corrected the sentence and the recorded figure of that wave-A test), the
refusal of an added or modified `conftest.py`, and the protection of `uv.lock`.

When wave B1 lands. The lists (`TEST_EDITS`, `SRC_EDITS` and `LATE_TEST_EDITS`) are NOT emptied by
hand: they stay on `main` as the frozen record of what wave B1 was allowed to change. The diff base
moves to the merge and no listed path differs from it, so the lists excuse nothing of that diff;
they would excuse a later edit of a listed file, and a later wave replaces them in a judge step that
the owner approves then. Emptying them by hand is no step that works: it edits two files that are on
no list, which these guards blame, and tests assert that the lists are not empty. The derivation
tests do not change when wave B1 lands either, because an existing file is a file of the wave-A
commit (`WAVE_A_COMMIT` in `test_owner_approved_edits.py`), not a file of the diff base.

Wave 2 (judge change J1). Wave B1 is on `main`, so the B1 rows excuse nothing of the wave-2 diff.
The owner replaced them in one judge step (decisions OD8 for the premise edits of existing tests
and sources and OD9 for the five judge files; both ids are proposals until the owner issues the
numbers) by the rows that wave 2 needs, which `test_owner_approved_edits.py` derives from
RED-SET.md, the plan (`PLAN-W2.json`, `existingTestsAffected`, `ownedPaths` and its `j1` key) and
its pins. The two files that hold the lists are now judge rows themselves, and `LATE_TEST_EDITS`
is unchanged. A row that waits for a held decision is not in the lists until the owner answers it.

"""

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

# What the reason of a row begins with: the id of the decision that allows it, `OD1: ...`.
DECISION_ID: Final = re.compile(r"^OD\d+: \S")
# What the reason of a late row begins with: `OD7: owner-approved 12 December 2026, why`.
LATE_DECISION: Final = re.compile(
    r"^OD7: owner-approved (?:[1-9]|[12]\d|3[01]) "
    r"(?:January|February|March|April|May|June|July|August|September|October|November|December) "
    r"\d{4}, \S"
)
NEVER_ALLOWED_PREFIXES: Final = (".github/", "tests/support/", "tests/fixtures/")
NEVER_ALLOWED_FILES: Final = frozenset(
    {
        "tests/contracts/ratio_b.py",
        "tests/contracts/diff_base.py",
        "tests/contracts/need_base.py",
        "tests/contracts/diff_base_repos.py",
    }
)

# BEGIN ROWS
# Written from the derivation of test_owner_approved_edits.py (RED-SET.md, PLAN-W2.json and its `j1`
# key, in the planning folder) and approved by the owner as a whole in judge change J1; the pins of
# that file hold their row counts and digests. The ids are PROPOSALS: the owner issues the numbers.
TEST_EDITS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "tests/contracts/guards_b.py": "OD9: the judge change J1 approved by the owner",
        "tests/contracts/owner_approved_edits.py": "OD9: the judge change J1 approved by the owner",
        "tests/contracts/test_docs_claims.py": "OD8: RED-SET.md; plan steps 10, 24",
        "tests/contracts/test_docs_epilog.py": "OD8: RED-SET.md",
        "tests/contracts/test_docs_ledger.py": "OD8: RED-SET.md",
        "tests/contracts/test_docs_ledger_helpers.py": "OD8: RED-SET.md",
        "tests/contracts/test_docs_ledger_numbers_changelog.py": "OD8: plan j1 rows",
        "tests/contracts/test_docs_ledger_numbers_readme.py": "OD8: plan j1 rows",
        "tests/contracts/test_docs_ledger_numbers_security.py": "OD8: plan j1 rows",
        "tests/contracts/test_docs_ledger_tokens_changelog.py": "OD8: plan j1 rows",
        "tests/contracts/test_docs_ledger_tokens_readme.py": "OD8: plan step 10",
        "tests/contracts/test_docs_ledger_tokens_readme_more.py": "OD8: plan j1 rows",
        "tests/contracts/test_docs_ledger_tokens_security.py": "OD8: plan j1 rows",
        "tests/contracts/test_docs_options.py": "OD8: plan j1 rows",
        "tests/contracts/test_ic_10_json_is_boolean.py": "OD8: RED-SET.md",
        "tests/contracts/test_ic_20_judge_not_weakened.py": (
            "OD9: the judge change J1 approved by the owner"
        ),
        "tests/contracts/test_ic_30_only_subprocess.py": "OD8: RED-SET.md; plan step 5",
        "tests/contracts/test_judge_j3_wave_landing.py": "OD8: plan j1 rows",
        "tests/contracts/test_owner_approved_edits.py": (
            "OD9: the judge change J1 approved by the owner"
        ),
        "tests/contracts/test_static_guards.py": "OD9: the judge change J1 approved by the owner",
        "tests/core/test_doctor.py": "OD8: RED-SET.md; plan step 27",
        "tests/core/test_doctor_core.py": "OD8: RED-SET.md",
        "tests/security/test_cli.py": "OD8: RED-SET.md",
        "tests/security/test_cli_help_texts.py": "OD8: plan step 10",
        "tests/security/test_cli_rules.py": "OD8: RED-SET.md",
        "tests/security/test_cli_text.py": "OD8: plan j1 rows",
        "tests/test_doctor_cli.py": "OD8: RED-SET.md",
    }
)

SRC_EDITS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "src/yakiire/core/doctor.py": "OD8: plan j1 rows",
        "src/yakiire/security/cli.py": "OD8: edited by lane S12P2-security-state (plan ownedPaths)",
        "src/yakiire/security/models.py": (
            "OD8: edited by lane S12P2-security-state (plan ownedPaths)"
        ),
        "src/yakiire/security/scanner.py": (
            "OD8: edited by lane S12P2-security-state (plan ownedPaths)"
        ),
    }
)
# END ROWS

LATE_TEST_EDITS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "tests/contracts/test_docs_gap_scan_budget.py": (
            "OD7: owner-approved 12 December 2026, final review DOCS-3, "
            "the recorded cost of a file of blank lines"
        ),
    }
)

# The hardening wave (19 December 2026). Wave 2 is on `main`, so its source files are existing files
# and an edit of one is blamed against `main` unless it is listed. SRC_EDITS cannot hold these rows:
# it is DERIVED from the plan against the B1 merge, where these files do not exist. Each row is the
# owner's answer to one finding (the OD10 number is a PROPOSAL until the owner issues it); the
# pins are in `test_judge_hardening_rows.py`.
HARDENING_SRC_EDITS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "src/yakiire/install/adapters/claude.py": (
            "OD10: owner-approved 19 December 2026, hardening lane a-escapes, finding R-2"
        ),
        "src/yakiire/install/errors.py": (
            "OD10: owner-approved 19 December 2026, hardening lane a-escapes, finding R-2"
        ),
        "src/yakiire/install/fsjail.py": (
            "OD10: owner-approved 19 December 2026, hardening lane c-fs, findings R-4 and R-7"
        ),
        "src/yakiire/install/gate.py": (
            "OD10: owner-approved 19 December 2026, hardening lane e-gate, finding R-6"
        ),
        "src/yakiire/install/skillstore/exclude_block.py": (
            "OD10: owner-approved 19 December 2026, hardening lane c-fs, finding R-7"
        ),
        "src/yakiire/install/skillstore/swap.py": (
            "OD10: owner-approved 19 December 2026, hardening lane b-swap, finding R-3"
        ),
        "src/yakiire/supplychain/events.py": (
            "OD10: owner-approved 19 December 2026, hardening lane d-events, finding R-5"
        ),
    }
)

# The three existing tests that judge step J5 of the hardening wave changes (19 December 2026): the
# owner's answer `Apply J4 and J5` covers the behaviour they pinned (R-6, a no-scan install never
# skips the gate; R-4, the group-writable refusal no longer reads the host's group layout). They are
# wave-2 files, so `LATE_TEST_EDITS` cannot hold them (its pins want a wave-A file) and
# `APPROVED_TEST_EDITS` stays the two lists it pins. IC-20 and A2 read this mapping beside it; the
# pins are in `test_judge_hardening_rows.py`.
HARDENING_TEST_EDITS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "tests/install/skillstore/test_fsjail_trust.py": (
            "OD10: owner-approved 19 December 2026, hardening step J5, finding R-4"
        ),
        "tests/install/skillstore/test_gate.py": (
            "OD10: owner-approved 19 December 2026, hardening step J5, finding R-6"
        ),
        "tests/install/skillstore/test_gate_flow.py": (
            "OD10: owner-approved 19 December 2026, hardening step J5, finding R-6"
        ),
    }
)

APPROVED_TEST_EDITS: Final[Mapping[str, str]] = MappingProxyType({**TEST_EDITS, **LATE_TEST_EDITS})

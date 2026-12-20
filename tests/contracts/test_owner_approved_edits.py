"""The edits of existing files that the owner approved for wave B1, and where each one comes from.

`owner_approved_edits.py` holds two derived read-only lists (decisions OD1 and OD7) and
`LATE_TEST_EDITS`, the owner's rows of 12 December 2026 (`test_judge_j3_late_rows.py`). The diff
guards (IC-20, A2 to A4) accept a modified file only when it is on one of them. What is pinned here:

- the lists are read-only mappings from a path to a reason that begins with a decision id; they name
  no workflow, no fixture, no support module, no helper of the judge, no protected source file and
  nothing the A2 list already allows; the five judge files (JUDGE_FILES, id OD9) are the only judge
  rows of the two and every other row has the premise id (OD8). WAVE 2 (judge change J1): the B1
  rows are replaced by the wave-2 rows, which the derivation below takes from RED-SET.md, the plan
  and its `j1` key; the ids OD8 and OD9 are PROPOSALS until the owner issues the real numbers;
- every listed path, a late row too, exists in the diff base (so a list cannot allow a new file) and
  in the wave-A commit (below);
- the lists are the ones the owner approved (rows and digests computed by the derivation and
  pinned in PINS): the digest of each is pinned, so a hand
  edit fails everywhere. The pin is a change detector, not an authority (JUDGE-1): an edit of a list
  and of its pin in one diff gets through, and the owner's review of that diff is the gate;
- the two lists are DERIVED, and the derivation is re-run here from the planning folder (a
  `scratch-pad/` above the repository holds `yakiire-wave-2/RED-SET.md` and
  `yakiire-wave-2/PLAN-W2.json`; skipped, with the reason printed, where it is not there).
  TEST_EDITS is the union of: every test file in the `By file` table of RED-SET.md, in the heading
  of one of its per-test blocks (sections 1 and 2, not the notes of 3 to 5), or named bare or in
  braces in the `why:` line of such a block and found exactly once among the tests of the wave-A
  commit; the leading path of each `existingTestsAffected` entry of each step of the plan; and the
  three judge files (OD7). A block of kind NOT-A-PREMISE-EDIT (a timing limit that flakes under
  load: re-run on a quiet machine, never edited) gives no row and no name (JUDGE-4). SRC_EDITS is
  every existing source file that the owned paths of the lanes X-scanner and C-config-doctor name,
  apart from a clause that says `only if` and from the A2 paths (`src/yakiire/cli.py`). A path added
  by hand, without a source, fails;
- an existing file is a file of the wave-A commit, pinned in full (`WAVE_A_COMMIT`, main 0399207)
  and read with git, not of the working tree or of the diff base, which moves to the merge when wave
  B1 lands (JUDGE-3); without that commit (a shallow clone) the derivation tests skip, in a whole
  clone they fail;
- a SIMULATED LANDING: a throwaway clone of HEAD, with `origin/main` moved to HEAD, runs this file,
  IC-20, the static guards and the late-row tests: none fails, each shows a passed test (`-rsp`)
  and each skip is the missing planning folder;
- the derivation is run on small invented inputs, so that a loosened rule of it fails too.
"""

import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections.abc import Collection, Iterable, Iterator, Mapping, MutableMapping
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Final, cast

import pytest

from tests.contracts.guards_b import (
    A2_ALLOWED_VS_MAIN,
    NO_PLANNING,
    PLANNING_FOLDER,
    PROTECTED,
    CommitGap,
    commit_all,
    commit_gap,
    exists_at,
    git,
    init_repo,
    landed_clone,
    landing_problem,
    planning_files,
    tracked_paths,
)
from tests.contracts.need_base import need_main_base
from tests.contracts.owner_approved_edits import (
    APPROVED_TEST_EDITS,
    DECISION_ID,
    LATE_TEST_EDITS,
    NEVER_ALLOWED_FILES,
    NEVER_ALLOWED_PREFIXES,
    SRC_EDITS,
    TEST_EDITS,
)
from tests.support.paths import REPO_ROOT

type Plan = Mapping[str, Any]

# The two ids are PROPOSALS (plan step 6): the owner issues the real numbers, and only these two
# constants (and the pins below) change with them.
PREMISE_ID: Final = "OD8"  # premise edits of existing tests and sources
JUDGE_ID: Final = "OD9"  # the judge files
OWNER_IDS: Final = (PREMISE_ID, JUDGE_ID)
# The first two are the files that read the lists (LANDED_TESTS below relies on the order).
JUDGE_FILES: Final = (
    "tests/contracts/test_ic_20_judge_not_weakened.py",
    "tests/contracts/test_static_guards.py",
    "tests/contracts/guards_b.py",
    "tests/contracts/owner_approved_edits.py",
    "tests/contracts/test_owner_approved_edits.py",
)
JUDGE_REASON: Final = f"{JUDGE_ID}: the judge change J1 approved by the owner"
# The lanes of PLAN-W2.json (the first word of the key of a lane) and the root under which a
# bare file name of their `ownedPaths` is looked for. The lane OWNER names the judge files: no row.
LANE_ROOTS: Final = dict.fromkeys(
    (
        "W2-INT",
        "P0-proc",
        "S12P2-security-state",
        "S05-telemetry",
        "S02-market",
        "S03-write",
        "S03-pure",
        "S03-adapters",
        "S03-sync",
    ),
    "src/yakiire/",
)
INVENTED_LANE_ROOTS: Final = {
    "X-scanner": "src/yakiire/security/",
    "C-config-doctor": "src/yakiire/",
}
SECTION_START: Final = "\n## 1."
SECTION_END: Final = "\n## 3."
ONLY_IF: Final = "only if"
NOT_A_PREMISE_EDIT: Final = "NOT-A-PREMISE-EDIT"

# Main as the owner merged wave A on 10 December 2026 (tag wave-a-2026-12-10), in full.
WAVE_A_COMMIT: Final = "039920756723a411d5da3bb1117c42a599d51132"
# Main as the owner merged wave B1 on 12 December 2026 (origin/main), in full: an existing file of
# the wave-2 derivation is a file of this commit. B1 is on it, so a row may name a B1 file.
DERIVATION_BASE_COMMIT: Final = "d3681afc749f33644c7707a18317eaba467a7920"
FULL_COMMIT_ID: Final = re.compile(r"[0-9a-f]{40}")
WAVE_B1_FILES: Final = ("src/yakiire/core/cli_doctor.py", "src/yakiire/core/stats.py")
# The tests that RED-SET.md classes NOT-A-PREMISE-EDIT: timing limits that flake under load.
LOAD_FLAKES: Final = (
    "tests/contracts/test_hostile_matrix.py",
    "tests/contracts/test_ic_16_hostile_matrix.py",
)
LOAD_FLAKES_ROWS: Final = 2
LANDED_TESTS: Final = tuple(  # every test file that reads the lists: this one and the guards
    sorted(
        f"tests/contracts/{file.name}"
        for file in (REPO_ROOT / "tests" / "contracts").glob("test_*.py")
        if "tests.contracts.owner_approved_edits import" in file.read_text(encoding="utf-8")
    )
)
RUN_TIMEOUT_S: Final = 900

BY_FILE_ROW: Final = re.compile(r"^\|\s*\d+\s*\|\s*(tests/[\w/]+\.py)\s*\|\s*$", re.MULTILINE)
BLOCK_HEADING: Final = re.compile(r"^###\s+`(tests/[\w/]+\.py)::", re.MULTILINE)
BLOCK_START: Final = re.compile(r"^(?=###\s)", re.MULTILINE)
BLOCK_KIND: Final = re.compile(r"^- step [^|\n]*\| kind ([A-Z][A-Z-]*) \|", re.MULTILINE)
WHY_LINE: Final = re.compile(r"^- why:.*$", re.MULTILINE)
BARE_TEST_NAME: Final = re.compile(r"(?<![\w/])test_\w*(?:\{[\w,]+\}\w*)?\.py")
LEADING_TEST_PATH: Final = re.compile(r"tests/[\w/]+\.py")
SOURCE_WORD: Final = re.compile(r"[\w/]*\{[\w.,]+\}[\w.]*|[\w/]+\.py")
BRACES: Final = re.compile(r"([\w/]*)\{([\w.,]+)\}([\w.]*)")

# The digests of the lists as the owner approved them (sha256 of `path TAB reason NEWLINE` for each
# row, in path order) and their rows. COMPUTED by the derivation (test_the_pins_are_what_the_
# derivation_computes recomputes them from the planning folder), never typed: GRANTED_CONDITIONS are
# the held decisions the owner has answered in favour of their rows (none in J1; an optional hunk
# of the patch grants one and moves the pins with it).
# BEGIN PINS
GRANTED_CONDITIONS: Final[frozenset[str]] = frozenset({"J1-D1 = option 1"})
TEST_EDITS_DIGEST: Final = "8a0706c1c1e43a83897514eec2748cc2b400c1170ac773bbf377ca9e84c95904"
SRC_EDITS_DIGEST: Final = "a1f9152aaee3015449f0555507262724e6641b207b0d1bf17153d2f89548ff90"
TEST_EDITS_ROWS: Final = 27
SRC_EDITS_ROWS: Final = 4
# END PINS


def digest(listed: Mapping[str, str]) -> str:
    rows = "".join(f"{path}\t{reason}\n" for path, reason in sorted(listed.items()))
    return hashlib.sha256(rows.encode("utf-8")).hexdigest()


# --- the derivation --------------------------------------------------------------------------


def red_set_region(text: str) -> str:
    """Sections 1 and 2 of RED-SET.md (the summary and the per-test blocks), not the notes."""
    return text[text.index(SECTION_START) : text.index(SECTION_END)]


def expand(word: str) -> tuple[str, ...]:
    """`dir/{a.py,b.py}` and `name_{a,b}.py` as the names they stand for; any other word as is."""
    match = BRACES.fullmatch(word)
    if match is None:
        return (word,)
    head, options, tail = match.groups()
    return tuple(f"{head}{option}{tail}" for option in options.split(","))


def resolve_unique(name: str, known: Iterable[str]) -> str | None:
    """The one path of `known` whose last part is `name`; None when there are none or several."""
    found = [path for path in known if path.rsplit("/", 1)[-1] == name]
    return found[0] if len(found) == 1 else None


def named_in_why_lines(region: str, known: Iterable[str]) -> frozenset[str]:
    """The tests that a `why:` line names bare or in braces and that fit exactly one known file."""
    paths = tuple(known)
    words = (word for line in WHY_LINE.findall(region) for word in BARE_TEST_NAME.findall(line))
    resolved = (resolve_unique(name, paths) for word in words for name in expand(word))
    return frozenset(path for path in resolved if path is not None)


def premise_blocks(region: str) -> str:
    """`region` without the blocks of kind NOT-A-PREMISE-EDIT (load flakes: re-run, not edited)."""
    parts = BLOCK_START.split(region)
    return "".join(part for part in parts if NOT_A_PREMISE_EDIT not in BLOCK_KIND.findall(part))


def red_set_tests(text: str, known: Iterable[str]) -> frozenset[str]:
    """The tests of the premise edits of RED-SET.md: its table, its block headings and the names
    of its `why:` lines, apart from the blocks of kind NOT-A-PREMISE-EDIT (JUDGE-4)."""
    region = red_set_region(text)
    kept = premise_blocks(region)
    flakes = set(BLOCK_HEADING.findall(region)) - set(BLOCK_HEADING.findall(kept))
    table = set(BY_FILE_ROW.findall(region)) - flakes
    return frozenset(table | set(BLOCK_HEADING.findall(kept))) | named_in_why_lines(kept, known)


def plan_steps(plan: Plan) -> dict[str, frozenset[int]]:
    """For each leading path of an `existingTestsAffected` entry, the steps that name it."""
    steps: dict[str, set[int]] = {}
    for step in plan["steps"]:
        for entry in step.get("existingTestsAffected", ()):
            match = LEADING_TEST_PATH.match(entry)
            if match is not None:
                steps.setdefault(match.group(), set()).add(step["n"])
    return {path: frozenset(numbers) for path, numbers in steps.items()}


def j1_section(plan: Plan, kind: str) -> Mapping[str, Mapping[str, Any]]:
    """The rows of `plan["j1"][kind]` that have at least one source: a path to its sources and the
    held decision it waits for (None when it waits for none). A row without a source, or whose only
    sources are blank text, is no row. The owner reads what a source says (OWNER-LIST-J1.md)."""
    rows = plan.get("j1", {}).get(kind, {})
    return {
        path: row
        for path, row in rows.items()
        if any(isinstance(source, str) and source.strip() for source in row.get("sources", ()))
    }


def j1_not_rows(plan: Plan) -> frozenset[str]:
    """What RED-SET.md or the plan name and `plan["j1"]["notRows"]` says is no row."""
    return frozenset(plan.get("j1", {}).get("notRows", {}))


def held_rows(plan: Plan) -> dict[str, str]:
    """For each row that waits for a held decision, that decision (`OD-W2-4 = A`)."""
    return {
        path: row["condition"]
        for kind in ("tests", "src")
        for path, row in j1_section(plan, kind).items()
        if row.get("condition")
    }


def is_granted(path: str, held: Mapping[str, str], granted: frozenset[str]) -> bool:
    """True for a row that waits for no decision, or for one that the owner has answered."""
    return path not in held or held[path] in granted


def lane_id(lane: Plan) -> str:
    """`S12P2-security-state` for the lane whose key is `S12P2-security-state`; the first word of
    a longer key (`W2-INT integration and docs queue (coordinator lane)` is `W2-INT`)."""
    return str(lane["key"]).split(" ", 1)[0]


def reason_of_test_edit(in_red_set: bool, steps: frozenset[int], in_plan_rows: bool = False) -> str:
    parts = ["RED-SET.md"] if in_red_set else []
    if steps:
        word = "step" if len(steps) == 1 else "steps"
        parts.append(f"plan {word} {', '.join(str(number) for number in sorted(steps))}")
    if in_plan_rows:
        parts.append("plan j1 rows")
    return f"{PREMISE_ID}: " + "; ".join(parts)


def derive_test_edits(
    red_set: str,
    plan: Plan,
    known_tests: Iterable[str],
    granted: frozenset[str] = frozenset(),
) -> dict[str, str]:
    in_red_set = red_set_tests(red_set, known_tests)
    steps = plan_steps(plan)
    named = frozenset(j1_section(plan, "tests"))
    held = held_rows(plan)
    wanted = (in_red_set | steps.keys() | named) - j1_not_rows(plan)
    derived = {
        path: reason_of_test_edit(path in in_red_set, steps.get(path, frozenset()), path in named)
        for path in sorted(wanted)
        if is_granted(path, held, granted)
    }
    return {**derived, **dict.fromkeys(JUDGE_FILES, JUDGE_REASON)}


def lane_tokens(lane: Plan) -> Iterator[str]:
    """The python names of the owned paths of `lane`, braces expanded, without the clauses that
    say `only if`."""
    clauses = (
        clause
        for entry in lane["ownedPaths"]
        for clause in entry.split(";")
        if ONLY_IF not in clause
    )
    words = (word for clause in clauses for word in SOURCE_WORD.findall(clause))
    return (token for word in words for token in expand(word) if token.endswith(".py"))


def resolve_source(token: str, root: str, files: Iterable[str]) -> str | None:
    """`token` itself when it is a full path of `files`, else the one file below `root` that ends
    with it; None when there is no such file or there are several."""
    if token.startswith("src/"):
        return token if token in set(files) else None
    found = [path for path in files if path.startswith(root) and path.endswith("/" + token)]
    return found[0] if len(found) == 1 else None


def derive_src_edits(
    plan: Plan,
    files: Iterable[str],
    allowed: Iterable[str],
    lane_roots: Mapping[str, str] = LANE_ROOTS,
    granted: frozenset[str] = frozenset(),
) -> dict[str, str]:
    known, skip = tuple(files), frozenset(allowed)
    derived: dict[str, str] = {}
    for lane in plan["lanes"]:
        root = lane_roots.get(lane_id(lane))
        if root is None:
            continue
        reason = f"{PREMISE_ID}: edited by lane {lane_id(lane)} (plan ownedPaths)"
        for token in lane_tokens(lane):
            path = resolve_source(token, root, known)
            if path is not None and path not in skip:
                derived.setdefault(path, reason)
    for path in j1_section(plan, "src"):
        if path in known and path not in skip:
            derived.setdefault(path, f"{PREMISE_ID}: plan j1 rows")
    held = held_rows(plan)
    kept = {
        path: reason
        for path, reason in derived.items()
        if path not in j1_not_rows(plan) and is_granted(path, held, granted)
    }
    return dict(sorted(kept.items()))


def derivation_gaps(listed: Mapping[str, str], derived: Mapping[str, str]) -> list[str]:
    """What differs between a list and what the sources derive; empty when they agree."""
    gaps = [f"listed without a source: {path}" for path in sorted(set(listed) - set(derived))]
    gaps += [f"derived and not listed: {path}" for path in sorted(set(derived) - set(listed))]
    gaps += [
        f"reason of {path}: {listed[path]!r} is not {derived[path]!r}"
        for path in sorted(set(listed) & set(derived))
        if listed[path] != derived[path]
    ]
    return gaps


def list_problems(
    listed: Mapping[str, str],
    derived: Mapping[str, str] | None,
    *,
    base_paths: Collection[str],
    digest_pin: str,
    rows_pin: int,
) -> list[str]:
    """Everything wrong with a list; empty when it is the one the owner approved: a row with no
    source or a source with no row (against `derived`; None where the planning folder is not at
    hand), a path that is not in the base, a path that may never be allowed, a reason without an
    owner id, a row count or a digest that is not its pin."""
    problems = [] if derived is None else derivation_gaps(listed, derived)
    problems += [f"not in the base: {path}" for path in sorted(set(listed) - set(base_paths))]
    problems += [
        f"may never be allowed: {path}"
        for path in sorted(listed)
        if path.startswith((*NEVER_ALLOWED_PREFIXES, *PROTECTED)) or path in NEVER_ALLOWED_FILES
    ]
    owner_prefixes = tuple(f"{owner_id}: " for owner_id in OWNER_IDS)
    problems += [
        f"reason without an owner id: {path}"
        for path, reason in sorted(listed.items())
        if DECISION_ID.search(reason) is None or not reason.startswith(owner_prefixes)
    ]
    if len(listed) != rows_pin:
        problems.append(f"{len(listed)} rows, not {rows_pin}")
    if digest(listed) != digest_pin:
        problems.append("the digest is not the pin")
    return problems


# --- the derivation, on invented inputs -----------------------------------------------------------

RED_SET_TEXT: Final = """\
# RED-SET
Before the red set: tests/before/test_before.py

## 1. Summary

By file:

| failing cases | file |
|---|---|
| 63 | tests/security/test_a.py |
| 2 | tests/contracts/test_b.py |

## 2. The red set

### `tests/security/test_a.py::test_one`
- step 12 | kind EDITED | 1 case(s)
- why: ledger files test_ledger_{one,two}.py: rows; see tests/security/test_prose.py; test_dup.py
  - `tests/security/test_a.py::test_one[x]`

### `tests/contracts/test_c.py::test_two`
- step 14 | kind EDITED | 1 case(s) test_nowhere.py
- why: only test_solo.py and test_unknown.py
  - `tests/contracts/test_c.py::test_two[y]`

## 3. Red in the stub run but not a premise edit

- tests/after/test_after.py and test_after_bare.py
"""
KNOWN_TESTS: Final = (
    "tests/contracts/test_ledger_one.py",
    "tests/contracts/test_ledger_two.py",
    "tests/contracts/test_solo.py",
    "tests/a/test_dup.py",
    "tests/b/test_dup.py",
    "tests/security/test_a.py",
    "tests/security/test_prose.py",
    "tests/contracts/test_nowhere.py",
    "tests/after/test_after_bare.py",
)
PLAN: Final[Plan] = {
    "steps": [
        {
            "n": 12,
            "existingTestsAffected": [
                "tests/contracts/test_docs_claims.py: DEFERRED tuple",
                "tests/contracts/test_docs_examples.py:76 and :81: stay green (no edit)",
            ],
        },
        {
            "n": 14,
            "existingTestsAffected": [
                "tests/security/test_a.py:82: EDITED",
                "docs ledger tests tied to README.md:264; tests/contracts/test_prose.py",
                "only if OD5 = change: tests/core/test_engine.py:538",
            ],
        },
        {"n": 15, "existingTestsAffected": ["tests/security/test_a.py (== 36)"]},
        {"n": 16},
    ],
    "lanes": [
        {"key": "I-integration", "ownedPaths": ["src/yakiire/security/text.py"]},
        {
            "key": "C-config-doctor",
            "ownedPaths": [
                "src/yakiire/core/strict.py (new)",
                "src/yakiire/cli.py (one line)",
                "tests/core/test_cli.py (new)",
            ],
        },
        {
            "key": "X-scanner",
            "ownedPaths": [
                "src/yakiire/security/rules/{lines.py,code.py}, filescan.py, catalog.py (edits); "
                "rules/patterns.py: ONLY one line; models.py only if OD2 = bump; "
                "src/yakiire/cli.py (named by both lanes), src/yakiire/security/{data.txt}",
                "src/yakiire/security/rules/new.py, fresh.py (new)",
            ],
        },
    ],
}
SOURCE_FILES: Final = (
    "src/yakiire/cli.py",
    "src/yakiire/core/lint/catalog.py",
    "src/yakiire/core/lint/models.py",
    "src/yakiire/security/catalog.py",
    "src/yakiire/security/data.txt",
    "src/yakiire/security/filescan.py",
    "src/yakiire/security/models.py",
    "src/yakiire/security/rules/code.py",
    "src/yakiire/security/rules/lines.py",
    "src/yakiire/security/rules/patterns.py",
    "src/yakiire/security/text.py",
)


def test_the_red_set_is_read_between_section_1_and_section_3() -> None:
    region = red_set_region(RED_SET_TEXT)
    assert "tests/security/test_a.py" in region
    assert "test_before.py" not in region
    assert "test_after.py" not in region
    assert region.startswith("\n## 1.")


def test_a_row_of_the_by_file_table_and_a_heading_of_a_block_name_a_test() -> None:
    region = red_set_region(RED_SET_TEXT)
    assert set(BY_FILE_ROW.findall(region)) == {
        "tests/security/test_a.py",
        "tests/contracts/test_b.py",
    }
    assert set(BLOCK_HEADING.findall(region)) == {
        "tests/security/test_a.py",
        "tests/contracts/test_c.py",
    }


def test_a_bare_or_braced_name_of_a_why_line_is_taken_when_it_fits_one_known_file() -> None:
    region = red_set_region(RED_SET_TEXT)
    assert named_in_why_lines(region, KNOWN_TESTS) == {
        "tests/contracts/test_ledger_one.py",
        "tests/contracts/test_ledger_two.py",
        "tests/contracts/test_solo.py",
    }


def test_a_name_that_fits_two_files_or_none_names_neither() -> None:
    assert resolve_unique("test_dup.py", KNOWN_TESTS) is None
    assert resolve_unique("test_missing.py", KNOWN_TESTS) is None
    assert resolve_unique("test_solo.py", KNOWN_TESTS) == "tests/contracts/test_solo.py"


def test_a_note_a_prose_path_and_a_name_outside_a_why_line_are_not_rows() -> None:
    found = red_set_tests(RED_SET_TEXT, KNOWN_TESTS)
    assert "tests/security/test_prose.py" not in found
    assert "tests/contracts/test_nowhere.py" not in found
    assert "tests/after/test_after_bare.py" not in found
    assert "tests/before/test_before.py" not in found
    assert found == {
        "tests/security/test_a.py",
        "tests/contracts/test_b.py",
        "tests/contracts/test_c.py",
        "tests/contracts/test_ledger_one.py",
        "tests/contracts/test_ledger_two.py",
        "tests/contracts/test_solo.py",
    }


FLAKE_RED_SET_TEXT: Final = """
## 1. Summary
| 3 | tests/contracts/test_budget.py |
| 2 | tests/contracts/test_mixed.py |
## 2. The red set
### `tests/contracts/test_budget.py::test_a`
- step 13,17 | kind NOT-A-PREMISE-EDIT | 3 case(s)
- why: a load flake of test_named_by_flake.py
### `tests/contracts/test_mixed.py::test_b`
- step 13 | kind NOT-A-PREMISE-EDIT | 1 case(s)
### `tests/contracts/test_mixed.py::test_c`
- step 14 | kind EDITED | 1 case(s)
- why: see test_named_by_edit.py; a note: - step 9 | kind NOT-A-PREMISE-EDIT | is prose
## 3. Red in the stub run but NOT a premise edit
"""


def test_a_block_of_kind_not_a_premise_edit_gives_no_row_and_no_name_of_a_why_line() -> None:
    known = ("tests/contracts/test_named_by_flake.py", "tests/contracts/test_named_by_edit.py")
    found = red_set_tests(FLAKE_RED_SET_TEXT, known)
    assert "tests/contracts/test_budget.py" not in found, "a file of load flakes only is no row"
    assert "tests/contracts/test_named_by_flake.py" not in found, "a flake names no test"
    assert found == {"tests/contracts/test_mixed.py", "tests/contracts/test_named_by_edit.py"}


def test_braces_are_expanded_before_the_names_are_looked_up() -> None:
    assert expand("src/x/{a.py,b.py}") == ("src/x/a.py", "src/x/b.py")
    assert expand("test_l_{one,two}.py") == ("test_l_one.py", "test_l_two.py")
    assert expand("test_l_{one,two}_b.py") == ("test_l_one_b.py", "test_l_two_b.py")
    assert expand("plain.py") == ("plain.py",)


def test_the_leading_path_of_each_entry_is_taken_with_the_steps_that_name_it() -> None:
    assert plan_steps(PLAN) == {
        "tests/contracts/test_docs_claims.py": frozenset({12}),
        "tests/contracts/test_docs_examples.py": frozenset({12}),
        "tests/security/test_a.py": frozenset({14, 15}),
    }


def test_an_entry_that_does_not_begin_with_a_path_names_no_test() -> None:
    steps = plan_steps(PLAN)
    assert "tests/contracts/test_prose.py" not in steps
    assert "tests/core/test_engine.py" not in steps


def test_a_reason_names_the_decision_and_where_the_test_is_named() -> None:
    assert reason_of_test_edit(True, frozenset()) == f"{PREMISE_ID}: RED-SET.md"
    assert reason_of_test_edit(False, frozenset({15})) == f"{PREMISE_ID}: plan step 15"
    assert (
        reason_of_test_edit(True, frozenset({17, 12}))
        == f"{PREMISE_ID}: RED-SET.md; plan steps 12, 17"
    )
    assert reason_of_test_edit(False, frozenset({9, 10})) == f"{PREMISE_ID}: plan steps 9, 10"
    assert (
        reason_of_test_edit(False, frozenset({9}), True)
        == f"{PREMISE_ID}: plan step 9; plan j1 rows"
    )


def test_the_test_edits_are_the_union_of_the_red_set_the_plan_and_the_judge_files() -> None:
    derived = derive_test_edits(RED_SET_TEXT, PLAN, KNOWN_TESTS)
    assert derived["tests/security/test_a.py"] == f"{PREMISE_ID}: RED-SET.md; plan steps 14, 15"
    assert derived["tests/contracts/test_b.py"] == f"{PREMISE_ID}: RED-SET.md"
    assert derived["tests/contracts/test_docs_claims.py"] == f"{PREMISE_ID}: plan step 12"
    assert derived["tests/contracts/test_ledger_one.py"] == f"{PREMISE_ID}: RED-SET.md"
    assert {path: derived[path] for path in JUDGE_FILES} == dict.fromkeys(JUDGE_FILES, JUDGE_REASON)
    assert len(derived) == 6 + 2 + len(JUDGE_FILES)


def test_the_source_edits_are_the_existing_files_the_lanes_own_apart_from_the_a2_paths() -> None:
    derived = derive_src_edits(PLAN, SOURCE_FILES, ["src/yakiire/cli.py"], INVENTED_LANE_ROOTS)
    reason = f"{PREMISE_ID}: edited by lane X-scanner (plan ownedPaths)"
    assert derived == {
        "src/yakiire/security/catalog.py": reason,
        "src/yakiire/security/filescan.py": reason,
        "src/yakiire/security/rules/code.py": reason,
        "src/yakiire/security/rules/lines.py": reason,
        "src/yakiire/security/rules/patterns.py": reason,
    }


def test_a_source_file_of_another_lane_or_of_a_clause_that_says_only_if_is_not_taken() -> None:
    derived = derive_src_edits(PLAN, SOURCE_FILES, (), INVENTED_LANE_ROOTS)
    assert "src/yakiire/security/text.py" not in derived, "lane I owns no edit"
    assert "src/yakiire/security/models.py" not in derived, "a clause that says only if"
    assert "src/yakiire/core/lint/catalog.py" not in derived, "outside the root of lane X"
    assert (
        derived["src/yakiire/cli.py"]
        == f"{PREMISE_ID}: edited by lane C-config-doctor (plan ownedPaths)"
    ), "a file that two lanes name keeps the reason of the first"
    assert "src/yakiire/security/data.txt" not in derived, "only python files are edits"


def test_a_new_file_that_a_lane_owns_is_not_an_edit() -> None:
    derived = derive_src_edits(PLAN, SOURCE_FILES, (), INVENTED_LANE_ROOTS)
    assert not [path for path in derived if path.endswith(("new.py", "fresh.py", "strict.py"))]


def test_a_name_that_ends_two_files_below_the_root_names_neither() -> None:
    files = ("src/yakiire/security/a/x.py", "src/yakiire/security/b/x.py")
    assert resolve_source("x.py", "src/yakiire/security/", files) is None
    assert resolve_source("a/x.py", "src/yakiire/security/", files) == files[0]
    assert resolve_source("src/yakiire/security/b/x.py", "src/yakiire/", files) == files[1]
    assert resolve_source("src/yakiire/security/c/x.py", "src/yakiire/", files) is None
    assert resolve_source("x.py", "src/yakiire/core/", files) is None


def test_a_listed_path_without_a_source_and_a_derived_one_that_is_not_listed_are_gaps() -> None:
    listed = {"a": "OD1: x", "b": "OD1: y", "c": "OD1: z"}
    derived = {"b": "OD1: y", "c": "OD1: other", "d": "OD1: w"}
    assert derivation_gaps(listed, derived) == [
        "listed without a source: a",
        "derived and not listed: d",
        "reason of c: 'OD1: z' is not 'OD1: other'",
    ]
    assert derivation_gaps(derived, derived) == []


def test_the_planning_folder_is_the_first_scratch_pad_above_the_repository_with_both_files(
    tmp_path: Path,
) -> None:
    deep = tmp_path / "a" / "b" / "repo"
    deep.mkdir(parents=True)
    assert planning_files(deep) is None
    empty = tmp_path / "a" / PLANNING_FOLDER
    (empty / "yakiire-wave-2").mkdir(parents=True)
    (empty / "yakiire-wave-2" / "RED-SET.md").write_text("x", encoding="utf-8")
    assert planning_files(deep) is None, "a folder with only one of the two files is passed over"
    (tmp_path / PLANNING_FOLDER / "yakiire-wave-2").mkdir(parents=True)
    red_set = tmp_path / PLANNING_FOLDER / "yakiire-wave-2" / "RED-SET.md"
    plan = tmp_path / PLANNING_FOLDER / "yakiire-wave-2" / "PLAN-W2.json"
    red_set.write_text("x", encoding="utf-8")
    plan.write_text("{}", encoding="utf-8")
    assert planning_files(deep) == (red_set, plan)


@pytest.mark.git
def test_the_paths_of_a_tree_are_listed_with_their_folders(tmp_path: Path) -> None:
    repo = init_repo(tmp_path / "repo")
    for name in ("tests/a/test_x.py", "src/yakiire/y.py", "top.md"):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text("x\n", encoding="utf-8")
    commit_all(repo, "base")
    assert tracked_paths(repo, "HEAD") == {"tests/a/test_x.py", "src/yakiire/y.py", "top.md"}


@pytest.mark.git
def test_a_path_is_read_at_its_commit_and_a_missing_commit_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = init_repo(tmp_path / "whole")
    (repo / "a.txt").write_text("a\n", encoding="utf-8")
    commit_all(repo, "one")
    first = git(repo, "rev-parse", "HEAD").strip()
    (repo / "b.txt").write_text("b\n", encoding="utf-8")
    commit_all(repo, "two")
    assert exists_at(repo, first, "a.txt") and not exists_at(repo, first, "b.txt")
    assert exists_at(repo, "HEAD", "b.txt") and not exists_at(repo, "HEAD", "c.txt")
    assert tracked_paths(repo, first) == {"a.txt"}, "a later commit adds nothing to an earlier one"
    absent = "0" * len(first)
    whole = commit_gap(repo, absent)
    assert whole is not None and not whole.may_skip and "pin is wrong" in whole.reason
    git(tmp_path, "clone", "--quiet", "--depth", "1", f"file://{repo}", str(tmp_path / "short"))
    short = commit_gap(tmp_path / "short", first)
    assert short is not None and short.may_skip and "shallow" in short.reason
    assert need_commit(repo, first) == first
    with pytest.raises(BaseException) as skipped:  # a skip is no Exception, and ends the test
        need_commit(tmp_path / "short", first)
    with pytest.raises(BaseException) as failed:
        need_commit(repo, absent)
    assert (skipped.type, failed.type) == (pytest.skip.Exception, pytest.fail.Exception)
    (tmp_path / "plain").mkdir()
    gap = commit_gap(tmp_path / "plain", first)
    assert gap == CommitGap(f"{tmp_path / 'plain'} is not a git repository", True)
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    assert commit_gap(repo, first) == CommitGap("git is not installed", True)


def test_a_run_in_a_landed_clone_is_clean_when_it_passed_and_skipped_only_the_planning() -> None:
    skip = f"SKIPPED [1] tests/a.py:1: {NO_PLANNING} above x: the derivation is not re-run\n"
    other = "SKIPPED [1] tests/a.py:2: git is not installed\n"
    cases = [  # (exit code, output, planning folder beside the clone, is clean)
        (0, "152 passed in 20s\n", True, True),
        (0, skip + "149 passed, 3 skipped in 18s\n", False, True),
        (1, "1 failed, 151 passed in 20s\n", True, False),
        (0, "no tests ran in 0.1s\n", True, False),
        (0, skip + other + "148 passed, 2 skipped in 18s\n", False, False),
        (0, skip + "149 passed, 3 skipped in 18s\n", True, False),
        (0, "152 passed in 20s\n", False, False),
    ]
    for code, output, beside, clean in cases:
        done = subprocess.CompletedProcess([], code, output)
        assert (landing_problem(done, beside) is None) == clean, (code, output, beside)


def test_a_run_in_a_landed_clone_must_show_a_passed_test_of_each_file() -> None:
    both = ("tests/a.py", "tests/x/b.py")
    shown = "PASSED tests/a.py::t[1::2]\nPASSED tests/x/b.py::C::t\n2 passed in 1s\n"
    cases = {  # what a `-rsp` run shows: the files that it shows no passed test of
        shown: set(),
        shown.replace("a.py::t", "a.py:t"): {"tests/a.py"},  # the id of a test has two colons
        shown.replace("\nPASSED", "\n PASSED"): {"tests/x/b.py"},  # a line begins with it
        shown.replace("PASSED tests/x", "FAILED tests/x"): {"tests/x/b.py"},
        "2 passed in 1s\n": set(both),
    }
    for output, absent in cases.items():
        problem = landing_problem(subprocess.CompletedProcess([], 0, output), True, both)
        assert (problem is None) == (not absent), output
        assert {path for path in both if path in (problem or "")} == absent, (output, problem)


def test_a_failed_run_shows_the_end_of_what_failed_and_not_the_list_of_what_passed() -> None:
    passed = "PASSED tests/a.py::t\n" * 500
    output = "head\n" + "x" * 5000 + "\nFAILED tests/a.py::t - boom\n" + passed + "1 failed\n"
    problem = landing_problem(subprocess.CompletedProcess([], 1, output), True) or ""
    assert len(problem) == 4000 and problem.endswith("boom\n1 failed")
    assert "head" not in problem and "PASSED" not in problem


def test_a_digest_changes_with_a_path_a_reason_or_a_row() -> None:
    base = {"a": "OD1: x", "b": "OD1: y"}
    assert digest(base) == digest(dict(reversed(base.items()))), "the order of rows does not count"
    assert len({digest(base), digest({"a": "OD1: x"}), digest({"a": "OD1: x", "c": "OD1: y"})}) == 3
    assert digest({"a": "OD1: x", "b": "OD1: z"}) != digest(base)


SOUND: Final = {
    "tests/a.py": f"{PREMISE_ID}: RED-SET.md",
    "tests/b.py": f"{PREMISE_ID}: plan step 3",
}
SOUND_BASE: Final = ("tests/a.py", "tests/b.py")
HELD_PLAN: Final[Plan] = {
    **PLAN,
    "j1": {
        "tests": {
            "tests/contracts/test_held.py": {"condition": "OD-W2-4 = A", "sources": ["a source"]},
            "tests/contracts/test_free.py": {"condition": None, "sources": ["a source"]},
            "tests/contracts/test_nosource.py": {"condition": None, "sources": []},
        },
        "src": {
            "src/yakiire/security/models.py": {"condition": "OD-W2-22 = B", "sources": ["a source"]}
        },
        "notRows": {"tests/security/test_a.py": "why", "src/yakiire/security/catalog.py": "why"},
    },
}
HELD_KNOWN: Final = (*KNOWN_TESTS, "tests/contracts/test_held.py", "tests/contracts/test_free.py")


def sound_problems(
    listed: Mapping[str, str],
    *,
    derived: Mapping[str, str] = SOUND,
    base: Collection[str] = SOUND_BASE,
    digest_pin: str | None = None,
) -> list[str]:
    pin = digest(SOUND) if digest_pin is None else digest_pin
    return list_problems(listed, derived, base_paths=base, digest_pin=pin, rows_pin=len(SOUND))


def test_a_list_that_is_what_it_derives_from_and_pins_has_no_problem() -> None:
    assert sound_problems(SOUND) == []


def test_a_row_without_a_source_is_a_problem() -> None:
    listed = {**SOUND, "tests/c.py": f"{PREMISE_ID}: RED-SET.md"}
    problems = sound_problems(listed, base=(*SOUND_BASE, "tests/c.py"))
    assert "listed without a source: tests/c.py" in problems


def test_a_source_without_a_row_is_a_problem() -> None:
    problems = sound_problems({"tests/a.py": SOUND["tests/a.py"]})
    assert "derived and not listed: tests/b.py" in problems


def test_a_flipped_digest_is_a_problem_and_nothing_else_is() -> None:
    real = digest(SOUND)
    flipped = real[:-1] + ("0" if real[-1] != "0" else "1")
    assert flipped != real
    assert sound_problems(SOUND, digest_pin=flipped) == ["the digest is not the pin"]


@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/ci.yml",
        "tests/support/paths.py",
        "tests/fixtures/a.py",
        "tests/contracts/ratio_b.py",
        "tests/contracts/diff_base.py",
        "tests/contracts/need_base.py",
        "tests/contracts/diff_base_repos.py",
        "src/yakiire/core/redact.py",
    ],
)
def test_a_path_that_may_never_be_allowed_is_a_problem(path: str) -> None:
    listed = {**SOUND, path: f"{PREMISE_ID}: x"}
    problems = list_problems(
        listed, listed, base_paths=(*SOUND_BASE, path), digest_pin=digest(listed), rows_pin=3
    )
    assert problems == [f"may never be allowed: {path}"]


def test_a_path_that_is_not_in_the_base_is_a_problem() -> None:
    listed = {**SOUND, "tests/new.py": f"{PREMISE_ID}: x"}
    problems = list_problems(
        listed, listed, base_paths=SOUND_BASE, digest_pin=digest(listed), rows_pin=3
    )
    assert problems == ["not in the base: tests/new.py"]


@pytest.mark.parametrize("reason", ["OD1: an id that is not the owner's", "no id at all", "OD8:x"])
def test_a_reason_without_an_owner_id_is_a_problem(reason: str) -> None:
    listed = {"tests/a.py": reason}
    problems = list_problems(
        listed, listed, base_paths=SOUND_BASE, digest_pin=digest(listed), rows_pin=1
    )
    assert problems == ["reason without an owner id: tests/a.py"]


def test_a_row_that_waits_for_a_held_decision_is_derived_only_once_it_is_granted() -> None:
    free = derive_test_edits(RED_SET_TEXT, HELD_PLAN, HELD_KNOWN)
    assert free["tests/contracts/test_free.py"] == f"{PREMISE_ID}: plan j1 rows"
    assert "tests/contracts/test_held.py" not in free
    granted = derive_test_edits(RED_SET_TEXT, HELD_PLAN, HELD_KNOWN, frozenset({"OD-W2-4 = A"}))
    assert granted["tests/contracts/test_held.py"] == f"{PREMISE_ID}: plan j1 rows"
    other = derive_test_edits(RED_SET_TEXT, HELD_PLAN, HELD_KNOWN, frozenset({"OD-W2-22 = B"}))
    assert "tests/contracts/test_held.py" not in other, (
        "an answer to another decision grants nothing"
    )
    sources = derive_src_edits(HELD_PLAN, SOURCE_FILES, (), INVENTED_LANE_ROOTS)
    assert "src/yakiire/security/models.py" not in sources
    sources = derive_src_edits(
        HELD_PLAN, SOURCE_FILES, (), INVENTED_LANE_ROOTS, frozenset({"OD-W2-22 = B"})
    )
    assert sources["src/yakiire/security/models.py"] == f"{PREMISE_ID}: plan j1 rows"


def test_a_row_of_the_plan_without_a_source_and_a_path_it_says_is_no_row_are_not_derived() -> None:
    derived = derive_test_edits(RED_SET_TEXT, HELD_PLAN, HELD_KNOWN)
    assert "tests/contracts/test_nosource.py" not in derived
    assert "tests/security/test_a.py" not in derived, "named by the red set and refused by the plan"
    sources = derive_src_edits(HELD_PLAN, SOURCE_FILES, (), INVENTED_LANE_ROOTS)
    assert "src/yakiire/security/catalog.py" not in sources


def test_a_row_whose_only_sources_are_blank_text_is_no_row() -> None:
    blank_plan: Plan = {
        **HELD_PLAN,
        "j1": {
            "tests": {
                "tests/contracts/test_free.py": {"condition": None, "sources": ["", "  "]},
                "tests/contracts/test_held.py": {"condition": None, "sources": ["", "a source"]},
            }
        },
    }
    derived = derive_test_edits(RED_SET_TEXT, blank_plan, HELD_KNOWN)
    assert "tests/contracts/test_free.py" not in derived
    assert "tests/contracts/test_held.py" in derived


def test_a_lane_is_known_by_the_first_word_of_its_key() -> None:
    assert lane_id({"key": "W2-INT integration and docs queue (coordinator lane)"}) == "W2-INT"
    assert lane_id({"key": "S12P2-security-state"}) == "S12P2-security-state"


# --- the lists ------------------------------------------------------------------------------------


@pytest.fixture(params=["TEST_EDITS", "SRC_EDITS"])
def named_list(request: pytest.FixtureRequest) -> tuple[str, Mapping[str, str]]:
    return request.param, {"TEST_EDITS": TEST_EDITS, "SRC_EDITS": SRC_EDITS}[request.param]


def test_a_list_is_a_read_only_mapping(named_list: tuple[str, Mapping[str, str]]) -> None:
    _name, listed = named_list
    assert isinstance(listed, MappingProxyType)
    assert not isinstance(listed, dict)
    writable = cast(MutableMapping[str, str], listed)
    with pytest.raises(TypeError):
        writable["tests/contracts/test_new.py"] = "OD1: x"
    with pytest.raises(TypeError):
        del writable[next(iter(listed))]
    assert not hasattr(listed, "update")
    assert all(isinstance(path, str) and isinstance(reason, str) for path, reason in listed.items())


def test_every_reason_begins_with_a_decision_id(named_list: tuple[str, Mapping[str, str]]) -> None:
    name, listed = named_list
    assert listed, f"{name} is empty"
    bad = [path for path, reason in listed.items() if DECISION_ID.search(reason) is None]
    assert bad == [], f"{name}: a reason that does not begin with `OD<number>: `"


def test_the_decision_id_pattern_wants_a_number_a_colon_and_a_word() -> None:
    assert DECISION_ID.search("OD1: x")
    assert DECISION_ID.search("OD7: the judge change")
    assert not DECISION_ID.search("OD: x")
    assert not DECISION_ID.search("OD1 x")
    assert not DECISION_ID.search("OD1: ")
    assert not DECISION_ID.search("the OD1: x")


def test_the_test_edits_use_the_judge_id_for_the_judge_files_and_the_premise_id_for_the_rest() -> (
    None
):
    judge = {path for path, reason in TEST_EDITS.items() if reason.startswith(f"{JUDGE_ID}: ")}
    assert judge == set(JUDGE_FILES)
    assert len(JUDGE_FILES) == len(set(JUDGE_FILES)) == 5
    assert {TEST_EDITS[path] for path in judge} == {JUDGE_REASON}
    premise = f"{PREMISE_ID}: "
    assert all(
        reason.startswith(premise) for path, reason in TEST_EDITS.items() if path not in judge
    )
    assert all(reason.startswith(premise) for reason in SRC_EDITS.values())
    assert OWNER_IDS == (PREMISE_ID, JUDGE_ID) and len(set(OWNER_IDS)) == 2
    assert all(DECISION_ID.search(f"{owner_id}: x") for owner_id in OWNER_IDS)


def test_a_path_is_a_clean_repository_relative_python_file_of_the_right_folder() -> None:
    for listed, folder in ((APPROVED_TEST_EDITS, "tests/"), (SRC_EDITS, "src/yakiire/")):
        for path in listed:
            assert path.startswith(folder), path
            assert path.endswith(".py"), path
            assert PurePosixPath(path).as_posix() == path, path
            assert ".." not in PurePosixPath(path).parts, path
            assert "\\" not in path and "//" not in path, path


def test_the_two_lists_share_no_path_and_the_source_list_adds_nothing_a2_allows() -> None:
    assert set(TEST_EDITS).isdisjoint(SRC_EDITS)
    assert set(LATE_TEST_EDITS).isdisjoint(TEST_EDITS), "the derivation must not see a late row"
    assert set(SRC_EDITS).isdisjoint(A2_ALLOWED_VS_MAIN)


def test_no_list_names_a_workflow_a_fixture_a_support_module_or_a_helper_of_the_judge() -> None:
    for path in (*APPROVED_TEST_EDITS, *SRC_EDITS):
        assert not path.startswith(NEVER_ALLOWED_PREFIXES), path
        assert path not in NEVER_ALLOWED_FILES, path
        assert not path.startswith(PROTECTED), path


def test_what_may_never_be_allowed_is_what_the_owner_named_and_it_exists() -> None:
    prefixes, files = NEVER_ALLOWED_PREFIXES, NEVER_ALLOWED_FILES
    assert prefixes == (".github/", "tests/support/", "tests/fixtures/")
    assert files == {
        "tests/contracts/ratio_b.py",
        "tests/contracts/diff_base.py",
        "tests/contracts/need_base.py",
        "tests/contracts/diff_base_repos.py",
    }
    missing = [name for name in files if not (REPO_ROOT / name).is_file()]
    assert missing == [], "a name that is no file would allow nothing and hide a typo"
    assert all((REPO_ROOT / prefix).is_dir() for prefix in prefixes)


def test_the_lists_are_the_ones_the_owner_approved() -> None:
    assert (len(TEST_EDITS), len(SRC_EDITS)) == (TEST_EDITS_ROWS, SRC_EDITS_ROWS)
    assert len(LOAD_FLAKES) == LOAD_FLAKES_ROWS
    assert set(LOAD_FLAKES).isdisjoint(TEST_EDITS), "a flake is re-run on a quiet machine"
    assert digest(TEST_EDITS) == TEST_EDITS_DIGEST
    assert digest(SRC_EDITS) == SRC_EDITS_DIGEST


def test_every_listed_path_exists_in_the_diff_base() -> None:
    base = need_main_base(REPO_ROOT)
    missing = sorted(set(APPROVED_TEST_EDITS).union(SRC_EDITS) - tracked_paths(REPO_ROOT, base.sha))
    assert missing == [], f"not in {base.label}: a list cannot allow a file that is new"


def need_commit(repo: Path, commit: str) -> str:
    """`commit` when `repo` has it; else a skip or a failure, as `commit_gap` says."""
    gap = commit_gap(repo, commit)
    if gap is None:
        return commit
    if gap.may_skip:
        pytest.skip(gap.reason)
    pytest.fail(gap.reason, pytrace=False)


@pytest.fixture
def wave_a() -> str:
    return need_commit(REPO_ROOT, WAVE_A_COMMIT)


@pytest.fixture
def derivation_base() -> str:
    return need_commit(REPO_ROOT, DERIVATION_BASE_COMMIT)


@pytest.fixture
def planning() -> tuple[str, Plan]:
    found = planning_files(REPO_ROOT)
    if found is None:
        pytest.skip(
            f"{NO_PLANNING} and PLAN-W2.json above {REPO_ROOT}: the derivation is not re-run"
        )
    red_set, plan = found
    return red_set.read_text(encoding="utf-8"), json.loads(plan.read_text(encoding="utf-8"))


def test_the_red_set_names_the_same_tests_in_its_table_and_in_its_blocks(
    planning: tuple[str, Plan],
) -> None:
    region = red_set_region(planning[0])
    assert set(BY_FILE_ROW.findall(region)) == set(BLOCK_HEADING.findall(region))
    assert len(set(BY_FILE_ROW.findall(region))) > 1


def derived_lists(
    planning: tuple[str, Plan], base: str, granted: frozenset[str] = GRANTED_CONDITIONS
) -> tuple[dict[str, str], dict[str, str]]:
    """(TEST_EDITS, SRC_EDITS) as RED-SET.md, the plan and the files of `base` derive them."""
    paths = tracked_paths(REPO_ROOT, base)
    tests = derive_test_edits(
        planning[0], planning[1], [p for p in paths if p.startswith("tests/")], granted
    )
    sources = derive_src_edits(
        planning[1],
        [p for p in paths if p.startswith("src/")],
        A2_ALLOWED_VS_MAIN,
        LANE_ROOTS,
        granted,
    )
    return tests, sources


def test_the_planning_folder_holds_the_j1_key_of_the_plan(planning: tuple[str, Plan]) -> None:
    j1 = planning[1].get("j1", {})
    assert j1.get("tests") and j1.get("src"), (
        "PLAN-W2.json has no `j1` rows: merge the key `j1` of J1-PLAN-KEYS.json into it first; "
        "without it every row that only that key names is listed without a source"
    )


def test_the_test_edits_are_what_the_red_set_and_the_plan_derive(
    planning: tuple[str, Plan], derivation_base: str
) -> None:
    derived, _sources = derived_lists(planning, derivation_base)
    assert derivation_gaps(TEST_EDITS, derived) == []


def test_the_source_edits_are_what_the_plan_derives(
    planning: tuple[str, Plan], derivation_base: str
) -> None:
    _tests, derived = derived_lists(planning, derivation_base)
    assert derivation_gaps(SRC_EDITS, derived) == []


def test_the_pins_are_what_the_derivation_computes(
    planning: tuple[str, Plan], derivation_base: str
) -> None:
    tests, sources = derived_lists(planning, derivation_base)
    assert (len(tests), digest(tests)) == (TEST_EDITS_ROWS, TEST_EDITS_DIGEST)
    assert (len(sources), digest(sources)) == (SRC_EDITS_ROWS, SRC_EDITS_DIGEST)


def test_the_real_lists_have_no_problem(planning: tuple[str, Plan], derivation_base: str) -> None:
    tests, sources = derived_lists(planning, derivation_base)
    base_paths = tracked_paths(REPO_ROOT, need_main_base(REPO_ROOT).sha)
    for listed, derived, pin, rows in (
        (TEST_EDITS, tests, TEST_EDITS_DIGEST, TEST_EDITS_ROWS),
        (SRC_EDITS, sources, SRC_EDITS_DIGEST, SRC_EDITS_ROWS),
    ):
        assert (
            list_problems(listed, derived, base_paths=base_paths, digest_pin=pin, rows_pin=rows)
            == []
        )


def test_the_pinned_commit_is_wave_a_and_it_precedes_wave_b1(wave_a: str) -> None:
    assert FULL_COMMIT_ID.fullmatch(wave_a)
    git(REPO_ROOT, "merge-base", "--is-ancestor", wave_a, "HEAD")  # a failure: not behind HEAD
    assert not [p for p in WAVE_B1_FILES if exists_at(REPO_ROOT, wave_a, p)], "wave B1 adds them"
    paths = (*LATE_TEST_EDITS, *LOAD_FLAKES)
    missing = sorted(p for p in paths if not exists_at(REPO_ROOT, wave_a, p))
    assert missing == [], f"not in {wave_a}: a list cannot allow a file that is new"


def test_the_derivation_base_is_the_b1_merge_and_every_listed_path_is_in_it(
    derivation_base: str,
) -> None:
    assert FULL_COMMIT_ID.fullmatch(derivation_base)
    git(REPO_ROOT, "merge-base", "--is-ancestor", derivation_base, "HEAD")
    git(REPO_ROOT, "merge-base", "--is-ancestor", WAVE_A_COMMIT, derivation_base)
    assert all(exists_at(REPO_ROOT, derivation_base, p) for p in WAVE_B1_FILES), "B1 is in it"
    paths = (*APPROVED_TEST_EDITS, *SRC_EDITS, *LOAD_FLAKES)
    missing = sorted(p for p in paths if not exists_at(REPO_ROOT, derivation_base, p))
    assert missing == [], f"not in {derivation_base}: a list cannot allow a file that is new"


@pytest.mark.usefixtures("wave_a")
def test_a_checkout_where_the_branch_has_landed_passes_the_guards_and_the_derivation(
    request: pytest.FixtureRequest, tmp_path: Path
) -> None:
    # JUDGE-3. The run leaves this test out twice (--deselect, -k), or it would start itself.
    found = planning_files(REPO_ROOT)
    if found is not None:
        (tmp_path / PLANNING_FOLDER).symlink_to(found[0].parents[1], target_is_directory=True)
    clone = landed_clone(REPO_ROOT, tmp_path)
    readers = (
        Path(__file__).name,
        "test_judge_j3_late_rows.py",
        "test_judge_hardening_rows.py",
        "test_judge_segment2_rows.py",
    )
    assert set(LANDED_TESTS) == {*JUDGE_FILES[:2], *(f"tests/contracts/{name}" for name in readers)}
    command = [sys.executable, "-m", "pytest", *LANDED_TESTS, "--deselect", request.node.nodeid]
    command += ["-k", f"not {request.node.name}", "-rsp", "-p", "no:cacheprovider"]
    done = subprocess.run(command, cwd=clone, capture_output=True, text=True, timeout=RUN_TIMEOUT_S)
    problem = landing_problem(done, found is not None, LANDED_TESTS)
    assert problem is None, problem

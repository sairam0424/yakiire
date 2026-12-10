"""The edits of existing files that the owner approved for wave B1, and where each one comes from.

`tests/contracts/owner_approved_edits.py` holds two read-only lists (decisions OD1 and OD7; its
docstring records the owner's approval). The diff guards (IC-20 and A2 to A4) accept a modified
file only when it is on one of them. What is pinned here:

- the lists are read-only mappings from a repository path to a reason that begins with a decision
  id; they name no workflow, no fixture, no support module and none of the helpers of the judge
  (`ratio_b.py`, `diff_base.py`, `need_base.py`, `diff_base_repos.py`), no protected source file,
  and nothing the A2 list already allows; the three judge files are the only rows of OD7;
- every listed path exists in the diff base, so a list cannot be used to allow a new file;
- the lists are the ones the owner approved: the digest of each is pinned, so a path added, dropped
  or re-worded by hand is a red test everywhere, also where the planning folder is not at hand;
- the lists are DERIVED, and the derivation is re-run here from the planning folder (a
  `scratch-pad/` above the repository holds `yakiire-wave-b1/RED-SET.md` and
  `yakiire-wave-b/PLAN-B1.json`; the test is skipped, with the reason printed, where it does not).
  TEST_EDITS is the union of: every test file in the `By file` table of RED-SET.md, in the heading
  of one of its per-test blocks (sections 1 and 2; the notes of sections 3 to 5 do not count), or
  named bare or in braces in the `why:` line of such a block and found exactly once among the
  tests of the diff base; the leading path of each entry of `existingTestsAffected` of each step
  of the plan; and the three judge files (OD7). SRC_EDITS is every existing source file that the
  owned paths of the lanes X-scanner and C-config-doctor name, apart from a clause that says
  `only if` and from the paths the A2 list already allows (`src/yakiire/cli.py`). A path added to
  a list by hand, without a source, fails;
- the derivation itself is run on small invented inputs, so that a rule of it that is loosened
  (a note taken for a row, a name that fits two files taken for one) fails here too.
"""

import hashlib
import json
import re
from collections.abc import Iterable, Iterator, Mapping, MutableMapping
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Final, cast

import pytest

from tests.contracts.guards_b import A2_ALLOWED_VS_MAIN, PROTECTED, commit_all, git, init_repo
from tests.contracts.need_base import need_main_base
from tests.contracts.owner_approved_edits import (
    DECISION_ID,
    NEVER_ALLOWED_FILES,
    NEVER_ALLOWED_PREFIXES,
    SRC_EDITS,
    TEST_EDITS,
)
from tests.support.paths import REPO_ROOT

type Plan = Mapping[str, Any]

JUDGE_FILES: Final = (
    "tests/contracts/test_ic_20_judge_not_weakened.py",
    "tests/contracts/test_static_guards.py",
    "tests/contracts/guards_b.py",
)
JUDGE_REASON: Final = "OD7: the judge change approved by the owner"
LANE_ROOTS: Final = {"X-scanner": "src/yakiire/security/", "C-config-doctor": "src/yakiire/"}
PLANNING_FOLDER: Final = "scratch-pad"
SECTION_START: Final = "\n## 1."
SECTION_END: Final = "\n## 3."
ONLY_IF: Final = "only if"

BY_FILE_ROW: Final = re.compile(r"^\|\s*\d+\s*\|\s*(tests/[\w/]+\.py)\s*\|\s*$", re.MULTILINE)
BLOCK_HEADING: Final = re.compile(r"^###\s+`(tests/[\w/]+\.py)::", re.MULTILINE)
WHY_LINE: Final = re.compile(r"^- why:.*$", re.MULTILINE)
BARE_TEST_NAME: Final = re.compile(r"(?<![\w/])test_\w*(?:\{[\w,]+\}\w*)?\.py")
LEADING_TEST_PATH: Final = re.compile(r"tests/[\w/]+\.py")
SOURCE_WORD: Final = re.compile(r"[\w/]*\{[\w.,]+\}[\w.]*|[\w/]+\.py")
BRACES: Final = re.compile(r"([\w/]*)\{([\w.,]+)\}([\w.]*)")

# The digests of the lists as the owner approved them (sha256 of `path TAB reason NEWLINE` for each
# row, in path order) and how many rows each has.
TEST_EDITS_DIGEST: Final = "89c3788fb3fb5c372a57af70e5b1b7978f9d071c517fdf080f15770ab6d457db"
SRC_EDITS_DIGEST: Final = "0c01d3ea02e270380de63036a781c2f7d9cc183e8d9eab0d7aeaef14284eabea"
TEST_EDITS_ROWS: Final = 36
SRC_EDITS_ROWS: Final = 8


def digest(listed: Mapping[str, str]) -> str:
    rows = "".join(f"{path}\t{reason}\n" for path, reason in sorted(listed.items()))
    return hashlib.sha256(rows.encode("utf-8")).hexdigest()


# --- the derivation --------------------------------------------------------------------------


def planning_files(start: Path) -> tuple[Path, Path] | None:
    """RED-SET.md and PLAN-B1.json of the first `scratch-pad/` above `start` that has both."""
    for folder in start.parents:
        planning = folder / PLANNING_FOLDER
        red_set = planning / "yakiire-wave-b1" / "RED-SET.md"
        plan = planning / "yakiire-wave-b" / "PLAN-B1.json"
        if red_set.is_file() and plan.is_file():
            return red_set, plan
    return None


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


def red_set_tests(text: str, known: Iterable[str]) -> frozenset[str]:
    region = red_set_region(text)
    rows = frozenset(BY_FILE_ROW.findall(region)) | frozenset(BLOCK_HEADING.findall(region))
    return rows | named_in_why_lines(region, known)


def plan_steps(plan: Plan) -> dict[str, frozenset[int]]:
    """For each leading path of an `existingTestsAffected` entry, the steps that name it."""
    steps: dict[str, set[int]] = {}
    for step in plan["steps"]:
        for entry in step.get("existingTestsAffected", ()):
            match = LEADING_TEST_PATH.match(entry)
            if match is not None:
                steps.setdefault(match.group(), set()).add(step["n"])
    return {path: frozenset(numbers) for path, numbers in steps.items()}


def reason_of_test_edit(in_red_set: bool, steps: frozenset[int]) -> str:
    parts = ["RED-SET.md"] if in_red_set else []
    if steps:
        word = "step" if len(steps) == 1 else "steps"
        parts.append(f"plan {word} {', '.join(str(number) for number in sorted(steps))}")
    return "OD1: " + "; ".join(parts)


def derive_test_edits(red_set: str, plan: Plan, known_tests: Iterable[str]) -> dict[str, str]:
    in_red_set = red_set_tests(red_set, known_tests)
    steps = plan_steps(plan)
    derived = {
        path: reason_of_test_edit(path in in_red_set, steps.get(path, frozenset()))
        for path in sorted(in_red_set | steps.keys())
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


def derive_src_edits(plan: Plan, files: Iterable[str], allowed: Iterable[str]) -> dict[str, str]:
    known, skip = tuple(files), frozenset(allowed)
    derived: dict[str, str] = {}
    for lane in plan["lanes"]:
        root = LANE_ROOTS.get(lane["key"])
        if root is None:
            continue
        reason = f"OD1: edited by lane {lane['key']} (plan ownedPaths)"
        for token in lane_tokens(lane):
            path = resolve_source(token, root, known)
            if path is not None and path not in skip:
                derived.setdefault(path, reason)
    return dict(sorted(derived.items()))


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


def tracked_paths(repo: Path, rev: str) -> frozenset[str]:
    """Every path of the tree of `rev`."""
    out = git(repo, "ls-tree", "-r", "--name-only", "-z", rev)
    return frozenset(path for path in out.split("\0") if path)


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
    assert reason_of_test_edit(True, frozenset()) == "OD1: RED-SET.md"
    assert reason_of_test_edit(False, frozenset({15})) == "OD1: plan step 15"
    assert reason_of_test_edit(True, frozenset({17, 12})) == "OD1: RED-SET.md; plan steps 12, 17"
    assert reason_of_test_edit(False, frozenset({9, 10})) == "OD1: plan steps 9, 10"


def test_the_test_edits_are_the_union_of_the_red_set_the_plan_and_the_judge_files() -> None:
    derived = derive_test_edits(RED_SET_TEXT, PLAN, KNOWN_TESTS)
    assert derived["tests/security/test_a.py"] == "OD1: RED-SET.md; plan steps 14, 15"
    assert derived["tests/contracts/test_b.py"] == "OD1: RED-SET.md"
    assert derived["tests/contracts/test_docs_claims.py"] == "OD1: plan step 12"
    assert derived["tests/contracts/test_ledger_one.py"] == "OD1: RED-SET.md"
    assert {path: derived[path] for path in JUDGE_FILES} == dict.fromkeys(JUDGE_FILES, JUDGE_REASON)
    assert len(derived) == 6 + 2 + len(JUDGE_FILES)


def test_the_source_edits_are_the_existing_files_the_lanes_own_apart_from_the_a2_paths() -> None:
    derived = derive_src_edits(PLAN, SOURCE_FILES, ["src/yakiire/cli.py"])
    reason = "OD1: edited by lane X-scanner (plan ownedPaths)"
    assert derived == {
        "src/yakiire/security/catalog.py": reason,
        "src/yakiire/security/filescan.py": reason,
        "src/yakiire/security/rules/code.py": reason,
        "src/yakiire/security/rules/lines.py": reason,
        "src/yakiire/security/rules/patterns.py": reason,
    }


def test_a_source_file_of_another_lane_or_of_a_clause_that_says_only_if_is_not_taken() -> None:
    derived = derive_src_edits(PLAN, SOURCE_FILES, ())
    assert "src/yakiire/security/text.py" not in derived, "lane I owns no edit"
    assert "src/yakiire/security/models.py" not in derived, "a clause that says only if"
    assert "src/yakiire/core/lint/catalog.py" not in derived, "outside the root of lane X"
    assert (
        derived["src/yakiire/cli.py"] == "OD1: edited by lane C-config-doctor (plan ownedPaths)"
    ), "a file that two lanes name keeps the reason of the first"
    assert "src/yakiire/security/data.txt" not in derived, "only python files are edits"


def test_a_new_file_that_a_lane_owns_is_not_an_edit() -> None:
    derived = derive_src_edits(PLAN, SOURCE_FILES, ())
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
    (empty / "yakiire-wave-b1").mkdir(parents=True)
    (empty / "yakiire-wave-b1" / "RED-SET.md").write_text("x", encoding="utf-8")
    assert planning_files(deep) is None, "a folder with only one of the two files is passed over"
    (tmp_path / PLANNING_FOLDER / "yakiire-wave-b1").mkdir(parents=True)
    (tmp_path / PLANNING_FOLDER / "yakiire-wave-b").mkdir()
    red_set = tmp_path / PLANNING_FOLDER / "yakiire-wave-b1" / "RED-SET.md"
    plan = tmp_path / PLANNING_FOLDER / "yakiire-wave-b" / "PLAN-B1.json"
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


def test_a_digest_changes_with_a_path_a_reason_or_a_row() -> None:
    base = {"a": "OD1: x", "b": "OD1: y"}
    assert digest(base) == digest(dict(reversed(base.items()))), "the order of rows does not count"
    assert len({digest(base), digest({"a": "OD1: x"}), digest({"a": "OD1: x", "c": "OD1: y"})}) == 3
    assert digest({"a": "OD1: x", "b": "OD1: z"}) != digest(base)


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


def test_the_test_edits_use_od1_for_premise_edits_and_od7_for_the_three_judge_files() -> None:
    od7 = {path for path, reason in TEST_EDITS.items() if reason.startswith("OD7: ")}
    assert od7 == set(JUDGE_FILES)
    assert {TEST_EDITS[path] for path in od7} == {JUDGE_REASON}
    assert all(reason.startswith("OD1: ") for path, reason in TEST_EDITS.items() if path not in od7)
    assert all(reason.startswith("OD1: ") for reason in SRC_EDITS.values())


def test_a_path_is_a_clean_repository_relative_python_file_of_the_right_folder() -> None:
    for listed, folder in ((TEST_EDITS, "tests/"), (SRC_EDITS, "src/yakiire/")):
        for path in listed:
            assert path.startswith(folder), path
            assert path.endswith(".py"), path
            assert PurePosixPath(path).as_posix() == path, path
            assert ".." not in PurePosixPath(path).parts, path
            assert "\\" not in path and "//" not in path, path


def test_the_two_lists_share_no_path_and_the_source_list_adds_nothing_a2_allows() -> None:
    assert set(TEST_EDITS).isdisjoint(SRC_EDITS)
    assert set(SRC_EDITS).isdisjoint(A2_ALLOWED_VS_MAIN)


def test_no_list_names_a_workflow_a_fixture_a_support_module_or_a_helper_of_the_judge() -> None:
    for path in (*TEST_EDITS, *SRC_EDITS):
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
    assert digest(TEST_EDITS) == TEST_EDITS_DIGEST
    assert digest(SRC_EDITS) == SRC_EDITS_DIGEST


def test_every_listed_path_exists_in_the_diff_base() -> None:
    base = need_main_base(REPO_ROOT)
    missing = sorted((set(TEST_EDITS) | set(SRC_EDITS)) - tracked_paths(REPO_ROOT, base.sha))
    assert missing == [], f"not in {base.label}: a list cannot allow a file that is new"


@pytest.fixture
def planning() -> tuple[str, Plan]:
    found = planning_files(REPO_ROOT)
    if found is None:
        pytest.skip(
            f"no {PLANNING_FOLDER}/ with yakiire-wave-b1/RED-SET.md and "
            f"yakiire-wave-b/PLAN-B1.json above {REPO_ROOT}: the derivation is not re-run"
        )
    red_set, plan = found
    return red_set.read_text(encoding="utf-8"), json.loads(plan.read_text(encoding="utf-8"))


def test_the_red_set_names_the_same_tests_in_its_table_and_in_its_blocks(
    planning: tuple[str, Plan],
) -> None:
    region = red_set_region(planning[0])
    assert set(BY_FILE_ROW.findall(region)) == set(BLOCK_HEADING.findall(region))
    assert len(set(BY_FILE_ROW.findall(region))) > 1


def test_the_test_edits_are_what_the_red_set_and_the_plan_derive(
    planning: tuple[str, Plan],
) -> None:
    base = need_main_base(REPO_ROOT)
    known = tuple(path for path in tracked_paths(REPO_ROOT, base.sha) if path.startswith("tests/"))
    derived = derive_test_edits(planning[0], planning[1], known)
    assert derivation_gaps(TEST_EDITS, derived) == []


def test_the_source_edits_are_what_the_plan_derives(planning: tuple[str, Plan]) -> None:
    base = need_main_base(REPO_ROOT)
    known = tuple(path for path in tracked_paths(REPO_ROOT, base.sha) if path.startswith("src/"))
    derived = derive_src_edits(planning[1], known, A2_ALLOWED_VS_MAIN)
    assert derivation_gaps(SRC_EDITS, derived) == []

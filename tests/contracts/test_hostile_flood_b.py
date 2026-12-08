"""HT-25 floods both findings caps, and the matrix says which one ended each run (A-2, IC-27).

Contract text (plan, hostile matrix of the L3 tests, and section D of the L3 behaviours):

    "HT-25 1 MiB of 100,000 matching lines (findings cap)"

    "IC-27 Findings cap 10,000."

Reading. The tree holds two floods of 100,000 matching lines each: `input()` lines, which the
linter reports one finding a line (SK-SCRIPT-001), and `$API_TOKEN` lines of about 1 MiB in all,
which the scanner reports one finding a line (SCAN-ENV-002). Each flood is ten times the cap of
10,000, so the cap is what ends the run: the lint check ends with coverage `partial`, and the scan
is incomplete for the reason `findings_cap` and for no other. A case that only asked for "an
incomplete scan, exit 1 or 3" stayed green when the cap was gone, because a script of 800,000
bytes, over the 256 KiB the scan builds a syntax tree for, made the scan incomplete
(`ast_too_large`) all the same. So the tree keeps every file clear of every other limit (no script
reaches the size of the syntax tree, no flood file reaches the limit one scan rule has in one file)
and the case names the reason: nothing else can satisfy it.
"""

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from tests.contracts.hostile_checks_b import Arena, Expect, TimedRun, judge
from tests.contracts.hostile_trees_b import case_by_id
from tests.support.adversarial import CliResult
from yakiire.core.skillfmt.constants import MAX_FINDINGS_PER_SKILL
from yakiire.security.models import DEFAULT_MAX_AST_BYTES, MAX_FINDINGS

FLOOD_LINES: Final = 100_000
MIB: Final = 1024 * 1024
LINT_LINE: Final = "input()"
SCAN_LINE: Final = "$API_TOKEN"
CAP_ONLY: Final = ("findings_cap",)

# --- the judge asks for the reason and the coverage ----------------------------------------------


def run_of(code: int, stdout: str) -> TimedRun:
    return TimedRun(args=("x",), result=CliResult(code, stdout, ""), seconds=0.0)


def scan_report(reasons: Sequence[str] | None, *, complete: bool = False) -> str:
    completeness: dict[str, object] = {"is_complete": complete}
    if reasons is not None:
        completeness["reasons"] = list(reasons)
    return json.dumps(
        {
            "analysis_completeness": completeness,
            "risk_assessment": {"recommendation": "SAFE"},
            "issues": [],
            "target": {"folder_hash": None, "hash_refusal": "findings_cap"},
        }
    )


def lint_report(coverage: str) -> str:
    finding = {"rule_id": "SK-SCRIPT-001", "data": {}}
    return json.dumps({"coverage": coverage, "skills": [{"findings": [finding]}]})


def test_a_scan_that_must_be_cut_by_the_cap_has_that_reason_and_no_other() -> None:
    expect = Expect(scan_reasons=CAP_ONLY)
    assert judge("scan-json", run_of(3, scan_report(["findings_cap"])), expect) == []
    for reasons in (["ast_too_large"], [], ["findings_cap", "ast_too_large"], ["time_budget"]):
        problems = judge("scan-json", run_of(3, scan_report(reasons)), expect)
        assert problems != [], reasons
        assert "findings_cap" in " ".join(problems), reasons


def test_the_reasons_come_in_the_order_the_report_gives_them() -> None:
    expect = Expect(scan_reasons=("findings_cap", "time_budget"))
    inorder = scan_report(["findings_cap", "time_budget"])
    assert judge("scan-json", run_of(3, inorder), expect) == []
    reversed_ = scan_report(["time_budget", "findings_cap"])
    assert judge("scan-json", run_of(3, reversed_), expect) != []


def test_a_report_with_no_reasons_at_all_is_not_the_cap() -> None:
    expect = Expect(scan_reasons=CAP_ONLY)
    assert judge("scan-json", run_of(3, scan_report(None)), expect) != []


def test_a_case_that_asks_for_no_reasons_at_all_gets_a_scan_that_names_none() -> None:
    expect = Expect(scan_reasons=())
    assert judge("scan-json", run_of(0, scan_report([], complete=True)), expect) == []
    assert judge("scan-json", run_of(3, scan_report(["findings_cap"])), expect) != []


def test_a_case_that_asks_for_no_reason_accepts_any() -> None:
    reasons = scan_report(["ast_too_large", "time_budget"])
    assert judge("scan-json", run_of(3, reasons), Expect()) == []


def test_the_reasons_are_asked_of_the_json_scan_and_of_no_other_command() -> None:
    expect = Expect(scan_reasons=CAP_ONLY)
    assert judge("scan-text", run_of(3, "findings were cut"), expect) == []
    assert judge("lint-json", run_of(3, lint_report("partial")), expect) == []


def test_a_scan_that_prints_no_report_cannot_meet_a_wanted_reason() -> None:
    expect = Expect(scan_reasons=CAP_ONLY)
    problems = judge("scan-json", run_of(2, ""), expect)
    assert problems == ["no report to hold the wanted rules"]


def test_a_case_that_asks_for_no_reasons_at_all_cannot_do_without_a_report() -> None:
    problems = judge("scan-json", run_of(2, ""), Expect(scan_reasons=()))
    assert problems == ["no report to hold the wanted rules"]


def test_a_lint_run_that_must_be_cut_by_the_cap_has_the_coverage_partial() -> None:
    expect = Expect(lint_exits=frozenset({1, 3}), lint_coverage="partial")
    assert judge("lint-json", run_of(3, lint_report("partial")), expect) == []
    for coverage in ("complete", "", "skipped"):
        problems = judge("lint-json", run_of(1, lint_report(coverage)), expect)
        assert problems != [], coverage
        assert "partial" in " ".join(problems), coverage


def test_a_lint_run_with_no_coverage_in_the_report_is_not_partial() -> None:
    expect = Expect(lint_exits=frozenset({1, 3}), lint_coverage="partial")
    bare = json.dumps({"skills": [{"findings": []}]})
    assert judge("lint-json", run_of(3, bare), expect) != []


def test_a_lint_run_that_prints_no_report_cannot_meet_a_wanted_coverage() -> None:
    problems = judge("lint-json", run_of(2, ""), Expect(lint_coverage="partial"))
    assert problems == ["no report to hold the wanted rules"]


def test_a_case_that_asks_for_no_coverage_accepts_any() -> None:
    assert judge("lint-json", run_of(1, lint_report("partial")), Expect()) == []
    assert judge("lint-json", run_of(1, lint_report("complete")), Expect()) == []


# --- the tree is the flood of the plan, and nothing else ends the run -----------------------------


def build_flood(tmp_path: Path) -> Path:
    arena = Arena.create(tmp_path)
    built = case_by_id("HT-25").build(arena)
    assert built.skip_reason is None
    return built.root


def lines_of(files: Sequence[Path]) -> list[str]:
    return [line for file in files for line in file.read_text(encoding="utf-8").splitlines()]


def test_ht_25_the_lint_flood_is_100000_input_lines_in_scripts(tmp_path: Path) -> None:
    scripts = sorted(build_flood(tmp_path).glob("scripts/*.py"))
    assert scripts
    lines = lines_of(scripts)
    assert set(lines) == {LINT_LINE}
    assert len(lines) == FLOOD_LINES == 10 * MAX_FINDINGS_PER_SKILL


def test_ht_25_the_scan_flood_is_100000_matching_lines_of_one_mebibyte_or_more(
    tmp_path: Path,
) -> None:
    floods = sorted((build_flood(tmp_path) / "references").glob("*.md"))
    assert floods
    lines = lines_of(floods)
    assert set(lines) == {SCAN_LINE}
    assert len(lines) == FLOOD_LINES == 10 * MAX_FINDINGS
    total = sum(flood.stat().st_size for flood in floods)
    assert MIB <= total < 2 * MIB


def test_ht_25_no_script_is_large_enough_to_end_the_scan_in_ast_too_large(tmp_path: Path) -> None:
    scripts = sorted(build_flood(tmp_path).glob("scripts/*.py"))
    assert scripts
    for script in scripts:
        assert script.stat().st_size < DEFAULT_MAX_AST_BYTES, script.name


def test_ht_25_no_flood_file_has_as_many_lines_as_one_rule_may_find_in_one_file(
    tmp_path: Path,
) -> None:
    floods = sorted((build_flood(tmp_path) / "references").glob("*.md"))
    assert len(floods) > 1
    for flood in floods:
        assert len(flood.read_text(encoding="utf-8").splitlines()) < MAX_FINDINGS, flood.name


def test_ht_25_has_no_file_that_is_not_part_of_a_flood_or_the_skill(tmp_path: Path) -> None:
    root = build_flood(tmp_path)
    names = {path.relative_to(root).parts[0] for path in root.rglob("*") if path.is_file()}
    assert names == {"SKILL.md", "scripts", "references"}


def test_ht_25_expects_the_cap_on_both_commands_and_nothing_else_to_end_the_run() -> None:
    expect = case_by_id("HT-25").expect
    assert expect.scan_reasons == CAP_ONLY
    assert expect.lint_coverage == "partial"
    assert expect.incomplete_scan
    assert expect.lint_exits == frozenset({1, 3})
    assert expect.scan_exits == frozenset({1, 3})

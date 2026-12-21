"""Step 10, unit N1b: the verdict of an outside scanner joins a result, and the exit is lifted
(contract section 4, `yakiire.security.external`).

A given verdict (`ok`) puts `external.skillspector` on a result and raises the recommendation to the
worse of the two scanners; it never lowers it, keeps our score, severity and findings, and derives
`scan_status` again, so an incomplete scan stays `fail`. A refused verdict (`error`) sets only the
reason token. For a plugin only the whole-tree result gets the verdict (one run on the plugin
root), the skills are the very same values, and the band of the plugin is the worst of all of them.
`lift_exit` is checked against the exit table `exit_policy` and `core.exitcodes` hold, not against
a table written a second time here. The module is pure: no regular expression, no file, no process.
"""

import ast
import json
import subprocess
import sys
from collections.abc import MutableMapping
from dataclasses import replace
from types import MappingProxyType
from typing import Final, cast

import pytest

from tests.security.score_helpers import scored
from tests.support.paths import SRC
from yakiire.core.exitcodes import ExitCode, group_exit_code
from yakiire.security.exit_policy import FailOn, PathOutcome, path_exit_code
from yakiire.security.extension import ExternalIssue, ExternalVerdict
from yakiire.security.external import (
    external_error_token,
    lift_exit,
    verdict_to_dict,
    with_external,
    with_external_plugin,
)
from yakiire.security.models import (
    Band,
    Completeness,
    Features,
    Finding,
    PluginScanResult,
    Recommendation,
    RiskAssessment,
    ScanResult,
    ScanStatus,
    Severity,
    Target,
)
from yakiire.security.plugin import combine

MODULE_PATH: Final = SRC / "yakiire" / "security" / "external.py"
MODULE: Final = "yakiire.security.external"
SAFE: Final = Recommendation.SAFE
CAUTION: Final = Recommendation.CAUTION
DNI: Final = Recommendation.DO_NOT_INSTALL
BANDS: Final = (SAFE, CAUTION, DNI)
STATUS_OF: Final[dict[Recommendation, ScanStatus]] = {SAFE: "pass", CAUTION: "warn", DNI: "fail"}
RANK: Final = {SAFE: 0, CAUTION: 1, DNI: 2}
VERDICT_KEYS: Final = ["version", "recommendation", "score", "severity", "exit", "issues"]
ISSUE_KEYS: Final = ["rule", "severity", "file", "line", "message"]


def make_result(
    band: Recommendation = SAFE,
    *,
    complete: bool = True,
    name: str = "demo",
    findings: tuple[Finding, ...] = (),
) -> ScanResult:
    """A result of band `band` whose status is the one its band and completeness give."""
    status: ScanStatus = STATUS_OF[band] if complete else "fail"
    return ScanResult(
        target=Target("skill", name, f"/skills/{name}", "a" * 64, None, 3, 120),
        features=Features(False, False, False, 0, (), (), 10, 0, 0, (), "R0"),
        risk=RiskAssessment(
            score=17,
            severity=Band.MEDIUM,
            recommendation=band,
            scan_status=status,
            max_issue_severity=Severity.MEDIUM,
        ),
        completeness=Completeness(complete, 3, 3 if complete else 2, 100.0, (), ()),
        findings=findings,
    )


def an_issue(rule: str = "SS-1", message: str = "a note") -> ExternalIssue:
    return ExternalIssue(rule, "high", "scripts/run.sh", 4, message)


def ok_verdict(band: Recommendation = CAUTION, *, issues: int = 2) -> ExternalVerdict:
    return ExternalVerdict(
        "skillspector",
        "ok",
        band.value,
        None,
        tuple(an_issue(f"SS-{number}") for number in range(issues)),
        version="2.13.1",
        score=42,
        severity="medium",
        exit=1,
    )


def error_verdict(reason: str = "skillspector_timeout") -> ExternalVerdict:
    return ExternalVerdict("skillspector", "error", None, reason)


# --- verdict_to_dict ------------------------------------------------------------------------------


def test_a_given_verdict_is_the_six_keys_in_the_order_the_report_shows() -> None:
    shown = verdict_to_dict(ok_verdict(CAUTION, issues=2))

    assert list(shown) == VERDICT_KEYS
    assert shown["version"] == "2.13.1"
    assert shown["recommendation"] == "CAUTION"
    assert shown["score"] == 42
    assert shown["severity"] == "medium"
    assert shown["exit"] == 1
    issues = shown["issues"]
    assert isinstance(issues, list)
    assert [list(each) for each in issues] == [ISSUE_KEYS, ISSUE_KEYS]
    assert issues[0] == {
        "rule": "SS-0",
        "severity": "high",
        "file": "scripts/run.sh",
        "line": 4,
        "message": "a note",
    }


def test_a_given_verdict_with_nothing_optional_keeps_every_key_as_null_or_empty() -> None:
    bare = ExternalVerdict("skillspector", "ok", "SAFE", None, exit=0)

    assert verdict_to_dict(bare) == {
        "version": None,
        "recommendation": "SAFE",
        "score": None,
        "severity": None,
        "exit": 0,
        "issues": [],
    }


def test_a_refused_verdict_is_only_its_reason() -> None:
    assert verdict_to_dict(error_verdict("skillspector_not_found")) == {
        "error": "skillspector_not_found"
    }


def test_every_call_builds_new_lists_so_nothing_mutable_is_shared() -> None:
    verdict = ok_verdict(issues=1)
    first = verdict_to_dict(verdict)
    second = verdict_to_dict(verdict)

    assert first == second
    assert first["issues"] is not second["issues"]
    assert isinstance(first["issues"], list)
    assert isinstance(second["issues"], list)
    assert first["issues"][0] is not second["issues"][0]
    first["issues"].append({"rule": "x"})
    assert verdict_to_dict(verdict) == second


# --- with_external: a given verdict ---------------------------------------------------------------


@pytest.mark.parametrize("theirs", BANDS, ids=lambda band: f"theirs-{band.name}")
@pytest.mark.parametrize("ours", BANDS, ids=lambda band: f"ours-{band.name}")
def test_the_recommendation_is_the_worse_of_the_two_and_the_status_follows(
    ours: Recommendation, theirs: Recommendation
) -> None:
    merged = with_external(make_result(ours), ok_verdict(theirs))
    worse = max(ours, theirs, key=RANK.__getitem__)

    assert merged.risk.recommendation is worse
    assert merged.risk.scan_status == STATUS_OF[worse]


def test_a_safe_verdict_never_lowers_a_do_not_install_result() -> None:
    merged = with_external(make_result(DNI), ok_verdict(SAFE))

    assert merged.risk.recommendation is DNI
    assert merged.risk.scan_status == "fail"


def test_a_cautious_verdict_raises_a_safe_result_and_the_old_pass_is_not_kept() -> None:
    result = make_result(SAFE)
    assert result.risk.scan_status == "pass"

    merged = with_external(result, ok_verdict(CAUTION))

    assert merged.risk.recommendation is CAUTION
    assert merged.risk.scan_status == "warn"


def test_a_verdict_for_an_incomplete_scan_leaves_the_status_at_fail() -> None:
    for theirs in BANDS:
        merged = with_external(make_result(SAFE, complete=False), ok_verdict(theirs))

        assert merged.risk.scan_status == "fail"
        assert merged.completeness.is_complete is False


def test_the_merge_keeps_our_score_severity_findings_and_everything_else() -> None:
    findings = (scored(), scored(file="scripts/other.sh"))
    result = make_result(SAFE, findings=findings)

    merged = with_external(result, ok_verdict(DNI))

    assert merged.risk.score == result.risk.score
    assert merged.risk.severity is result.risk.severity
    assert merged.risk.max_issue_severity is result.risk.max_issue_severity
    assert merged.findings == findings
    assert merged.target == result.target
    assert merged.features == result.features
    assert merged.completeness == result.completeness
    assert merged.tier == result.tier
    assert replace(merged, external=None, risk=result.risk) == result


def test_the_verdict_is_a_read_only_mapping_equal_to_the_dict_form() -> None:
    verdict = ok_verdict(CAUTION)

    merged = with_external(make_result(SAFE), verdict)

    assert isinstance(merged.external, MappingProxyType)
    assert merged.external == verdict_to_dict(verdict)
    with pytest.raises(TypeError):
        cast("MutableMapping[str, object]", merged.external)["recommendation"] = "SAFE"


def test_the_report_shows_the_verdict_as_plain_data_under_external_skillspector() -> None:
    verdict = ok_verdict(CAUTION)
    merged = with_external(make_result(SAFE), verdict)

    shown = merged.to_dict()["external"]
    assert shown == {"skillspector": verdict_to_dict(verdict)}
    assert isinstance(shown, dict)
    inner = shown["skillspector"]
    assert type(inner) is dict
    assert type(inner["issues"]) is list
    assert json.loads(json.dumps(merged.to_dict()))["external"] == shown


def test_a_merged_result_hashes_and_compares_without_error() -> None:
    merged = with_external(make_result(SAFE), ok_verdict(CAUTION))
    same = with_external(make_result(SAFE), ok_verdict(CAUTION))
    other = with_external(make_result(SAFE), ok_verdict(DNI))

    assert isinstance(hash(merged), int)
    assert merged == same
    assert merged != other
    assert merged != make_result(CAUTION)


def test_the_input_result_is_not_changed_and_a_new_one_comes_back() -> None:
    result = make_result(SAFE)
    before = (result.risk, result.external, result.report_sha256)

    merged = with_external(result, ok_verdict(DNI))

    assert merged is not result
    assert (result.risk, result.external, result.report_sha256) == before
    assert result.risk.recommendation is SAFE
    assert result.external is None


def test_an_outside_verdict_changes_the_report_bytes_and_none_does_not() -> None:
    result = make_result(SAFE)

    assert result.to_dict()["external"] == {"skillspector": None}
    assert with_external(result, ok_verdict(SAFE)).report_sha256 != result.report_sha256


# --- with_external: a refused verdict -------------------------------------------------------------


@pytest.mark.parametrize("band", BANDS, ids=lambda band: band.name)
@pytest.mark.parametrize("complete", [True, False], ids=["complete", "incomplete"])
def test_a_refused_verdict_sets_only_the_reason_and_leaves_the_risk_untouched(
    band: Recommendation, complete: bool
) -> None:
    result = make_result(band, complete=complete)

    merged = with_external(result, error_verdict("skillspector_timeout"))

    assert merged.external == {"error": "skillspector_timeout"}
    assert isinstance(merged.external, MappingProxyType)
    assert merged.risk == result.risk
    assert merged.completeness == result.completeness
    assert merged.findings == result.findings
    assert merged.to_dict()["external"] == {"skillspector": {"error": "skillspector_timeout"}}


# --- with_external_plugin -------------------------------------------------------------------------


def make_plugin(
    plugin_band: Recommendation = SAFE,
    skill_bands: tuple[Recommendation, ...] = (SAFE, SAFE),
    *,
    complete: bool = True,
) -> PluginScanResult:
    skills = tuple(
        make_result(band, complete=complete, name=f"skill-{number}")
        for number, band in enumerate(skill_bands)
    )
    return combine(make_result(plugin_band, complete=complete, name="plug"), skills)


def test_only_the_whole_tree_result_gets_the_verdict_and_the_skills_are_the_same_values() -> None:
    result = make_plugin(SAFE, (SAFE, CAUTION))

    merged = with_external_plugin(result, ok_verdict(CAUTION))

    assert merged.plugin.external == verdict_to_dict(ok_verdict(CAUTION))
    assert merged.skills == result.skills
    assert all(left is right for left, right in zip(merged.skills, result.skills, strict=True))
    assert all(each.external is None for each in merged.skills)


@pytest.mark.parametrize(
    ("plugin_band", "skill_bands", "theirs", "expected"),
    [
        (SAFE, (SAFE, SAFE), SAFE, SAFE),
        (SAFE, (SAFE, SAFE), CAUTION, CAUTION),
        (SAFE, (SAFE, SAFE), DNI, DNI),
        (SAFE, (SAFE, CAUTION), SAFE, CAUTION),
        (SAFE, (SAFE, CAUTION), CAUTION, CAUTION),
        (SAFE, (SAFE, CAUTION), DNI, DNI),
        (CAUTION, (SAFE,), SAFE, CAUTION),
        (SAFE, (DNI, SAFE), SAFE, DNI),
        (SAFE, (DNI, SAFE), DNI, DNI),
        (SAFE, (), CAUTION, CAUTION),
    ],
    ids=lambda value: (
        "-".join(each.name for each in value)
        if isinstance(value, tuple)
        else getattr(value, "name", str(value))
    ),
)
def test_the_recommendation_of_a_plugin_is_the_worst_of_all_of_them(
    plugin_band: Recommendation,
    skill_bands: tuple[Recommendation, ...],
    theirs: Recommendation,
    expected: Recommendation,
) -> None:
    merged = with_external_plugin(make_plugin(plugin_band, skill_bands), ok_verdict(theirs))

    assert merged.recommendation is expected


def test_the_whole_tree_band_is_ours_and_theirs_only_not_the_bands_of_the_skills() -> None:
    merged = with_external_plugin(make_plugin(SAFE, (CAUTION, CAUTION)), ok_verdict(SAFE))

    assert merged.plugin.risk.recommendation is SAFE
    assert merged.recommendation is CAUTION


@pytest.mark.parametrize("complete", [True, False], ids=["complete", "incomplete"])
@pytest.mark.parametrize("theirs", BANDS, ids=lambda band: band.name)
def test_a_plugin_is_complete_exactly_when_it_was_before(
    complete: bool, theirs: Recommendation
) -> None:
    result = make_plugin(SAFE, (SAFE,), complete=complete)

    merged = with_external_plugin(result, ok_verdict(theirs))

    assert merged.is_complete is complete
    assert merged.plugin.completeness == result.plugin.completeness


def test_a_refused_verdict_leaves_a_plugin_band_and_completeness_alone() -> None:
    result = make_plugin(SAFE, (SAFE, CAUTION))

    merged = with_external_plugin(result, error_verdict("skillspector_not_found"))

    assert merged.recommendation is result.recommendation
    assert merged.is_complete is result.is_complete
    assert merged.plugin.risk == result.plugin.risk
    assert merged.plugin.external == {"error": "skillspector_not_found"}
    assert merged.skills == result.skills


def test_the_plugin_input_is_not_changed_and_the_merged_one_hashes() -> None:
    result = make_plugin(SAFE, (SAFE,))

    merged = with_external_plugin(result, ok_verdict(DNI))

    assert merged is not result
    assert result.plugin.external is None
    assert result.recommendation is SAFE
    assert isinstance(hash(merged), int)
    shown = merged.to_dict()["plugin"]
    assert isinstance(shown, dict)
    assert shown["external"] == {"skillspector": verdict_to_dict(ok_verdict(DNI))}


# --- external_error_token -------------------------------------------------------------------------


def test_the_error_token_is_found_on_a_refused_verdict_only() -> None:
    result = make_result(SAFE)

    assert external_error_token(result) is None
    assert external_error_token(with_external(result, ok_verdict(CAUTION))) is None
    refused = with_external(result, error_verdict("skillspector_exit_2"))
    assert external_error_token(refused) == "skillspector_exit_2"


def test_a_value_under_error_that_is_not_text_is_no_token() -> None:
    odd = replace(make_result(SAFE), external=MappingProxyType({"error": 7}))

    assert external_error_token(odd) is None


# --- lift_exit ------------------------------------------------------------------------------------

EXIT_CASES: Final = [(code, floor) for floor in (0, 3) for code in range(4)]


def exit_policy_answer(code: int, floor: int) -> int:
    """What `path_exit_code` says for a run that ended in `code`, with a floor of `floor` standing
    for one more path that was only partly read."""
    outcomes = {
        0: [PathOutcome(SAFE, True)],
        1: [PathOutcome(DNI, True)],
        2: [PathOutcome(SAFE, True)],
        3: [PathOutcome(SAFE, False)],
    }[code]
    if floor == 3:
        outcomes = [*outcomes, PathOutcome(SAFE, False)]
    return int(path_exit_code(outcomes, fail_on=FailOn.DO_NOT_INSTALL, had_error=code == 2))


@pytest.mark.parametrize(("code", "floor"), EXIT_CASES)
def test_lift_exit_gives_the_table_exit_policy_gives(code: int, floor: int) -> None:
    assert lift_exit(code, floor) == exit_policy_answer(code, floor)


def test_lift_exit_is_the_group_exit_code_when_nothing_failed() -> None:
    for code in (0, 3):
        for floor in (0, 3):
            expected = group_exit_code(negative=False, partial=code == 3 or floor == 3)
            assert lift_exit(code, floor) == int(expected)


def test_a_floor_of_three_lifts_only_a_clean_run() -> None:
    assert [lift_exit(code, 3) for code in range(4)] == [3, 1, 2, 3]
    assert [lift_exit(code, 0) for code in range(4)] == [0, 1, 2, 3]


@pytest.mark.parametrize("code", [1, 2])
def test_a_failed_gate_and_a_refusal_stay_whatever_the_floor(code: int) -> None:
    assert lift_exit(code, 3) == code
    assert lift_exit(code, 0) == code


def test_lift_exit_answers_with_a_plain_int() -> None:
    assert all(type(lift_exit(code, floor)) is int for code, floor in EXIT_CASES)
    assert type(lift_exit(ExitCode.NEGATIVE, 3)) is int


@pytest.mark.parametrize(("code", "floor"), [(4, 0), (-1, 0), (0, 1), (0, 2), (0, 4), (0, -3)])
def test_lift_exit_refuses_a_code_or_a_floor_outside_the_contract(code: int, floor: int) -> None:
    with pytest.raises(ValueError, match="must be"):
        lift_exit(code, floor)


# --- the module stays pure ------------------------------------------------------------------------

RUNTIME_IMPORTS: Final = frozenset(
    {
        "dataclasses",
        "types",
        "typing",
        "yakiire.core.exitcodes",
        "yakiire.security.extension",
        "yakiire.security.models",
        "yakiire.security.plugin",
        "yakiire.security.score",
    }
)
BANNED_ROOTS: Final = frozenset(
    {"os", "re", "sqlite3", "subprocess", "importlib", "shutil", "tempfile", "socket", "urllib"}
)
FORBIDDEN_CALLS: Final = frozenset({"open", "exec", "eval", "compile", "__import__", "print"})


def _imported_modules(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "a relative import hides what is imported"
            found.add(node.module or "")
    return found


def test_the_module_imports_only_what_the_contract_allows_and_calls_nothing_that_does_io() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))

    imported = _imported_modules(tree)

    assert imported == RUNTIME_IMPORTS
    assert {name.split(".")[0] for name in imported}.isdisjoint(BANNED_ROOTS)
    called = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert called.isdisjoint(FORBIDDEN_CALLS)


def test_importing_it_loads_no_supplychain_database_or_process_module() -> None:
    program = (
        "import json, sys\n"
        f"import {MODULE}\n"
        "loaded = [name for name in sys.modules"
        " if name.split('.')[0] in ('sqlite3', 'subprocess')"
        " or name.startswith('yakiire.supplychain')]\n"
        "print(json.dumps(sorted(loaded)))\n"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", program],
        capture_output=True,
        text=True,
        check=False,
        cwd=SRC,
    )

    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == []

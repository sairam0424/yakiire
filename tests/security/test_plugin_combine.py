"""How the results of a plugin add up (`yakiire.security.plugin`, S12 4.4, D-S12-3).

The band of a plugin is the worst of its whole tree and every skill, and it is complete only when
all of them are. What the plugin level adds to a result is a list of reasons the folders could not
be taken up (`skills_truncated`, `time_budget`, `changed_during_scan`): they make it incomplete,
they never change the band. The inputs here are real results of real scans, put together by hand,
so a case that a scan of one tree cannot make (a skill worse than its whole tree, which cannot
happen with the scanner's own monotone score) is still held.
"""

from dataclasses import replace

import pytest

from tests.security.fixtures import f01, f02, f07, f12, materialize
from yakiire.security.models import PluginScanResult, Recommendation, ScanResult
from yakiire.security.plugin import combine, renamed, worst
from yakiire.security.scanner import scan_skill

SAFE = Recommendation.SAFE
CAUTION = Recommendation.CAUTION
DO_NOT_INSTALL = Recommendation.DO_NOT_INSTALL


@pytest.fixture(scope="module")
def results(tmp_path_factory: pytest.TempPathFactory) -> dict[str, ScanResult]:
    base = tmp_path_factory.mktemp("combine")
    builders = {"safe": f01, "caution": f12, "dni": f02, "incomplete": f07}
    return {name: scan_skill(materialize(build(), base / name)) for name, build in builders.items()}


# --- the worst band -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bands", "expected"),
    [
        ([SAFE], SAFE),
        ([CAUTION], CAUTION),
        ([DO_NOT_INSTALL], DO_NOT_INSTALL),
        ([SAFE, SAFE], SAFE),
        ([SAFE, CAUTION], CAUTION),
        ([CAUTION, SAFE], CAUTION),
        ([SAFE, DO_NOT_INSTALL], DO_NOT_INSTALL),
        ([DO_NOT_INSTALL, SAFE], DO_NOT_INSTALL),
        ([CAUTION, DO_NOT_INSTALL], DO_NOT_INSTALL),
        ([DO_NOT_INSTALL, CAUTION], DO_NOT_INSTALL),
        ([SAFE, CAUTION, DO_NOT_INSTALL, SAFE], DO_NOT_INSTALL),
        ([SAFE, SAFE, CAUTION, SAFE], CAUTION),
    ],
)
def test_the_worst_band_is_the_one_furthest_from_safe(
    bands: list[Recommendation], expected: Recommendation
) -> None:
    assert worst(bands) is expected


def test_the_worst_of_nothing_is_an_error_and_not_a_pass() -> None:
    with pytest.raises(ValueError):
        worst([])


def test_the_worst_of_an_iterator_is_taken_once() -> None:
    assert worst(iter([SAFE, CAUTION])) is CAUTION


# --- the combined result --------------------------------------------------------------------------


def test_a_clean_plugin_with_clean_skills_is_safe_and_complete(
    results: dict[str, ScanResult],
) -> None:
    combined = combine(results["safe"], (results["safe"], results["safe"]))
    assert combined.recommendation is SAFE
    assert combined.is_complete is True
    assert combined.plugin is results["safe"]
    assert combined.skills == (results["safe"], results["safe"])


def test_a_skill_worse_than_the_tree_decides_the_band(results: dict[str, ScanResult]) -> None:
    combined = combine(results["safe"], (results["safe"], results["dni"]))
    assert combined.recommendation is DO_NOT_INSTALL
    assert combined.plugin.risk.recommendation is SAFE
    assert combined.is_complete is True


def test_a_tree_worse_than_its_skills_decides_the_band(results: dict[str, ScanResult]) -> None:
    combined = combine(results["dni"], (results["safe"], results["caution"]))
    assert combined.recommendation is DO_NOT_INSTALL


def test_the_band_between_is_caution(results: dict[str, ScanResult]) -> None:
    assert combine(results["safe"], (results["caution"],)).recommendation is CAUTION
    assert combine(results["caution"], (results["safe"],)).recommendation is CAUTION


def test_a_plugin_with_no_skills_has_the_band_of_its_tree(results: dict[str, ScanResult]) -> None:
    for name in ("safe", "caution", "dni"):
        combined = combine(results[name], ())
        assert combined.recommendation is results[name].risk.recommendation
        assert combined.skills == ()


def test_one_incomplete_skill_makes_the_plugin_incomplete_and_keeps_the_band(
    results: dict[str, ScanResult],
) -> None:
    combined = combine(results["safe"], (results["safe"], results["incomplete"]))
    assert combined.is_complete is False
    assert combined.recommendation is SAFE


def test_an_incomplete_tree_makes_the_plugin_incomplete(results: dict[str, ScanResult]) -> None:
    combined = combine(results["incomplete"], (results["safe"],))
    assert combined.is_complete is False


def test_the_object_is_a_plugin_result_and_is_frozen(results: dict[str, ScanResult]) -> None:
    combined = combine(results["safe"], ())
    assert isinstance(combined, PluginScanResult)
    assert combined.skills == ()
    attribute = "is_complete"
    with pytest.raises(AttributeError):
        setattr(combined, attribute, False)


def test_the_skills_are_kept_in_the_order_given(results: dict[str, ScanResult]) -> None:
    order = (results["dni"], results["safe"], results["caution"])
    assert combine(results["safe"], order).skills == order


# --- the reasons the plugin level adds ------------------------------------------------------------


def test_with_no_reasons_the_tree_is_passed_on_as_it_is(results: dict[str, ScanResult]) -> None:
    assert combine(results["safe"], (), ()).plugin is results["safe"]
    assert combine(results["safe"], (), []).plugin is results["safe"]
    assert combine(results["safe"], ()).plugin is results["safe"]


def test_a_reason_makes_a_complete_tree_incomplete_and_failed(
    results: dict[str, ScanResult],
) -> None:
    combined = combine(results["safe"], (), ["skills_truncated"])
    plugin = combined.plugin
    assert plugin.completeness.is_complete is False
    assert plugin.completeness.reasons == ("skills_truncated",)
    assert plugin.risk.scan_status == "fail"
    assert combined.is_complete is False
    assert combined.recommendation is SAFE
    assert plugin.risk.recommendation is SAFE


def test_a_reason_changes_nothing_else_of_the_tree(results: dict[str, ScanResult]) -> None:
    before = results["safe"]
    after = combine(before, (), ["time_budget"]).plugin
    assert after.target == before.target
    assert after.features == before.features
    assert after.findings == before.findings
    assert after.risk.score == before.risk.score
    assert after.risk.severity == before.risk.severity
    assert after.risk.max_issue_severity == before.risk.max_issue_severity
    assert after.completeness.total_files == before.completeness.total_files
    assert after.completeness.scanned_files == before.completeness.scanned_files
    assert after.completeness.coverage_percent == before.completeness.coverage_percent
    assert after.completeness.notes == before.completeness.notes


def test_the_reasons_join_those_of_the_tree_in_order_and_once_each(
    results: dict[str, ScanResult],
) -> None:
    tree = results["incomplete"]
    assert tree.completeness.reasons == ("file_too_large",)
    combined = combine(tree, (), ["time_budget", "changed_during_scan", "file_too_large"])
    assert combined.plugin.completeness.reasons == (
        "changed_during_scan",
        "file_too_large",
        "time_budget",
    )


def test_the_reasons_of_the_tree_are_kept_when_the_ones_added_are_others(
    results: dict[str, ScanResult],
) -> None:
    tree = results["incomplete"]
    assert tree.completeness.reasons == ("file_too_large",)
    combined = combine(tree, (), ["time_budget"])
    assert combined.plugin.completeness.reasons == ("file_too_large", "time_budget")


def test_a_reason_the_tree_already_has_changes_nothing_but_still_fails(
    results: dict[str, ScanResult],
) -> None:
    tree = results["incomplete"]
    combined = combine(tree, (), ["file_too_large"])
    assert combined.plugin == tree
    assert combined.plugin.risk.scan_status == "fail"


def test_the_notes_of_the_tree_are_kept(results: dict[str, ScanResult]) -> None:
    tree = results["safe"]
    noted = replace(tree, completeness=replace(tree.completeness, notes=("a note",)))
    assert combine(noted, (), ["time_budget"]).plugin.completeness.notes == ("a note",)


def test_the_object_of_a_plugin_with_a_reason_prints_the_reason(
    results: dict[str, ScanResult],
) -> None:
    shown = combine(results["safe"], (), ["skills_truncated"]).to_dict()
    assert shown["is_complete"] is False
    plugin = shown["plugin"]
    assert isinstance(plugin, dict)
    assert plugin["analysis_completeness"]["reasons"] == ["skills_truncated"]
    assert plugin["risk_assessment"]["scan_status"] == "fail"


# --- the name -------------------------------------------------------------------------------------


def test_renamed_gives_a_result_with_another_name_and_nothing_else_changed(
    results: dict[str, ScanResult],
) -> None:
    before = results["dni"]
    after = renamed(before, "other")
    assert after.target.name == "other"
    assert replace(after, target=before.target) == before
    assert after.target.path == before.target.path
    assert before.target.name == "demo"


def test_a_new_name_changes_the_digest_of_the_report_and_the_old_one_is_unchanged(
    results: dict[str, ScanResult],
) -> None:
    before = results["safe"]
    digest = before.report_sha256
    after = renamed(before, "other")
    assert after.report_sha256 != digest
    assert before.report_sha256 == digest
    assert renamed(after, before.target.name).report_sha256 == digest

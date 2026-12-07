"""`scan_plugin` (S12 5.2, D-S12-3): the whole tree of a plugin and one result for each skill.

The fixtures P01 to P05 (`plugin_fixtures.py`) are scanned once for the whole module. A scan of a
plugin says two things: what its whole tree holds (the manifest, the code components, every file
below `skills/` too, so a finding shows twice: once in the tree and once in its skill) and what each
skill folder holds, scanned as a skill of its own. The plugin's band is the worst of them, it is
complete only when all of them are, and what it prints is `{is_complete, plugin, recommendation,
skills}` with the keys sorted.
"""

import json
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from tests.security.fixtures import F02_HASH, Expect, f02, materialize
from tests.security.plugin_fixtures import (
    PLUGIN_FIXTURE_IDS,
    PluginFixture,
    all_plugin_fixtures,
    materialize_plugin,
)
from yakiire.core.canonical_json import canonical_sha256
from yakiire.core.folderhash import folder_hash
from yakiire.security.models import PluginScanResult, ScanResult
from yakiire.security.report import plugin_json, plugin_report
from yakiire.security.scanner import scan_plugin, scan_skill


@dataclass(frozen=True, slots=True, eq=False)
class Scanned:
    fixture: PluginFixture
    root: Path
    result: PluginScanResult


@pytest.fixture(scope="module")
def scanned(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Scanned]:
    found: dict[str, Scanned] = {}
    for fixture in all_plugin_fixtures():
        root = materialize_plugin(fixture, tmp_path_factory.mktemp(fixture.id.lower()))
        found[fixture.id] = Scanned(fixture, root, scan_plugin(root))
    return found


def points_of(result: ScanResult) -> list[tuple[str, str, float]]:
    return sorted((each.rule_id, each.note, each.points) for each in result.findings)


def places_of(result: ScanResult) -> list[tuple[str, str, int, int, str]]:
    return sorted(
        (each.rule_id, each.file, each.line, each.col, each.note) for each in result.findings
    )


def says(result: ScanResult, expect: Expect) -> None:
    """`result` is what `expect` lists: the score, the band, the status, the risk class, every
    finding with its points and its place, the completeness and what the features name."""
    assert result.risk.score == expect.score
    assert result.risk.recommendation == expect.recommendation
    assert result.risk.scan_status == expect.scan_status
    assert result.features.risk_class == expect.risk_class
    assert points_of(result) == sorted(expect.points)
    assert places_of(result) == sorted(expect.places)
    assert result.completeness.is_complete == expect.is_complete
    assert result.completeness.reasons == expect.reasons
    assert result.completeness.coverage_percent == expect.coverage
    assert result.features.external_urls == expect.external_urls
    assert result.features.observed == expect.observed
    assert result.features.load_time_commands == expect.load_time_commands
    if expect.folder_hash is not None:
        assert result.target.folder_hash == expect.folder_hash
    if expect.total_bytes is not None:
        assert result.target.total_bytes == expect.total_bytes
    if expect.skill_md_lines is not None:
        assert result.features.skill_md_lines == expect.skill_md_lines


def test_the_builders_make_the_five_plugin_fixtures() -> None:
    assert PLUGIN_FIXTURE_IDS == ("P01", "P02", "P03", "P04", "P05")


# --- the oracles P01 to P05 -----------------------------------------------------------------------


@pytest.mark.parametrize("fixture_id", PLUGIN_FIXTURE_IDS)
def test_the_worst_band_and_whether_the_scan_is_complete(
    scanned: dict[str, Scanned], fixture_id: str
) -> None:
    found = scanned[fixture_id]
    assert found.result.recommendation == found.fixture.recommendation
    assert found.result.is_complete == found.fixture.is_complete


@pytest.mark.parametrize("fixture_id", PLUGIN_FIXTURE_IDS)
def test_the_whole_tree_says_what_the_fixture_says(
    scanned: dict[str, Scanned], fixture_id: str
) -> None:
    found = scanned[fixture_id]
    says(found.result.plugin, found.fixture.plugin)


@pytest.mark.parametrize("fixture_id", PLUGIN_FIXTURE_IDS)
def test_each_skill_says_what_the_fixture_says_in_the_order_of_the_folders(
    scanned: dict[str, Scanned], fixture_id: str
) -> None:
    found = scanned[fixture_id]
    expected = found.fixture.skills
    assert [Path(each.target.path).name for each in found.result.skills] == [
        name for name, _ in expected
    ]
    for result, (_, expect) in zip(found.result.skills, expected, strict=True):
        says(result, expect)


@pytest.mark.parametrize("fixture_id", PLUGIN_FIXTURE_IDS)
def test_the_whole_tree_is_a_plugin_and_each_skill_is_a_skill(
    scanned: dict[str, Scanned], fixture_id: str
) -> None:
    found = scanned[fixture_id]
    assert found.result.plugin.target.kind == "plugin"
    assert {each.target.kind for each in found.result.skills} == {"skill"}


@pytest.mark.parametrize("fixture_id", PLUGIN_FIXTURE_IDS)
def test_the_whole_tree_counts_every_file_of_the_plugin(
    scanned: dict[str, Scanned], fixture_id: str
) -> None:
    found = scanned[fixture_id]
    target = found.result.plugin.target
    assert target.file_count == len(found.fixture.files)
    assert target.folder_hash == folder_hash(found.root)
    assert target.hash_refusal is None


def test_the_plugin_is_called_by_the_name_of_its_manifest(scanned: dict[str, Scanned]) -> None:
    for found in scanned.values():
        assert found.result.plugin.target.name == "clean"


# --- single facts of single fixtures --------------------------------------------------------------


def test_p01_is_clean_all_the_way_down(scanned: dict[str, Scanned]) -> None:
    result = scanned["P01"].result
    assert result.plugin.findings == ()
    assert [each.target.name for each in result.skills] == ["one"]
    assert result.skills[0].findings == ()


def test_p02_the_mcp_file_is_a_finding_of_the_tree_and_of_no_skill(
    scanned: dict[str, Scanned],
) -> None:
    result = scanned["P02"].result
    assert result.plugin.risk.max_issue_severity is not None
    assert result.plugin.risk.max_issue_severity.value == "critical"
    assert all(each.findings == () for each in result.skills)
    assert result.recommendation.value == "DO_NOT_INSTALL"


def test_p03_the_three_code_components_are_found_by_the_tree_alone(
    scanned: dict[str, Scanned],
) -> None:
    result = scanned["P03"].result
    assert result.plugin.features.has_hooks
    assert result.plugin.features.has_scripts
    assert result.plugin.features.code_components == (
        "bin/",
        "hooks/hooks.json",
        "plugin.json:hooks",
    )
    assert result.skills[0].features.code_components == ()
    assert result.recommendation.value == "SAFE"


def test_p04_the_skill_is_what_a_scan_of_that_skill_alone_says(
    scanned: dict[str, Scanned], tmp_path: Path
) -> None:
    alone = scan_skill(materialize(f02(), tmp_path / "alone"))
    inside = scanned["P04"].result.skills[0]
    assert replace(inside, target=replace(inside.target, path="")) == replace(
        alone, target=replace(alone.target, path="")
    )
    assert inside.target.folder_hash == F02_HASH


def test_p04_a_skill_folder_has_the_hash_of_that_folder(scanned: dict[str, Scanned]) -> None:
    found = scanned["P04"]
    for skill_result in found.result.skills:
        folder = found.root / "skills" / Path(skill_result.target.path).name
        assert skill_result.target.folder_hash == folder_hash(folder)


def test_p04_the_gap_in_the_documentation_is_found_where_the_skill_is(
    scanned: dict[str, Scanned],
) -> None:
    findings = scanned["P04"].result.plugin.findings
    (doc,) = [each for each in findings if each.rule_id == "SCAN-DOC-001"]
    assert (doc.file, doc.note) == ("skills/bad/SKILL.md", "network")


def test_p05_the_first_five_hundred_folders_are_scanned_in_the_order_of_their_names(
    scanned: dict[str, Scanned],
) -> None:
    result = scanned["P05"].result
    names = [Path(each.target.path).name for each in result.skills]
    assert len(names) == 500
    assert names == sorted(names)
    assert names[0] == "s000"
    assert names[-1] == "s499"


def test_p05_the_whole_tree_is_scanned_in_full_but_the_result_is_not_complete(
    scanned: dict[str, Scanned],
) -> None:
    result = scanned["P05"].result
    assert result.plugin.completeness.scanned_files == 502
    assert result.plugin.completeness.total_files == 502
    assert result.plugin.completeness.reasons == ("skills_truncated",)
    assert result.plugin.risk.scan_status == "fail"
    assert result.plugin.risk.recommendation.value == "SAFE"
    assert all(each.completeness.is_complete for each in result.skills)


# --- what is printed ------------------------------------------------------------------------------


def assert_keys_sorted(value: object) -> None:
    if isinstance(value, dict):
        assert list(value) == sorted(value)
        for each in value.values():
            assert_keys_sorted(each)
    elif isinstance(value, list):
        for each in value:
            assert_keys_sorted(each)


def test_the_object_has_the_four_keys_of_the_spec_in_order(scanned: dict[str, Scanned]) -> None:
    shown = scanned["P04"].result.to_dict()
    assert list(shown) == ["is_complete", "plugin", "recommendation", "skills"]
    assert shown["is_complete"] is True
    assert shown["recommendation"] == "DO_NOT_INSTALL"


def test_the_line_is_one_line_of_ascii_json_with_the_keys_sorted_at_every_depth(
    scanned: dict[str, Scanned],
) -> None:
    line = plugin_json(scanned["P04"].result)
    assert "\n" not in line
    assert line.isascii()
    assert_keys_sorted(json.loads(line))
    assert json.dumps(json.loads(line), sort_keys=True, separators=(",", ":")) == line


def test_the_line_holds_the_report_of_the_tree_and_the_report_of_each_skill(
    scanned: dict[str, Scanned],
) -> None:
    result = scanned["P04"].result
    shown = json.loads(plugin_json(result))
    assert shown["plugin"] == result.plugin.to_dict()
    assert shown["skills"] == [each.to_dict() for each in result.skills]
    assert shown == json.loads(json.dumps(plugin_report(result)))


def test_every_report_in_the_line_has_the_digest_of_its_own_body(
    scanned: dict[str, Scanned],
) -> None:
    shown = json.loads(plugin_json(scanned["P04"].result))
    for report in [shown["plugin"], *shown["skills"]]:
        body = {key: value for key, value in report.items() if key != "report_sha256"}
        assert report["report_sha256"] == canonical_sha256(body)


def test_the_plugin_and_its_skills_have_reports_that_differ(scanned: dict[str, Scanned]) -> None:
    result = scanned["P04"].result
    digests = {result.plugin.report_sha256, *(each.report_sha256 for each in result.skills)}
    assert len(digests) == 1 + len(result.skills)


def test_an_incomplete_plugin_says_so_in_its_line(scanned: dict[str, Scanned]) -> None:
    shown = json.loads(plugin_json(scanned["P05"].result))
    assert shown["is_complete"] is False
    assert shown["recommendation"] == "SAFE"
    assert shown["plugin"]["analysis_completeness"]["reasons"] == ["skills_truncated"]
    assert shown["plugin"]["risk_assessment"]["scan_status"] == "fail"
    assert len(shown["skills"]) == 500


def test_the_paths_are_those_the_caller_gave_with_the_skill_folders_below(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = all_plugin_fixtures()[0]
    materialize_plugin(fixture, tmp_path)
    monkeypatch.chdir(tmp_path)
    result = scan_plugin("plugin")
    assert result.plugin.target.path == "plugin"
    assert [each.target.path for each in result.skills] == ["plugin/skills/one"]

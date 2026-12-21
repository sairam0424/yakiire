"""MK-001 layout, MK-002 no-symlinks, MK-006 skills and MK-012 hash-caps, and the issue table.

What is pinned here: every discovery issue kind belongs to exactly one check; each check passes on
a clean record and fails in at least two ways (a name that differs from the folder, a domain plugin
with no AREA.yaml, a stray path found only by the layout scan, a link and a special file, no skill
and a skill folder with no SKILL.md, a refused hash for files and for bytes, a lowered file cap, and
a real tree of 10,001 files); the layout scan is judged for the whole tree with no base and for
the touched paths with one; a problem seen by the record and by the scan is reported once.

Mutants this module is written to catch: MK-002 that always passes, a `skill-unreadable` kind
missing from the table, MK-001 that skips `scan_layout`, and a folder without SKILL.md that is
taken for a skill.
"""

import os
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import make_context
from tests.market.support.fakes import FakeInspector, FakeScanner
from tests.market.support.records import make_record, make_skill
from yakiire.market.checks import registry
from yakiire.market.checks.issues import ISSUE_KIND_CHECK, issue_findings
from yakiire.market.checks.layout import HashCapsCheck, LayoutCheck, SkillsCheck, SymlinkCheck
from yakiire.market.ci_model import Check, CheckContext, CiOptions
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.git_port import DiffEntry
from yakiire.market.models import ISSUE_KINDS, DiscoveryIssue, PluginRecord, Tier
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, Severity

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PLUGIN: Final = "plugins/core/demo"
SKILL_B: Final = f"{PLUGIN}/skills/b"
SKILL_TEXT: Final = "---\nname: {0}\ndescription: Does {0}.\n---\nBody.\n"


def _ports() -> Ports:
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=None,
        clock=lambda: datetime(2026, 12, 20, tzinfo=UTC),
    )


def _plugin_folder(root: Path, skills: tuple[str, ...] = ("a",)) -> Path:
    base = root.joinpath(*PLUGIN.split("/"))
    (base / ".claude-plugin").mkdir(parents=True)
    manifest = '{"name": "demo", "version": "1.0.0", "description": "The demo plugin."}'
    (base / ".claude-plugin" / "plugin.json").write_text(manifest, encoding="utf-8")
    for skill in skills:
        (base / "skills" / skill).mkdir(parents=True)
        (base / "skills" / skill / "SKILL.md").write_text(
            SKILL_TEXT.format(skill), encoding="utf-8"
        )
    return base


def _discovered(root: Path, **changes: Any) -> CheckContext:
    cfg = replace(DEFAULT_CONFIG, **{k: v for k, v in changes.items() if k == "limits"})
    records = discover_plugins(root, cfg, _ports())
    return make_context(root=root, cfg=cfg, plugins=records, selected=records)


def _run(check: Check, **changes: object) -> list[CheckFinding]:
    return list(check.run(make_context(**changes)))


def _paths(found: list[CheckFinding]) -> list[str | None]:
    return [item.path for item in found]


def _with_record(root: Path, record: PluginRecord, **changes: object) -> dict[str, object]:
    return {"root": root, "plugins": (record,), "selected": (record,), **changes}


# --- the table and the registry -----------------------------------------------------------------


def test_every_issue_kind_belongs_to_exactly_one_check() -> None:
    assert sorted(ISSUE_KIND_CHECK) == sorted(ISSUE_KINDS)
    assert len(ISSUE_KIND_CHECK) == len(ISSUE_KINDS) == len(set(ISSUE_KINDS))


def test_the_table_follows_the_spec_assignment() -> None:
    assert dict(ISSUE_KIND_CHECK) == {
        "layout-invalid": "MK-001",
        "area-missing": "MK-001",
        "symlink": "MK-002",
        "special-file": "MK-002",
        "manifest-missing": "MK-004",
        "manifest-unreadable": "MK-004",
        "manifest-invalid": "MK-004",
        "name-too-long": "MK-004",
        "hash-refused": "MK-012",
        "limit-exceeded": "MK-012",
        "skill-unreadable": "MK-006",
    }


def test_the_four_checks_are_registered_checks_with_their_ids() -> None:
    mine = (LayoutCheck(), SymlinkCheck(), SkillsCheck(), HashCapsCheck())
    assert [(c.id, c.name) for c in mine] == [
        ("MK-001", "layout"),
        ("MK-002", "no-symlinks"),
        ("MK-006", "skills"),
        ("MK-012", "hash-caps"),
    ]
    assert all(isinstance(check, Check) for check in mine)
    registered = {check.id for check in registry.all_checks()}
    assert {"MK-001", "MK-002", "MK-003", "MK-006", "MK-012"} <= registered


def test_issue_findings_keep_only_the_issues_of_the_asked_check() -> None:
    issues = (
        DiscoveryIssue("symlink", f"{PLUGIN}/link", ""),
        DiscoveryIssue("hash-refused", PLUGIN, "too_many_files"),
    )
    record = make_record(issues=issues)
    assert _paths(list(issue_findings(record, "MK-002"))) == [f"{PLUGIN}/link"]
    assert _paths(list(issue_findings(record, "MK-012"))) == [PLUGIN]
    assert issue_findings(record, "MK-004") == ()


# --- MK-001 -------------------------------------------------------------------------------------


def test_mk_001_passes_on_a_clean_plugin(tmp_path: Path) -> None:
    assert _run(LayoutCheck(), **_with_record(tmp_path, make_record())) == []


def test_mk_001_reports_a_folder_name_that_differs_from_the_manifest_name(tmp_path: Path) -> None:
    record = make_record(name="other")
    (found,) = _run(LayoutCheck(), **_with_record(tmp_path, record))
    assert (found.id, found.severity, found.path) == ("MK-001", Severity.ERROR, PLUGIN)
    assert "other" in found.message
    assert "demo" in found.message


def test_mk_001_reports_a_domain_plugin_whose_area_has_no_area_file(tmp_path: Path) -> None:
    record = make_record(tier=Tier.DOMAIN, area="data", path="plugins/domain/data/demo")
    (found,) = _run(LayoutCheck(), **_with_record(tmp_path, record))
    assert found.path == "plugins/domain/data"
    assert "AREA.yaml" in found.message


def test_mk_001_reports_the_layout_issues_found_on_the_record(tmp_path: Path) -> None:
    issue = DiscoveryIssue("layout-invalid", f"{PLUGIN}/x", "bad-plugin-name")
    (found,) = _run(LayoutCheck(), **_with_record(tmp_path, make_record(issues=(issue,))))
    assert found.path == f"{PLUGIN}/x"
    assert "bad-plugin-name" in found.message


def test_mk_001_finds_a_stray_path_only_the_layout_scan_sees(tmp_path: Path) -> None:
    (tmp_path / "plugins" / "bogus").mkdir(parents=True)
    (tmp_path / "plugins" / "stray.txt").write_text("x", encoding="utf-8")
    (tmp_path / "plugins" / "domain" / "data" / "p").mkdir(parents=True)
    found = _run(LayoutCheck(), root=tmp_path)
    assert _paths(found) == ["plugins/domain/data", "plugins/stray.txt"]


def test_mk_001_judges_only_the_touched_paths_when_there_is_a_base(tmp_path: Path) -> None:
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins" / "stray.txt").write_text("x", encoding="utf-8")
    assert _run(LayoutCheck(), root=tmp_path, base="main") == []
    touched = (DiffEntry("A", "plugins/stray.txt"),)
    assert _paths(_run(LayoutCheck(), root=tmp_path, base="main", diff_paths=touched)) == [
        "plugins/stray.txt"
    ]
    everything = CiOptions(all_plugins=True)
    assert _paths(_run(LayoutCheck(), root=tmp_path, base="main", options=everything)) == [
        "plugins/stray.txt"
    ]


# --- MK-002 -------------------------------------------------------------------------------------


def test_mk_002_passes_on_a_plugin_without_links(tmp_path: Path) -> None:
    assert _run(SymlinkCheck(), **_with_record(tmp_path, make_record())) == []


def test_mk_002_reports_every_link_and_special_file_of_the_record(tmp_path: Path) -> None:
    record = make_record(symlinks=("skills/demo-skill/link",), special=("pipe",))
    found = _run(SymlinkCheck(), **_with_record(tmp_path, record))
    assert _paths(found) == [f"{PLUGIN}/pipe", f"{PLUGIN}/skills/demo-skill/link"]
    assert {item.severity for item in found} == {Severity.ERROR}
    assert {item.plugin for item in found} == {"demo"}


def test_mk_002_finds_a_real_link_and_reports_it_once(tmp_path: Path) -> None:
    base = _plugin_folder(tmp_path)
    os.symlink("SKILL.md", base / "skills" / "a" / "link")
    ctx = _discovered(tmp_path)
    assert [r.symlinks for r in ctx.selected] == [("skills/a/link",)]
    found = list(SymlinkCheck().run(ctx))
    assert _paths(found) == [f"{PLUGIN}/skills/a/link"]
    assert found[0].plugin == "demo"


def test_mk_002_sees_a_link_the_record_does_not_know(tmp_path: Path) -> None:
    base = _plugin_folder(tmp_path)
    os.symlink("elsewhere", base / "link")
    found = _run(SymlinkCheck(), root=tmp_path)
    assert _paths(found) == [f"{PLUGIN}/link"]


# --- MK-006 -------------------------------------------------------------------------------------


def test_mk_006_passes_on_a_plugin_with_a_skill(tmp_path: Path) -> None:
    assert _run(SkillsCheck(), **_with_record(tmp_path, make_record())) == []


def test_mk_006_reports_a_plugin_with_no_skills(tmp_path: Path) -> None:
    (found,) = _run(SkillsCheck(), **_with_record(tmp_path, make_record(skills=())))
    assert (found.id, found.path) == ("MK-006", f"{PLUGIN}/skills")
    assert "SKILL.md" in found.message


def test_mk_006_reports_a_skills_folder_without_skill_md(tmp_path: Path) -> None:
    extra = make_skill(name="b", qualified="demo:b", path=SKILL_B)
    issue = DiscoveryIssue("skill-unreadable", SKILL_B, "missing")
    record = make_record(skills=(make_skill(), extra), issues=(issue,))
    (found,) = _run(SkillsCheck(), **_with_record(tmp_path, record))
    assert found.path == SKILL_B
    assert "SKILL.md" in found.message


def test_mk_006_counts_a_folder_without_skill_md_as_no_skill_at_all(tmp_path: Path) -> None:
    extra = make_skill(name="b", qualified="demo:b", path=SKILL_B)
    issue = DiscoveryIssue("skill-unreadable", SKILL_B, "not-regular")
    record = make_record(skills=(extra,), issues=(issue,))
    found = _run(SkillsCheck(), **_with_record(tmp_path, record))
    assert sorted(_paths(found), key=str) == [f"{PLUGIN}/skills", SKILL_B]


def test_mk_006_a_skill_whose_text_is_not_utf8_still_has_its_file(tmp_path: Path) -> None:
    issue = DiscoveryIssue("skill-unreadable", f"{PLUGIN}/skills/demo-skill", "not-utf-8")
    found = _run(SkillsCheck(), **_with_record(tmp_path, make_record(issues=(issue,))))
    assert [item.message for item in found] == [
        "a skill cannot be read: not-utf-8",
    ]


def test_mk_006_on_a_real_tree_names_the_empty_skill_folder(tmp_path: Path) -> None:
    base = _plugin_folder(tmp_path)
    (base / "skills" / "b").mkdir()
    found = list(SkillsCheck().run(_discovered(tmp_path)))
    assert _paths(found) == [SKILL_B]
    assert found[0].plugin == "demo"


# --- MK-012 -------------------------------------------------------------------------------------


def test_mk_012_passes_on_a_plugin_that_was_hashed(tmp_path: Path) -> None:
    assert _run(HashCapsCheck(), **_with_record(tmp_path, make_record())) == []


@pytest.mark.parametrize(
    ("detail", "word"),
    [("too_many_files", "files"), ("tree_too_large", "bytes"), ("file_too_large", "bytes")],
)
def test_mk_012_says_whether_files_or_bytes_were_refused(
    tmp_path: Path, detail: str, word: str
) -> None:
    issue = DiscoveryIssue("hash-refused", PLUGIN, detail)
    (found,) = _run(HashCapsCheck(), **_with_record(tmp_path, make_record(issues=(issue,))))
    assert (found.id, found.severity, found.path) == ("MK-012", Severity.ERROR, PLUGIN)
    assert word in found.message


def test_mk_012_reports_a_lowered_file_cap_on_a_real_tree(tmp_path: Path) -> None:
    base = _plugin_folder(tmp_path)
    for index in range(3):
        (base / f"extra{index}.txt").write_text("x", encoding="utf-8")
    limits = replace(DEFAULT_CONFIG.limits, max_files=2)
    found = list(HashCapsCheck().run(_discovered(tmp_path, limits=limits)))
    assert _paths(found) == [PLUGIN]
    assert "files" in found[0].message
    assert "max_files" in found[0].message


@pytest.mark.slow
def test_mk_012_reports_a_real_tree_of_10001_files(tmp_path: Path) -> None:
    base = _plugin_folder(tmp_path)
    bulk = base / "bulk"
    bulk.mkdir()
    for index in range(10_001):
        (bulk / f"f{index}").touch()
    found = list(HashCapsCheck().run(_discovered(tmp_path)))
    assert _paths(found) == [PLUGIN]
    assert "files" in found[0].message

"""MK-003 hygiene: forbidden names and carriage returns, on real trees through the real hasher.

What is pinned here: each forbidden name (a dot-file, `.DS_Store`, `__pycache__`, `*.pyc`,
`node_modules`) is an error whose path is the first offending path; `.claude-plugin/` and
`.lsp.json` are allowed; a carriage return is found byte-exact (CRLF and a lone CR) in SKILL.md and
plugin.json of each plugin and once per area in AREA.yaml of the areas of the selected domain
plugins (every area with `--all`); LF-only text and other files pass; a manifest the hasher refuses
does not crash the check and leaves the names unjudged; more than 50 names are cut and counted.

Mutants this module is written to catch: `.claude-plugin` taken for a forbidden dot-file, only
CRLF (not a lone CR) detected, and the AREA.yaml read skipped.
"""

from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import make_context
from tests.market.support.fakes import FakeHasher, FakeInspector, FakeScanner
from tests.market.support.records import make_record, make_skill
from yakiire.core.folderhash import HashRefusalReason, HashRefused
from yakiire.market.checks.hygiene import HygieneCheck
from yakiire.market.ci_model import AreaEntry, CheckContext, CiOptions
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.ports import FolderHasherPort, Ports
from yakiire.market.report import CheckFinding, Severity

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PLUGIN: Final = "plugins/core/demo"
DOMAIN_PLUGIN: Final = "plugins/domain/data/demo"
MANIFEST: Final = ".claude-plugin/plugin.json"
SKILL: Final = "skills/demo-skill/SKILL.md"
GOOD_MANIFEST: Final = b'{"name": "demo"}\n'
GOOD_SKILL: Final = b"---\nname: demo-skill\ndescription: Does it.\n---\nBody.\n"


def _ports(hasher: FolderHasherPort | None = None) -> Ports:
    return Ports(
        hasher=hasher or CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=None,
        clock=lambda: datetime(2026, 12, 20, tzinfo=UTC),
    )


def _write(base: Path, files: Mapping[str, bytes]) -> None:
    for rel, data in files.items():
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def _domain_record() -> PluginRecord:
    skill = make_skill(path=f"{DOMAIN_PLUGIN}/skills/demo-skill")
    return make_record(tier=Tier.DOMAIN, area="data", path=DOMAIN_PLUGIN, skills=(skill,))


def _context(root: Path, records: tuple[PluginRecord, ...], **changes: object) -> CheckContext:
    return make_context(root=root, ports=_ports(), plugins=records, selected=records, **changes)


def _check(root: Path, files: Mapping[str, bytes], **changes: object) -> list[CheckFinding]:
    record = make_record()
    _write(root / PLUGIN, {MANIFEST: GOOD_MANIFEST, SKILL: GOOD_SKILL, **files})
    return list(HygieneCheck().run(_context(root, (record,), **changes)))


# --- names --------------------------------------------------------------------------------------


def test_a_clean_plugin_passes(tmp_path: Path) -> None:
    assert _check(tmp_path, {}) == []


@pytest.mark.parametrize(
    ("rel", "reported"),
    [
        (".DS_Store", ".DS_Store"),
        (".env", ".env"),
        (".gitkeep", ".gitkeep"),
        ("skills/demo-skill/.hidden", "skills/demo-skill/.hidden"),
        ("__pycache__/mod.cpython-313.pyc", "__pycache__"),
        ("skills/demo-skill/__pycache__/x.txt", "skills/demo-skill/__pycache__"),
        ("mod.pyc", "mod.pyc"),
        ("node_modules/pkg/index.js", "node_modules"),
        ("skills/demo-skill/node_modules/a/b.js", "skills/demo-skill/node_modules"),
    ],
)
def test_each_forbidden_name_is_an_error_at_its_first_offending_path(
    tmp_path: Path, rel: str, reported: str
) -> None:
    (found,) = _check(tmp_path, {rel: b"x"})
    assert (found.id, found.severity, found.plugin) == ("MK-003", Severity.ERROR, "demo")
    assert found.path == f"{PLUGIN}/{reported}"


def test_a_whole_forbidden_folder_is_one_finding(tmp_path: Path) -> None:
    files = {f"node_modules/p{index}/i.js": b"x" for index in range(5)}
    assert len(_check(tmp_path, files)) == 1


def test_the_claude_plugin_folder_and_the_lsp_file_are_allowed(tmp_path: Path) -> None:
    assert _check(tmp_path, {".lsp.json": b"{}\n", ".claude-plugin/extra.json": b"{}\n"}) == []


def test_a_hidden_file_inside_the_claude_plugin_folder_is_still_forbidden(tmp_path: Path) -> None:
    (found,) = _check(tmp_path, {".claude-plugin/.secret": b"x"})
    assert found.path == f"{PLUGIN}/.claude-plugin/.secret"


def test_more_than_fifty_names_are_cut_and_counted(tmp_path: Path) -> None:
    found = _check(tmp_path, {f".f{index:03}": b"x" for index in range(60)})
    assert len(found) == 51
    assert any(item.message.startswith("10 more") for item in found)


# --- carriage returns ---------------------------------------------------------------------------


@pytest.mark.parametrize("rel", [SKILL, MANIFEST])
@pytest.mark.parametrize(
    "payload", [b"a\r\nb\n", b"a\rb\n", b"\r"], ids=["crlf", "lone-cr", "only-cr"]
)
def test_a_carriage_return_in_skill_md_or_plugin_json_is_an_error(
    tmp_path: Path, rel: str, payload: bytes
) -> None:
    (found,) = _check(tmp_path, {rel: payload})
    assert (found.id, found.severity, found.path) == ("MK-003", Severity.ERROR, f"{PLUGIN}/{rel}")
    assert "eol=lf" in (found.fix or "")


def test_text_with_line_feeds_only_passes(tmp_path: Path) -> None:
    assert _check(tmp_path, {SKILL: b"a\nb\n\n", MANIFEST: b'{\n"name": "demo"\n}\n'}) == []


def test_a_carriage_return_in_another_file_is_not_judged(tmp_path: Path) -> None:
    assert _check(tmp_path, {"README.md": b"a\r\nb\r\n"}) == []


def test_a_skill_md_over_the_config_cap_is_left_to_the_other_checks(tmp_path: Path) -> None:
    cfg = replace(DEFAULT_CONFIG, limits=replace(DEFAULT_CONFIG.limits, max_config_bytes=4))
    assert _check(tmp_path, {SKILL: b"a\r\n" * 10}, cfg=cfg) == []
    assert len(_check(tmp_path, {SKILL: b"a\r\n" * 10})) == 1


# --- AREA.yaml ----------------------------------------------------------------------------------


def _area_world(root: Path, area_bytes: bytes) -> tuple[PluginRecord, ...]:
    _write(root / DOMAIN_PLUGIN, {MANIFEST: GOOD_MANIFEST, SKILL: GOOD_SKILL})
    _write(root / "plugins/domain/data", {"AREA.yaml": area_bytes})
    return (_domain_record(),)


def test_a_carriage_return_in_the_area_file_of_a_selected_domain_plugin_is_an_error(
    tmp_path: Path,
) -> None:
    records = _area_world(tmp_path, b"name: data\r\n")
    (found,) = HygieneCheck().run(_context(tmp_path, records))
    assert (found.id, found.path, found.plugin) == (
        "MK-003",
        "plugins/domain/data/AREA.yaml",
        None,
    )
    assert "eol=lf" in (found.fix or "")


def test_the_area_file_is_judged_once_for_two_plugins_of_the_area(tmp_path: Path) -> None:
    (first,) = _area_world(tmp_path, b"name: data\r\n")
    second = make_record(
        name="other",
        dir_name="other",
        tier=Tier.DOMAIN,
        area="data",
        path="plugins/domain/data/other",
        skills=(),
    )
    found = HygieneCheck().run(_context(tmp_path, (first, second)))
    assert [item.path for item in found].count("plugins/domain/data/AREA.yaml") == 1


def test_an_area_file_with_line_feeds_only_passes(tmp_path: Path) -> None:
    records = _area_world(tmp_path, b"name: data\n")
    assert HygieneCheck().run(_context(tmp_path, records)) == ()


def test_the_area_file_is_not_read_for_a_plugin_outside_the_domain_tier(tmp_path: Path) -> None:
    _write(tmp_path / "plugins/domain/data", {"AREA.yaml": b"name: data\r\n"})
    assert _check(tmp_path, {}) == []


def test_with_all_every_area_is_judged_even_one_with_no_selected_plugin(tmp_path: Path) -> None:
    _write(tmp_path / "plugins/domain/idle", {"AREA.yaml": b"name: idle\r\n"})
    areas = {"idle": AreaEntry("idle", None, "no spec read here")}
    options = CiOptions(all_plugins=True)
    found = _check(tmp_path, {}, areas=areas, options=options)
    assert [item.path for item in found] == ["plugins/domain/idle/AREA.yaml"]
    assert _check(tmp_path, {}, areas=areas) == []


# --- a refused manifest -------------------------------------------------------------------------


def test_a_manifest_the_hasher_refuses_does_not_crash_the_check(tmp_path: Path) -> None:
    record = make_record()
    _write(tmp_path / PLUGIN, {MANIFEST: b"{\r\n}\n", ".DS_Store": b"x"})
    refusal = HashRefused(HashRefusalReason.TOO_MANY_FILES, "more than 10000 files")
    hasher = FakeHasher({}, raises={tmp_path / PLUGIN: refusal})
    ctx = make_context(root=tmp_path, ports=_ports(hasher), plugins=(record,), selected=(record,))
    found = HygieneCheck().run(ctx)
    assert [item.path for item in found] == [f"{PLUGIN}/{MANIFEST}"]


def test_another_error_from_the_hasher_is_not_swallowed(tmp_path: Path) -> None:
    record = make_record()
    hasher = FakeHasher({}, raises={tmp_path / PLUGIN: RuntimeError("boom")})
    ctx = make_context(root=tmp_path, ports=_ports(hasher), plugins=(record,), selected=(record,))
    with pytest.raises(RuntimeError, match="boom"):
        HygieneCheck().run(ctx)

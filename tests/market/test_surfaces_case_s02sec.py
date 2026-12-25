"""Component names count in any letter case, and a case variant in a plugin root is refused.

CI runs on a disk that tells `Hooks/` from `hooks/`; a default macOS disk does not, and Claude Code
then loads the folder CI did not recognise. So detection compares casefolded names, and a case
variant of a component folder is an MK-001 error in every tier.

For `Skills/`, `Commands/` and `Agents/` the tests look only at the case-variant issue: whether the
lower-case path resolves to such a folder depends on the disk, so what else is found there does too.

Mutants this module is written to catch: the root names not casefolded before detection,
`case_variant_issues` returning nothing, and a name (`agents`, `bin`) dropped from the set.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import make_context
from tests.market.support.fakes import FakeInspector, FakeScanner
from yakiire.market.checks.code import CodeComponentsCheck
from yakiire.market.checks.layout import LayoutCheck
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.models import DiscoveryIssue, PluginRecord
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, Severity, finding
from yakiire.market.surfaces import case_variant_issues

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

DOMAIN_PLUGIN: Final = "plugins/domain/sales/demo"
CORE_PLUGIN: Final = "plugins/core/demo"
ALWAYS_ON_PLUGIN: Final = "plugins/always-on/demo"
SKILL_MD: Final = "skills/a/SKILL.md"
PLAIN: Final = "---\nname: a\ndescription: Does a.\n---\nBody.\n"
FIX: Final = "Move the file or folder to a valid place under plugins/."
VARIANTS: Final = (
    ("Skills", "skills"),
    ("COMMANDS", "commands"),
    ("Agents", "agents"),
    ("Hooks", "hooks"),
    ("Bin", "bin"),
    ("moniTors", "monitors"),
    ("Workflows", "workflows"),
)


def _detail(name: str, folded: str) -> str:
    return f"{name} differs only in letter case from {folded}; rename it"


def _issue(plugin: str, name: str, folded: str) -> DiscoveryIssue:
    return DiscoveryIssue("layout-invalid", f"{plugin}/{name}", _detail(name, folded))


def _write_plugin(root: Path, plugin: str, files: dict[str, str]) -> Path:
    base = root.joinpath(*plugin.split("/"))
    manifest = '{"name": "demo", "version": "1.0.0", "description": "The demo plugin."}'
    for rel, text in {".claude-plugin/plugin.json": manifest, **files}.items():
        target = base.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
    return base


def _discover(root: Path) -> tuple[PluginRecord, ...]:
    ports = Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=None,
        clock=lambda: datetime(2026, 12, 25, tzinfo=UTC),
    )
    return discover_plugins(root, DEFAULT_CONFIG, ports)


def _judge(root: Path) -> tuple[PluginRecord, list[CheckFinding], list[CheckFinding]]:
    """The one record of `root`, what MK-009 says of it and what MK-001 says of its files."""
    records = _discover(root)
    context = make_context(root=root, cfg=DEFAULT_CONFIG, plugins=records, selected=records)
    (record,) = records
    of_files = [
        found
        for found in LayoutCheck().run(context)
        if (found.path or "").startswith(f"{record.path}/")
    ]
    return record, list(CodeComponentsCheck().run(context)), of_files


def _layout_error(plugin: str, name: str, folded: str) -> CheckFinding:
    message = f"the path breaks the plugin layout: {_detail(name, folded)}"
    path = f"{plugin}/{name}"
    return finding("MK-001", Severity.ERROR, message, plugin="demo", path=path, fix=FIX)


@pytest.mark.parametrize(("name", "folded"), VARIANTS, ids=[folded for _, folded in VARIANTS])
def test_a_case_variant_of_a_component_folder_gives_its_issue(name: str, folded: str) -> None:
    assert case_variant_issues(DOMAIN_PLUGIN, ["README.md", name]) == (
        _issue(DOMAIN_PLUGIN, name, folded),
    )


def test_exact_names_and_other_names_give_no_issue() -> None:
    exact = [folded for _, folded in VARIANTS]
    others = [".claude-plugin", "Scripts", "Hooks.json", ".LSP.json", "Hook", "README.md"]
    assert case_variant_issues(DOMAIN_PLUGIN, [*exact, *others]) == ()
    assert case_variant_issues(DOMAIN_PLUGIN, []) == ()


@pytest.mark.parametrize(("name", "folded"), VARIANTS, ids=[folded for _, folded in VARIANTS])
def test_discovery_reports_the_case_variant_in_the_plugin_root(
    tmp_path: Path, name: str, folded: str
) -> None:
    _write_plugin(tmp_path, DOMAIN_PLUGIN, {f"{name}/note.txt": "A note.\n"})
    (record,) = _discover(tmp_path)
    assert _issue(DOMAIN_PLUGIN, name, folded) in record.issues


def test_a_file_named_as_a_case_variant_is_reported_too(tmp_path: Path) -> None:
    _write_plugin(tmp_path, DOMAIN_PLUGIN, {"BIN": "A file.\n"})
    (record,) = _discover(tmp_path)
    assert record.issues == (_issue(DOMAIN_PLUGIN, "BIN", "bin"),)


@pytest.mark.parametrize(
    ("rel", "component"),
    [
        ("Hooks/hooks.json", "hooks-dir"),
        ("Bin/tool.txt", "bin"),
        ("MONITORS/note.txt", "monitors-dir"),
        ("WorkFlows/note.txt", "workflows"),
        ("Hooks.json", "hooks-json"),
        (".LSP.json", "lsp-json"),
    ],
    ids=["hooks-dir", "bin", "monitors-dir", "workflows", "hooks-json", "lsp-json"],
)
def test_a_component_is_detected_in_any_letter_case(
    tmp_path: Path, rel: str, component: str
) -> None:
    _write_plugin(tmp_path, DOMAIN_PLUGIN, {SKILL_MD: PLAIN, rel: "{}\n"})
    record, code, _layout = _judge(tmp_path)
    assert record.code_components == (component,)
    message = f"code component {component} is not allowed at tier domain"
    assert [(found.severity, found.message) for found in code] == [(Severity.ERROR, message)]


def test_a_domain_plugin_with_capital_hooks_gets_mk_001_and_mk_009(tmp_path: Path) -> None:
    _write_plugin(tmp_path, DOMAIN_PLUGIN, {SKILL_MD: PLAIN, "Hooks/hooks.json": "{}\n"})
    record, code, layout = _judge(tmp_path)
    assert record.code_components == ("hooks-dir",)
    assert [found.id for found in code] == ["MK-009"]
    assert layout == [_layout_error(DOMAIN_PLUGIN, "Hooks", "hooks")]


@pytest.mark.parametrize("plugin", [CORE_PLUGIN, ALWAYS_ON_PLUGIN], ids=["core", "always-on"])
def test_a_case_variant_is_refused_in_the_other_tiers(tmp_path: Path, plugin: str) -> None:
    _write_plugin(tmp_path, plugin, {SKILL_MD: PLAIN, "Bin/tool.txt": "A tool.\n"})
    record, _code, layout = _judge(tmp_path)
    assert record.code_components == ("bin",)
    assert layout == [_layout_error(plugin, "Bin", "bin")]

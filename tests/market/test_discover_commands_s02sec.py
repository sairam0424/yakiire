"""Command files are read for frontmatter hooks, and a frontmatter that cannot be read is named.

A command file takes the same frontmatter as a skill, so a `hooks` key in `commands/**/*.md` is
code in the plugin. In a tier that forbids code, MK-009 refuses a skill, agent or command file
whose block cannot be read, and MK-001 names that file and the real cause.

Mutants this module is written to catch: command files left out of the hook files, subfolders of
`commands/` not walked, a `.md` suffix matched with case, no issue for an unreadable block, and
the issue added in every tier.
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
from yakiire.market.surfaces import unreadable_frontmatter_issues

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

DOMAIN_PLUGIN: Final = "plugins/domain/sales/demo"
CORE_PLUGIN: Final = "plugins/core/demo"
SKILL_MD: Final = "skills/a/SKILL.md"
AGENT_MD: Final = "agents/helper.md"
COMMAND_MD: Final = "commands/deploy.md"
NESTED_COMMAND_MD: Final = "commands/a/b/deploy.MD"
PLAIN: Final = "---\nname: a\ndescription: Does a.\n---\nBody.\n"
HOOKS: Final = "---\ndescription: Deploys.\nhooks: {PreToolUse: []}\n---\nBody.\n"
# A common way to write a command hint, which is not YAML.
UNREADABLE: Final = "---\nargument-hint: [a] [b]\n---\nBody.\n"

DETAIL: Final = (
    "the frontmatter cannot be read (not closed, too large or not YAML), "
    "so hooks cannot be ruled out"
)
MESSAGE: Final = f"the path breaks the plugin layout: {DETAIL}"
REFUSAL: Final = (Severity.ERROR, "code component frontmatter-hooks is not allowed at tier domain")


def _write_plugin(root: Path, plugin: str, files: dict[str, str]) -> Path:
    base = root.joinpath(*plugin.split("/"))
    manifest = '{"name": "demo", "version": "1.0.0", "description": "The demo plugin."}'
    for rel, text in {".claude-plugin/plugin.json": manifest, SKILL_MD: PLAIN, **files}.items():
        target = base.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
    return base


def _judge(root: Path) -> tuple[PluginRecord, list[CheckFinding], list[CheckFinding]]:
    """The one record of `root`, what MK-009 says of it and what MK-001 says of its files."""
    ports = Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=None,
        clock=lambda: datetime(2026, 12, 25, tzinfo=UTC),
    )
    records = discover_plugins(root, DEFAULT_CONFIG, ports)
    context = make_context(root=root, cfg=DEFAULT_CONFIG, plugins=records, selected=records)
    (record,) = records
    of_files = [
        found
        for found in LayoutCheck().run(context)
        if (found.path or "").startswith(f"{record.path}/")
    ]
    return record, list(CodeComponentsCheck().run(context)), of_files


def _refusals(findings: list[CheckFinding]) -> list[tuple[Severity, str]]:
    return [(found.severity, found.message) for found in findings]


@pytest.mark.parametrize("rel", [COMMAND_MD, NESTED_COMMAND_MD], ids=["flat", "nested-upper"])
def test_a_command_with_hooks_is_a_code_component(tmp_path: Path, rel: str) -> None:
    _write_plugin(tmp_path, DOMAIN_PLUGIN, {rel: HOOKS})
    record, code, layout = _judge(tmp_path)
    assert record.code_components == ("frontmatter-hooks",)
    assert _refusals(code) == [REFUSAL]
    assert layout == []


def test_commands_without_hooks_give_nothing(tmp_path: Path) -> None:
    files = {
        "commands/bare.md": "Deploy it.\nhooks: {}\n",
        "commands/a/plain.md": "---\ndescription: Deploys.\n---\nBody.\n",
        "commands/notes.txt": HOOKS,
    }
    _write_plugin(tmp_path, DOMAIN_PLUGIN, files)
    record, code, layout = _judge(tmp_path)
    assert record.code_components == ()
    assert code == []
    assert layout == []


@pytest.mark.parametrize(
    "rel",
    [COMMAND_MD, NESTED_COMMAND_MD, SKILL_MD, AGENT_MD],
    ids=["command", "nested-command", "skill", "agent"],
)
def test_a_domain_file_with_unreadable_frontmatter_is_named(tmp_path: Path, rel: str) -> None:
    _write_plugin(tmp_path, DOMAIN_PLUGIN, {rel: UNREADABLE})
    record, code, layout = _judge(tmp_path)
    path = f"{DOMAIN_PLUGIN}/{rel}"
    assert record.code_components == ("frontmatter-hooks",)
    assert _refusals(code) == [REFUSAL]
    assert DiscoveryIssue("layout-invalid", path, DETAIL) in record.issues
    fix = "Move the file or folder to a valid place under plugins/."
    assert layout == [finding("MK-001", Severity.ERROR, MESSAGE, plugin="demo", path=path, fix=fix)]


@pytest.mark.parametrize("rel", [COMMAND_MD, SKILL_MD, AGENT_MD], ids=["command", "skill", "agent"])
def test_a_tier_that_allows_code_gets_no_issue(tmp_path: Path, rel: str) -> None:
    _write_plugin(tmp_path, CORE_PLUGIN, {rel: UNREADABLE})
    record, code, layout = _judge(tmp_path)
    assert record.code_components == ("frontmatter-hooks",)
    assert record.issues == ()
    assert code == []
    assert layout == []


def test_a_link_below_commands_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "deploy.md").write_text(HOOKS, encoding="utf-8")
    root = tmp_path / "repo"
    base = _write_plugin(root, DOMAIN_PLUGIN, {"commands/plain.md": "Body.\n"})
    (base / "commands" / "linked").symlink_to(outside, target_is_directory=True)
    (base / "commands" / "linked.md").symlink_to(outside / "deploy.md")
    record, code, _layout = _judge(root)
    assert record.code_components == ()
    assert code == []
    assert record.symlinks == ("commands/linked", "commands/linked.md")


def test_each_path_gets_one_layout_issue_with_the_fixed_detail() -> None:
    assert unreadable_frontmatter_issues(path for path in ("one.md", "two.md")) == (
        DiscoveryIssue("layout-invalid", "one.md", DETAIL),
        DiscoveryIssue("layout-invalid", "two.md", DETAIL),
    )
    assert unreadable_frontmatter_issues(()) == ()

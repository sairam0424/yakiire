"""A `plugin.json` that names its own component paths is refused in every tier.

Claude Code loads the skills, commands, agents and workflows that a `skills`, `commands`,
`agents` or `workflows` key of `plugin.json` points at. No check reads such a path (discovery
reads default folders, and sees a `workflows/` folder by its name), so what is under it would be
published unjudged. The key itself is therefore an MK-001 error, whatever its value.
`ALLOWED_TOP_LEVEL_KEYS` and MK-004 are not changed.

Mutants this module is written to catch: `custom_path_issues` returning nothing, only `commands`
looked for, `workflows` left out of the keys, and a key reported only when its value is a string.
"""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import make_context
from tests.market.support.fakes import FakeInspector, FakeScanner
from yakiire.market import surfaces
from yakiire.market.checks.layout import LayoutCheck
from yakiire.market.checks.manifest import ManifestCheck
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.models import DiscoveryIssue
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, Severity, finding

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

DOMAIN_PLUGIN: Final = "plugins/domain/sales/demo"
CORE_PLUGIN: Final = "plugins/core/demo"
ALWAYS_ON_PLUGIN: Final = "plugins/always-on/demo"
PLUGINS: Final = (DOMAIN_PLUGIN, CORE_PLUGIN, ALWAYS_ON_PLUGIN)
TIER_IDS: Final = ("domain", "core", "always-on")
KEYS: Final = ("skills", "commands", "agents", "workflows")
PLAIN: Final = "---\nname: a\ndescription: Does a.\n---\nBody.\n"
FIX: Final = "Move the file or folder to a valid place under plugins/."
BASE_MANIFEST: Final[Mapping[str, object]] = {
    "name": "demo",
    "version": "1.0.0",
    "description": "The demo plugin.",
}
SHAPES: Final[tuple[object, ...]] = (
    "./extra/",
    ["./extra/", "./more/"],
    {"run": {"source": "./extra/run.md"}},
)
SHAPE_IDS: Final = ("string", "list", "object")


def _detail(key: str) -> str:
    return (
        f"plugin.json sets {key}, a custom component path that no check reads; "
        "keep the default folder"
    )


def _issue(plugin: str, key: str) -> DiscoveryIssue:
    return DiscoveryIssue("layout-invalid", f"{plugin}/.claude-plugin/plugin.json", _detail(key))


def _layout_error(plugin: str, key: str) -> CheckFinding:
    message = f"the path breaks the plugin layout: {_detail(key)}"
    path = f"{plugin}/.claude-plugin/plugin.json"
    return finding("MK-001", Severity.ERROR, message, plugin="demo", path=path, fix=FIX)


def _judge(
    root: Path, plugin: str, extra: Mapping[str, object]
) -> tuple[list[CheckFinding], list[CheckFinding]]:
    """What MK-001 says of the files of the one plugin, and what MK-004 says, with `extra` keys."""
    base = root.joinpath(*plugin.split("/"))
    files = {
        ".claude-plugin/plugin.json": json.dumps({**BASE_MANIFEST, **extra}),
        "skills/a/SKILL.md": PLAIN,
    }
    for rel, text in files.items():
        target = base.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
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
    return of_files, list(ManifestCheck().run(context))


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize(
    "value",
    [*SHAPES, "", [], None, False],
    ids=[*SHAPE_IDS, "empty-string", "empty-list", "null", "false"],
)
def test_the_key_gives_one_issue_whatever_its_value(key: str, value: object) -> None:
    manifest = {**BASE_MANIFEST, key: value}
    assert surfaces.custom_path_issues(DOMAIN_PLUGIN, manifest) == (_issue(DOMAIN_PLUGIN, key),)


def test_every_key_present_gives_its_own_issue() -> None:
    manifest = {"workflows": "./w/", "agents": "./a/", "commands": "./c/", "skills": "./s/"}
    expected = tuple(_issue(CORE_PLUGIN, key) for key in KEYS)
    assert surfaces.custom_path_issues(CORE_PLUGIN, manifest) == expected


def test_a_manifest_without_the_keys_or_unread_gives_no_issue() -> None:
    others = {**BASE_MANIFEST, "keywords": list(KEYS), "metadata": {"skills": "./extra/"}}
    assert surfaces.custom_path_issues(DOMAIN_PLUGIN, others) == ()
    assert surfaces.custom_path_issues(DOMAIN_PLUGIN, {}) == ()
    assert surfaces.custom_path_issues(DOMAIN_PLUGIN, None) == ()


@pytest.mark.parametrize("plugin", PLUGINS, ids=TIER_IDS)
@pytest.mark.parametrize("value", SHAPES, ids=SHAPE_IDS)
@pytest.mark.parametrize("key", KEYS)
def test_the_key_is_one_mk_001_error_in_every_tier(
    tmp_path: Path, key: str, value: object, plugin: str
) -> None:
    layout, _manifest = _judge(tmp_path, plugin, {key: value})
    assert layout == [_layout_error(plugin, key)]


@pytest.mark.parametrize("plugin", PLUGINS, ids=TIER_IDS)
def test_a_plugin_without_the_keys_has_no_mk_001_error(tmp_path: Path, plugin: str) -> None:
    layout, _manifest = _judge(tmp_path, plugin, {})
    assert layout == []


@pytest.mark.parametrize("value", SHAPES, ids=SHAPE_IDS)
@pytest.mark.parametrize("key", KEYS)
def test_mk_004_adds_no_finding_for_the_key(tmp_path: Path, key: str, value: object) -> None:
    _layout, without = _judge(tmp_path / "without", DOMAIN_PLUGIN, {})
    _layout, with_key = _judge(tmp_path / "with", DOMAIN_PLUGIN, {key: value})
    assert with_key == without

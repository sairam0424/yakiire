"""MK-004 manifest and the strict `plugin.json` reader.

What is pinned here: the reader refuses a link (file or folder), a folder, a file over the cap,
duplicate keys, `NaN`, `Infinity`, an overflowing number, bad UTF-8 and a top level that is not an
object, and its error text never holds content or a path; the check accepts a manifest with every
required and optional key valid and reports each problem of a bad one (names, reserved names and
prefixes, versions, description, author, license, keywords, dependencies, metadata, experimental,
unknown top-level keys); what discovery already reports (`manifest-*`, `name-too-long`) comes out
once and is not derived again; the two fixture trees are clean for this rule.

The key set of platform fact claude-skills-plugins-marketplace-13 and the reserved names are held
here as literal copies, so a change of the module's set is seen.

Mutants this module is written to catch: `cc-plugin-` dropped from the reserved prefixes, version
`1.0.0-rc1` accepted, unknown top-level keys allowed, and a reader that follows a symlink.
"""

import json
import os
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import make_context
from tests.market.support.fakes import FakeInspector, FakeScanner
from tests.market.support.records import make_record
from yakiire.market.checks import registry
from yakiire.market.checks.issues import issue_findings
from yakiire.market.checks.manifest import (
    ALLOWED_TOP_LEVEL_KEYS,
    RESERVED_NAMES,
    RESERVED_PREFIXES,
    ManifestCheck,
)
from yakiire.market.ci_model import Check, CheckContext
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.manifest_file import ManifestRead, read_plugin_manifest
from yakiire.market.models import DiscoveryIssue
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, Severity

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PLUGIN: Final = "plugins/core/demo"
MANIFEST_PATH: Final = f"{PLUGIN}/.claude-plugin/plugin.json"
CAP: Final = 4096
GOOD: Final[Mapping[str, object]] = MappingProxyType(
    {
        "name": "demo",
        "version": "1.0.0",
        "description": "The demo plugin.",
        "author": {"name": "Platform"},
        "license": "Apache-2.0",
    }
)

# A literal copy of the fixed key set (platform fact claude-skills-plugins-marketplace-13).
LITERAL_TOP_LEVEL_KEYS: Final = frozenset(
    {
        "$schema",
        "name",
        "displayName",
        "version",
        "description",
        "author",
        "homepage",
        "repository",
        "license",
        "keywords",
        "metadata",
        "defaultEnabled",
        "engines",
        "dependencies",
        "network",
        "userConfig",
        "channels",
        "skills",
        "commands",
        "agents",
        "hooks",
        "mcpServers",
        "lspServers",
        "outputStyles",
        "workflows",
        "experimental",
    }
)
LITERAL_RESERVED_NAMES: Final = frozenset(
    {"claude", "anthropic", "anthropics", "claude-code", "claude-mods"}
)
LITERAL_RESERVED_PREFIXES: Final = ("claude-", "anthropic-", "anthropics-", "cc-plugin-")
CHECKED_KEYS: Final = frozenset(
    {
        "name",
        "version",
        "description",
        "author",
        "license",
        "keywords",
        "metadata",
        "dependencies",
        "experimental",
    }
)
FIXTURE_ROOT: Final = Path(__file__).parent / "fixtures"


def _plugin_dir(root: Path) -> Path:
    return root.joinpath(*PLUGIN.split("/"))


def _write(root: Path, manifest: object) -> Path:
    folder = _plugin_dir(root) / ".claude-plugin"
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / "plugin.json"
    if isinstance(manifest, bytes):
        target.write_bytes(manifest)
    elif isinstance(manifest, str):
        target.write_text(manifest, encoding="utf-8")
    else:
        target.write_text(json.dumps(manifest, default=dict), encoding="utf-8")
    return target


def _with(**changes: object) -> dict[str, object]:
    return {**GOOD, **changes}


def _without(*keys: str) -> dict[str, object]:
    return {key: value for key, value in GOOD.items() if key not in keys}


def _run(root: Path, manifest: object, **record_changes: object) -> list[CheckFinding]:
    _write(root, manifest)
    record = make_record(**record_changes)
    context = make_context(root=root, plugins=(record,), selected=(record,))
    return list(ManifestCheck().run(context))


def _messages(found: list[CheckFinding]) -> list[str]:
    return [item.message for item in found]


def _discovered(root: Path) -> CheckContext:
    ports = Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=None,
        clock=lambda: datetime(2026, 12, 20, tzinfo=UTC),
    )
    records = discover_plugins(root, DEFAULT_CONFIG, ports)
    return make_context(root=root, plugins=records, selected=records)


# --- the reader ---------------------------------------------------------------------------------


def test_a_plain_manifest_is_read_as_a_read_only_object(tmp_path: Path) -> None:
    _write(tmp_path, GOOD)
    read = read_plugin_manifest(_plugin_dir(tmp_path), max_bytes=CAP)
    assert read.error is None
    assert read.data is not None
    assert dict(read.data) == dict(GOOD)
    assert not hasattr(read.data, "__setitem__")


def test_a_file_exactly_at_the_cap_is_read_and_one_byte_more_is_refused(tmp_path: Path) -> None:
    text = json.dumps(dict(GOOD))
    _write(tmp_path, text)
    size = len(text.encode("utf-8"))
    assert read_plugin_manifest(_plugin_dir(tmp_path), max_bytes=size).data is not None
    refused = read_plugin_manifest(_plugin_dir(tmp_path), max_bytes=size - 1)
    assert refused.data is None
    assert refused.error == f"plugin.json: file is larger than {size - 1} bytes"


@pytest.mark.parametrize(
    ("content", "phrase"),
    [
        ('{"a": 1, "a": 2}', "has a duplicate key"),
        ('{"a": {"b": 1, "b": 2}}', "has a duplicate key"),
        ('{"a": NaN}', "not finite"),
        ('{"a": Infinity}', "not finite"),
        ('{"a": -Infinity}', "not finite"),
        ('{"a": 1e999}', "not finite"),
        ("[1, 2]", "is not a JSON object"),
        ('"text"', "is not a JSON object"),
        ("{", "is not valid JSON"),
        ("", "is not valid JSON"),
        (b"\xff\xfe\x00", "is not valid UTF-8 text"),
        ('{"a": ' + "[" * 100000 + "]" * 100000 + "}", "plugin.json is"),
    ],
)
def test_a_manifest_that_is_not_strict_json_is_refused(
    tmp_path: Path, content: str | bytes, phrase: str
) -> None:
    _write(tmp_path, content)
    read = read_plugin_manifest(_plugin_dir(tmp_path), max_bytes=1_000_000)
    assert read.data is None
    assert read.error is not None
    assert phrase in read.error
    assert read.error.startswith("plugin.json ")


def test_the_error_text_never_holds_content_or_the_path(tmp_path: Path) -> None:
    _write(tmp_path, '{"TOPSECRET-KEY": "TOPSECRET-VALUE", "TOPSECRET-KEY": 1}')
    read = read_plugin_manifest(_plugin_dir(tmp_path), max_bytes=CAP)
    assert read.error is not None
    assert "TOPSECRET" not in read.error
    assert str(tmp_path) not in read.error


def test_a_missing_file_and_a_missing_folder_are_refused(tmp_path: Path) -> None:
    plugin_dir = _plugin_dir(tmp_path)
    plugin_dir.mkdir(parents=True)
    missing_folder = read_plugin_manifest(plugin_dir, max_bytes=CAP)
    assert missing_folder.error == "plugin.json: file does not exist"
    (plugin_dir / ".claude-plugin").mkdir()
    missing_file = read_plugin_manifest(plugin_dir, max_bytes=CAP)
    assert missing_file.error == "plugin.json: file does not exist"


def test_a_folder_in_place_of_the_file_is_refused(tmp_path: Path) -> None:
    (_plugin_dir(tmp_path) / ".claude-plugin" / "plugin.json").mkdir(parents=True)
    read = read_plugin_manifest(_plugin_dir(tmp_path), max_bytes=CAP)
    assert read.data is None
    assert read.error == "plugin.json: file is not a regular file"


def test_a_symlinked_plugin_json_is_refused_even_when_it_points_at_a_valid_file(
    tmp_path: Path,
) -> None:
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(json.dumps(dict(GOOD)), encoding="utf-8")
    folder = _plugin_dir(tmp_path) / ".claude-plugin"
    folder.mkdir(parents=True)
    os.symlink(elsewhere, folder / "plugin.json")
    read = read_plugin_manifest(_plugin_dir(tmp_path), max_bytes=CAP)
    assert read.data is None
    assert read.error == "plugin.json: file is not a regular file"


def test_a_symlinked_claude_plugin_folder_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real-folder"
    real.mkdir()
    (real / "plugin.json").write_text(json.dumps(dict(GOOD)), encoding="utf-8")
    plugin_dir = _plugin_dir(tmp_path)
    plugin_dir.mkdir(parents=True)
    os.symlink(real, plugin_dir / ".claude-plugin")
    read = read_plugin_manifest(plugin_dir, max_bytes=CAP)
    assert read.data is None
    assert read.error == ".claude-plugin is not a real folder"


def test_a_manifest_read_holds_exactly_one_of_data_and_error() -> None:
    assert ManifestRead(MappingProxyType({}), None).error is None
    assert ManifestRead(None, "plugin.json is not valid JSON").data is None
    with pytest.raises(ValueError, match="exactly one"):
        ManifestRead(None, None)
    with pytest.raises(ValueError, match="exactly one"):
        ManifestRead(MappingProxyType({}), "also an error")


# --- the sets and the registration --------------------------------------------------------------


def test_the_key_sets_are_the_fixed_ones() -> None:
    assert ALLOWED_TOP_LEVEL_KEYS == LITERAL_TOP_LEVEL_KEYS
    assert len(LITERAL_TOP_LEVEL_KEYS) == 26
    assert RESERVED_NAMES == LITERAL_RESERVED_NAMES
    assert RESERVED_PREFIXES == LITERAL_RESERVED_PREFIXES


def test_the_check_is_mk_004_and_is_registered() -> None:
    check = ManifestCheck()
    assert (check.id, check.name) == ("MK-004", "manifest")
    assert isinstance(check, Check)
    assert "MK-004" in {registered.id for registered in registry.all_checks()}


# --- valid manifests ----------------------------------------------------------------------------


def test_the_required_keys_alone_pass(tmp_path: Path) -> None:
    assert _run(tmp_path, GOOD) == []


def test_every_optional_key_valid_passes(tmp_path: Path) -> None:
    manifest = _with(
        keywords=["data", "sql"],
        dependencies=["helper@acme", {"name": "other", "marketplace": "acme", "version": "^1"}],
        metadata={"maintainers": ["@alice", "@acme/reviewers", "alice@example.com"]},
        experimental={"themes": ["dark"], "monitors": {}, "evals": "evals/run.json"},
    )
    assert _run(tmp_path, manifest) == []


@pytest.mark.parametrize("key", sorted(LITERAL_TOP_LEVEL_KEYS - CHECKED_KEYS))
def test_every_other_key_of_the_fixed_set_is_accepted(tmp_path: Path, key: str) -> None:
    assert _run(tmp_path, _with(**{key: "any value"})) == []


# --- missing required keys ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "phrase"),
    [
        ("name", "has no name"),
        ("version", "has no version"),
        ("description", "has no description"),
        ("author", "has no author.name"),
        ("license", "has no license"),
    ],
)
def test_a_missing_required_key_is_one_error(tmp_path: Path, key: str, phrase: str) -> None:
    found = _run(tmp_path, _without(key))
    assert [(item.id, item.severity) for item in found] == [("MK-004", Severity.ERROR)]
    assert phrase in found[0].message


# --- names --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "phrase"),
    [
        ("a" * 65, "longer than 64 characters"),
        ("Demo", "not lowercase kebab-case"),
        ("-demo", "not lowercase kebab-case"),
        ("demo-", "not lowercase kebab-case"),
        ("de--mo", "not lowercase kebab-case"),
        ("de_mo", "not lowercase kebab-case"),
        ("de mo", "not lowercase kebab-case"),
        ("d\u00e9mo", "not lowercase kebab-case"),
    ],
)
def test_a_bad_name_is_one_error(tmp_path: Path, name: str, phrase: str) -> None:
    found = _run(tmp_path, _with(name=name), dir_name=name)
    assert len(found) == 1
    assert phrase in found[0].message


def test_an_empty_name_is_one_error(tmp_path: Path) -> None:
    found = _run(tmp_path, _with(name=""))
    assert _messages(found) == ["name must not be empty"]


def test_a_name_of_exactly_64_characters_passes(tmp_path: Path) -> None:
    name = "a" * 64
    assert _run(tmp_path, _with(name=name), dir_name=name) == []


def test_a_name_that_differs_from_the_folder_is_an_error(tmp_path: Path) -> None:
    found = _run(tmp_path, _with(name="other"))
    assert len(found) == 1
    assert "differs from the folder name 'demo'" in found[0].message


@pytest.mark.parametrize("name", sorted(RESERVED_NAMES))
def test_every_reserved_name_is_one_error(tmp_path: Path, name: str) -> None:
    found = _run(tmp_path, _with(name=name), dir_name=name)
    assert len(found) == 1
    assert "is a reserved name" in found[0].message


@pytest.mark.parametrize("prefix", ["claude-", "anthropic-", "anthropics-", "cc-plugin-"])
def test_every_reserved_prefix_is_one_error(tmp_path: Path, prefix: str) -> None:
    name = f"{prefix}tools"
    found = _run(tmp_path, _with(name=name), dir_name=name)
    assert len(found) == 1
    assert f"reserved prefix {prefix}" in found[0].message


@pytest.mark.parametrize("name", ["claudette", "my-claude", "ccplugin-x", "cc-plugins", "claude2"])
def test_names_that_only_look_reserved_pass(tmp_path: Path, name: str) -> None:
    assert _run(tmp_path, _with(name=name), dir_name=name) == []


def test_a_reserved_name_in_capitals_is_reported_as_reserved_too(tmp_path: Path) -> None:
    found = _run(tmp_path, _with(name="Claude"), dir_name="Claude")
    assert any("is a reserved name" in message for message in _messages(found))


# --- versions, description, author, license -----------------------------------------------------


@pytest.mark.parametrize("version", ["1.0.0", "0.0.1", "10.20.30", "999999999.0.0", "0.0.0"])
def test_a_strict_version_passes(tmp_path: Path, version: str) -> None:
    assert _run(tmp_path, _with(version=version)) == []


@pytest.mark.parametrize(
    "version",
    [
        "1.0",
        "01.0.0",
        "1.00.0",
        "1.0.0-rc1",
        "1.0.0+b",
        "1.0.0.0",
        "v1.0.0",
        "1.0.1000000000",
        " 1.0.0",
        "1.0.0\n",
        "1.-1.0",
        "\u0661.0.0",
        "",
    ],
)
def test_a_version_that_is_not_strict_x_y_z_is_one_error(tmp_path: Path, version: str) -> None:
    found = _run(tmp_path, _with(version=version))
    assert len(found) == 1
    assert found[0].message.startswith("version must be X.Y.Z")


@pytest.mark.parametrize("description", ["x", "x" * 280, "A plugin. With text."])
def test_a_description_of_1_to_280_characters_passes(tmp_path: Path, description: str) -> None:
    assert _run(tmp_path, _with(description=description)) == []


@pytest.mark.parametrize("description", ["", "   ", "x" * 281])
def test_a_description_outside_1_to_280_characters_is_one_error(
    tmp_path: Path, description: str
) -> None:
    found = _run(tmp_path, _with(description=description))
    assert _messages(found) == ["description must have 1 to 280 characters"]


@pytest.mark.parametrize("author", [{"name": "A"}, {"name": "x" * 80}, {"name": "A", "url": "u"}])
def test_an_author_with_a_name_passes(tmp_path: Path, author: object) -> None:
    assert _run(tmp_path, _with(author=author)) == []


@pytest.mark.parametrize(
    ("author", "phrase"),
    [
        ("Platform", "author must be an object with a name"),
        (["Platform"], "author must be an object with a name"),
        (None, "author must be an object with a name"),
        ({}, "author.name must have 1 to 80 characters"),
        ({"name": ""}, "author.name must have 1 to 80 characters"),
        ({"name": "  "}, "author.name must have 1 to 80 characters"),
        ({"name": "x" * 81}, "author.name must have 1 to 80 characters"),
        ({"name": 5}, "author.name must have 1 to 80 characters"),
        ({"email": "a@b.co"}, "author.name must have 1 to 80 characters"),
    ],
)
def test_a_bad_author_is_one_error(tmp_path: Path, author: object, phrase: str) -> None:
    found = _run(tmp_path, _with(author=author))
    assert _messages(found) == [phrase]


@pytest.mark.parametrize(
    "license_text",
    [
        "Apache-2.0",
        "MIT",
        "MIT OR Apache-2.0",
        "Apache-2.0 AND MIT",
        "GPL-2.0-only WITH Classpath-exception-2.0",
        "GPL-3.0+",
        "LicenseRef-acme-internal-1",
        "MIT OR Apache-2.0 OR BSD-3-Clause",
    ],
)
def test_an_spdx_shaped_license_passes(tmp_path: Path, license_text: str) -> None:
    assert _run(tmp_path, _with(license=license_text)) == []


@pytest.mark.parametrize(
    "license_text",
    [
        "",
        "see LICENSE file",
        "MIT OR",
        "OR MIT",
        "mit or apache-2.0",
        "MIT  OR Apache-2.0",
        "(MIT)",
        "MIT/Apache-2.0",
        "-MIT",
        "a" * 65,
        " MIT",
        "MIT\n",
        "MIT AND " * 40 + "MIT",
    ],
)
def test_a_license_that_is_not_spdx_shaped_is_one_error(tmp_path: Path, license_text: str) -> None:
    found = _run(tmp_path, _with(license=license_text))
    assert _messages(found) == ["license is not an SPDX expression or a LicenseRef-* id"]


# --- the optional keys --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "keywords",
    ["data", 3, {"a": "b"}, ["x"] * 21, [""], ["x" * 41], [1], ["ok", None]],
)
def test_bad_keywords_are_one_error(tmp_path: Path, keywords: object) -> None:
    found = _run(tmp_path, _with(keywords=keywords))
    assert len(found) == 1
    assert found[0].message.startswith("keywords must be a list of at most 20 texts")


@pytest.mark.parametrize("keywords", [[], ["x"] * 20, ["x" * 40]])
def test_keywords_within_the_limits_pass(tmp_path: Path, keywords: object) -> None:
    assert _run(tmp_path, _with(keywords=keywords)) == []


def test_a_dependency_object_with_a_non_text_part_is_an_error(tmp_path: Path) -> None:
    manifest = _with(
        dependencies=[{"name": "a", "version": 1}, "b", {"name": "c", "marketplace": ["m"]}]
    )
    found = _run(tmp_path, manifest)
    assert sorted(_messages(found)) == [
        "dependencies[0].version must be text",
        "dependencies[2].marketplace must be text",
    ]


def test_a_dependencies_value_of_the_wrong_shape_is_left_to_discovery(tmp_path: Path) -> None:
    assert _run(tmp_path, _with(dependencies="helper")) == []


@pytest.mark.parametrize("metadata", ["text", ["list"], 3, None])
def test_metadata_that_is_not_an_object_is_one_error(tmp_path: Path, metadata: object) -> None:
    found = _run(tmp_path, _with(metadata=metadata))
    assert _messages(found) == ["metadata must be an object"]


def test_each_maintainer_that_is_not_an_owner_token_is_one_error(tmp_path: Path) -> None:
    maintainers = ["@alice", "alice", "@acme/x", "", "x y", "bob@example.com"]
    found = _run(tmp_path, _with(metadata={"maintainers": maintainers}))
    assert sorted(_messages(found)) == [
        "metadata.maintainers[1] is not an owner token",
        "metadata.maintainers[3] is not an owner token",
        "metadata.maintainers[4] is not an owner token",
    ]


def test_maintainers_of_the_wrong_shape_are_left_to_discovery(tmp_path: Path) -> None:
    assert _run(tmp_path, _with(metadata={"maintainers": "@alice"})) == []
    assert _run(tmp_path, _with(metadata={"maintainers": [1, 2]})) == []


def test_metadata_may_hold_other_keys(tmp_path: Path) -> None:
    assert _run(tmp_path, _with(metadata={"tier": "core", "note": 3})) == []


@pytest.mark.parametrize(
    ("experimental", "phrase"),
    [
        ("text", "experimental must be an object"),
        (["themes"], "experimental must be an object"),
        ({"evals": 3}, "experimental.evals must be text"),
        ({"evals": ["a"]}, "experimental.evals must be text"),
        ({"other": 1}, "experimental has the unknown key 'other'"),
    ],
)
def test_bad_experimental_is_one_error(tmp_path: Path, experimental: object, phrase: str) -> None:
    found = _run(tmp_path, _with(experimental=experimental))
    assert _messages(found) == [phrase]


# --- unknown keys -------------------------------------------------------------------------------


def test_an_unknown_top_level_key_is_an_error_that_names_it(tmp_path: Path) -> None:
    found = _run(tmp_path, _with(frobnicate=True))
    assert _messages(found) == ["plugin.json has the unknown top-level key 'frobnicate'"]


def test_a_top_level_maintainers_key_is_unknown(tmp_path: Path) -> None:
    found = _run(tmp_path, _with(maintainers=["@alice"]))
    assert len(found) == 1
    assert "unknown top-level key 'maintainers'" in found[0].message


def test_a_long_unknown_key_is_cut_short_in_the_message(tmp_path: Path) -> None:
    found = _run(tmp_path, _with(**{"k" * 300: 1}))
    assert len(found) == 1
    assert "k" * 41 not in found[0].message


# --- the shape of the findings, scope and the cap -----------------------------------------------


def test_every_finding_is_a_repo_relative_error_of_the_plugin(tmp_path: Path) -> None:
    manifest = _with(version="1.0", description="", extra=1, license="see file")
    found = _run(tmp_path, manifest)
    assert len(found) == 4
    for item in found:
        assert item.id == "MK-004"
        assert item.severity is Severity.ERROR
        assert not item.skipped
        assert item.plugin == "demo"
        assert item.path == MANIFEST_PATH
        assert item.fix


def test_only_the_selected_plugins_are_read(tmp_path: Path) -> None:
    _write(tmp_path, _with(version="not-a-version"))
    record = make_record()
    context = make_context(root=tmp_path, plugins=(record,), selected=())
    assert ManifestCheck().run(context) == ()


def test_a_manifest_over_the_configured_cap_is_one_error_with_fixed_text(tmp_path: Path) -> None:
    _write(tmp_path, _with(description="x" * 200))
    cfg = replace(DEFAULT_CONFIG, limits=replace(DEFAULT_CONFIG.limits, max_config_bytes=64))
    record = make_record()
    context = make_context(root=tmp_path, cfg=cfg, plugins=(record,), selected=(record,))
    found = list(ManifestCheck().run(context))
    assert _messages(found) == ["plugin.json: file is larger than 64 bytes"]
    assert found[0].path == MANIFEST_PATH


# --- what discovery already says is said once ---------------------------------------------------


def test_a_missing_manifest_gives_only_the_discovery_finding(tmp_path: Path) -> None:
    _plugin_dir(tmp_path).mkdir(parents=True)
    context = _discovered(tmp_path)
    found = list(ManifestCheck().run(context))
    assert found == list(issue_findings(context.selected[0], "MK-004"))
    assert _messages(found) == ["the plugin has no .claude-plugin/plugin.json"]


def test_a_name_that_is_not_text_gives_only_the_discovery_finding(tmp_path: Path) -> None:
    _write(tmp_path, _with(name=5))
    context = _discovered(tmp_path)
    found = list(ManifestCheck().run(context))
    assert _messages(found) == ["plugin.json has an invalid key: name"]


def test_a_nan_manifest_gives_only_the_discovery_finding(tmp_path: Path) -> None:
    _write(tmp_path, '{"name": "demo", "version": NaN}')
    context = _discovered(tmp_path)
    found = list(ManifestCheck().run(context))
    assert len(found) == 1
    assert found[0].message.startswith("plugin.json has an invalid key")


def test_maintainers_that_are_not_a_list_give_only_the_discovery_finding(tmp_path: Path) -> None:
    _write(tmp_path, _with(metadata={"maintainers": "@alice"}))
    found = list(ManifestCheck().run(_discovered(tmp_path)))
    assert _messages(found) == ["plugin.json has an invalid key: maintainers"]


def test_a_number_that_overflows_is_reported_here_because_discovery_reads_it(
    tmp_path: Path,
) -> None:
    _write(tmp_path, '{"name": "demo", "version": "1.0.0", "x": 1e999}')
    context = _discovered(tmp_path)
    assert context.selected[0].issues == ()
    found = list(ManifestCheck().run(context))
    assert _messages(found) == ["plugin.json has a number that is not finite"]


def test_a_discovery_issue_and_a_key_problem_are_both_reported(tmp_path: Path) -> None:
    issue = DiscoveryIssue("manifest-invalid", MANIFEST_PATH, "license")
    _write(tmp_path, _with(license=3, version="1.0"))
    record = make_record(issues=(issue,))
    context = make_context(root=tmp_path, plugins=(record,), selected=(record,))
    found = list(ManifestCheck().run(context))
    assert sorted(_messages(found)) == [
        "plugin.json has an invalid key: license",
        "version must be X.Y.Z: whole numbers without leading zeros and no suffix",
    ]


@pytest.mark.parametrize("tree", ["market-clean", "market-min"])
def test_the_fixture_trees_are_clean_for_this_rule(tree: str) -> None:
    context = _discovered(FIXTURE_ROOT / tree)
    assert len(context.selected) == 2
    assert ManifestCheck().run(context) == ()

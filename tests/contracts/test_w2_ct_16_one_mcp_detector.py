"""CT-16: the marketplace check, the installer and the scanner agree about MCP surfaces.

Each of the three is run on the same plugin tree, and what it reports is compared with what
`core.mcpsurfaces.find_mcp_surfaces` says about that tree. Nothing here lists the ban ids by
hand: a detector row added at test time must reach all of them with no change anywhere else.
The lint side of the same rule is in `test_ic_01_one_mcp_detector.py`.
"""

import ast
import fnmatch
import json
import re
import shutil
import warnings
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, Literal

import pytest
from typer.testing import CliRunner

from tests.contracts.helpers_a import install_detector_spy
from tests.market.support import fixtures, injections, prworld
from tests.support.paths import SRC
from yakiire.core import mcpsurfaces
from yakiire.core.mcpsurfaces import _Detector, _Entry, error_surfaces, find_mcp_surfaces
from yakiire.install.catalog import validate_release
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.validate import validate_skill
from yakiire.marketcli.app import market_app
from yakiire.security.scanner import scan_plugin

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PLUGIN: Final = "plugins/domain/data/data-analyst"
NAME: Final = "data-analyst"
SKILL: Final = "skills/run-query"
MANIFEST: Final = {
    "name": NAME,
    "version": "1.0.0",
    "description": "Run queries.",
    "mcpServers": {},
}
SURFACES: Final[Mapping[str, bytes]] = {
    ".mcp.json": b"{}",
    "extra/.MCP.JSON": b"{}",
    f"{SKILL}/.mcp.json": b"{}",
    f"{SKILL}/references/mcp.json": b"{}",
    f"{SKILL}/notes.mcp.json.txt": b"{}",
    ".claude-plugin/plugin.json": json.dumps(MANIFEST).encode("utf-8"),
}
DETECTOR_FILE: Final = SRC / "yakiire" / "core" / "mcpsurfaces.py"
SURFACE_NAMES: Final = (".mcp.json", "mcp.json", "mcpServers")
BARE_NAMES: Final = frozenset({".mcp.json", "mcp.json"})
# the files of `src` that may hold one of these names on its own, in a set, a comparison or so
BARE_NAME_HOLDERS: Final = frozenset({"yakiire/core/mcpsurfaces.py"})
PATTERN_MARKS: Final = ("\\", "|", "^", "$", "[", "*", "+", "(?")

type Hit = tuple[str, str]


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in ("GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_REPOSITORY"):
        monkeypatch.delenv(name, raising=False)


def _checkout(base: Path, monkeypatch: pytest.MonkeyPatch, files: Mapping[str, bytes]) -> Path:
    """A clean marketplace checkout whose data plugin also holds `files`."""
    added = {f"{PLUGIN}/{rel}": raw for rel, raw in files.items()}
    world = injections.clean_world(base / "world", added)
    git_dir = world.root / ".git"
    shutil.copytree(world.repo.git_dir, git_dir)
    (git_dir / "HEAD").write_text("ref: refs/heads/head\n", encoding="ascii")
    monkeypatch.setenv("HOME", world.repo.env["HOME"])
    return world.root


def _detector_hits(folder: Path) -> set[Hit]:
    return {(found.id, found.path) for found in error_surfaces(find_mcp_surfaces(folder))}


def _market_hits(root: Path) -> set[Hit]:
    """What `market ci` reports as MK-008 for the data plugin, paths relative to the plugin."""
    args = ["ci", "--root", str(root), "--all", "--claude-validate", "never", "--report", "-"]
    result = CliRunner().invoke(market_app, args)
    checks = json.loads(result.stdout)["checks"]
    mine = [item for item in checks if item["id"] == "MK-008"]
    assert not [item for item in mine if item["skipped"]], "MK-008 did not run"
    return {
        (item["message"].split()[0], item["path"].removeprefix(f"{PLUGIN}/"))
        for item in mine
        if item["plugin"] == NAME
    }


def _release_hits(plugin: Path, base: Path) -> set[Hit]:
    """What the installer's release validation refuses the same plugin for."""
    release = base / "release"
    shutil.copytree(plugin, release / "plugins" / NAME)
    listing = {
        "name": "acme",
        "owner": {"name": "acme"},
        "plugins": [{"name": NAME, "source": f"./plugins/{NAME}"}],
    }
    (release / ".claude-plugin").mkdir(parents=True)
    (release / ".claude-plugin" / "marketplace.json").write_text(
        json.dumps(listing), encoding="utf-8"
    )
    try:
        validate_release(release)
    except InstallError as error:
        assert error.code == "E_MCP_IN_PLUGIN", error
        surfaces: Any = error.details["surfaces"]
        return {(found["id"], found["path"]) for found in surfaces}
    return set()


def _skill_refusal(skill: Path) -> set[Hit]:
    """What the installer's skill validation refuses one skill folder for."""
    try:
        validate_skill(skill)
    except InstallError as error:
        assert error.code == "E_MCP_IN_PLUGIN", error
        surfaces: Any = error.details["surfaces"]
        return {(found["id"], found["path"]) for found in surfaces}
    return set()


def _scan_paths(plugin: Path) -> set[str]:
    """The files the scanner raises SCAN-AST-001 on."""
    findings = scan_plugin(plugin).plugin.findings
    return {found.file for found in findings if found.rule_id == "SCAN-AST-001"}


def test_the_marketplace_check_reports_what_the_detector_finds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(tmp_path, monkeypatch, SURFACES)
    expected = _detector_hits(root / PLUGIN)

    assert {path for _, path in expected} == set(SURFACES) - {f"{SKILL}/notes.mcp.json.txt"}
    assert _market_hits(root) == expected


def test_the_installer_refuses_a_release_for_what_the_detector_finds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plugin = _checkout(tmp_path, monkeypatch, SURFACES) / PLUGIN
    expected = _detector_hits(plugin)

    assert expected
    assert _release_hits(plugin, tmp_path) == expected


def test_the_installer_refuses_a_skill_for_what_the_detector_finds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = _checkout(tmp_path, monkeypatch, SURFACES) / PLUGIN / SKILL
    expected = _detector_hits(skill)

    assert {path for _, path in expected} == {".mcp.json", "references/mcp.json"}
    assert _skill_refusal(skill) == expected


def test_the_scanner_raises_on_the_files_the_detector_finds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plugin = _checkout(tmp_path, monkeypatch, SURFACES) / PLUGIN
    expected = {path for _, path in _detector_hits(plugin)}

    assert expected
    assert _scan_paths(plugin) == expected


def test_each_of_them_asks_the_detector(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _checkout(tmp_path, monkeypatch, {})
    plugin = root / PLUGIN
    calls = install_detector_spy(monkeypatch)
    asked: dict[str, set[str]] = {}

    def record(name: str) -> None:
        asked[name] = {folder.name for folder in calls}
        calls.clear()

    _market_hits(root)
    record("market")
    _release_hits(plugin, tmp_path)
    record("release")
    _skill_refusal(plugin / SKILL)
    record("skill")
    _scan_paths(plugin)
    record("scan")

    assert NAME in asked["market"]
    assert NAME in asked["release"]
    assert "run-query" in asked["skill"]
    assert NAME in asked["scan"]


def _add_row(
    monkeypatch: pytest.MonkeyPatch, ban: str, severity: Literal["error", "warn"], name: str
) -> None:
    def matches(entry: _Entry) -> bool:
        return entry.folded == name

    row = _Detector(ban, "w2-probe", severity, matches)
    monkeypatch.setattr(mcpsurfaces, "_DETECTORS", (*mcpsurfaces._DETECTORS, row))


def test_a_new_ban_id_reaches_every_side_without_a_change_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe = f"{SKILL}/w2-probe.cfg"
    root = _checkout(tmp_path, monkeypatch, {probe: b"x\n"})
    plugin = root / PLUGIN
    assert _detector_hits(plugin) == set()

    _add_row(monkeypatch, "BAN-99", "error", "w2-probe.cfg")

    assert _market_hits(root) == {("BAN-99", probe)}
    assert _release_hits(plugin, tmp_path) == {("BAN-99", probe)}
    assert _skill_refusal(plugin / SKILL) == {("BAN-99", "w2-probe.cfg")}
    assert _scan_paths(plugin) == {probe}


def test_a_warning_row_blocks_nothing_and_the_installer_still_shows_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probe = f"{SKILL}/w2-warn.cfg"
    root = _checkout(tmp_path, monkeypatch, {probe: b"x\n"})
    plugin = root / PLUGIN
    _add_row(monkeypatch, "BAN-98", "warn", "w2-warn.cfg")
    assert [found.severity for found in find_mcp_surfaces(plugin)] == ["warn"]

    assert _market_hits(root) == set()
    assert _release_hits(plugin, tmp_path) == set()
    assert _scan_paths(plugin) == set()
    notes = validate_skill(plugin / SKILL).notes
    assert [(note.code, note.path) for note in notes] == [("W_MCP_SURFACE", "w2-warn.cfg")]


# --- no second detector ---------------------------------------------------------------------------


def _is_surface_pattern(text: str) -> bool:
    """A regex or glob that decides by itself whether a name is an MCP surface. Text that only
    mentions such a file (a content rule over the lines of a skill, a message) is not one."""
    if "mcp" not in text.casefold() or not any(mark in text for mark in PATTERN_MARKS):
        return False
    if any(fnmatch.fnmatchcase(name, text) for name in SURFACE_NAMES):
        return True
    try:
        with warnings.catch_warnings(action="ignore"):  # prose that looks like a nested set
            pattern = re.compile(text)
    except re.error:
        return False
    if any(pattern.fullmatch(name) for name in SURFACE_NAMES):
        return True
    anchored = text.endswith(("$", "\\Z"))
    return anchored and any(pattern.search(f"a/{name}") for name in SURFACE_NAMES)


def _strings(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (r"(?:^|/)\.?mcp\.json$", True),
        (r"\.mcp\.json", True),
        ("*mcp.json", True),
        (r"mcpServers|mcp_servers", True),
        (r"(?i)\bwrite\b[^\n]{0,60}(?:\.cursor/mcp\.json|\.mcp\.json)", False),
        ("a .mcp.json file (or mcp.json)", False),
    ],
)
def test_the_pattern_judge_tells_a_detector_from_a_mention(text: str, expected: bool) -> None:
    assert _is_surface_pattern(text) is expected


def test_no_module_but_the_detector_holds_an_mcp_surface_pattern() -> None:
    modules = sorted((SRC / "yakiire").rglob("*.py"))
    assert DETECTOR_FILE in modules

    second = {
        path.relative_to(SRC).as_posix(): found
        for path in modules
        if path != DETECTOR_FILE
        if (found := [text for text in _strings(path) if _is_surface_pattern(text)])
    }

    assert second == {}


def test_no_module_but_the_detector_holds_a_bare_mcp_file_name() -> None:
    holders = {
        path.relative_to(SRC).as_posix()
        for path in (SRC / "yakiire").rglob("*.py")
        if any(text.casefold() in BARE_NAMES for text in _strings(path))
    }

    assert holders == BARE_NAME_HOLDERS

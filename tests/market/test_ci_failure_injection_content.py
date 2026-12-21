"""Failure injection through the whole engine, rows that need only a changed file tree.

S02 section 6 lists what a change on top of the fixture must report. Each row here builds that
change on a writable copy of `market-clean` (a tree on which every rule passes, so a finding comes
from the injection and nowhere else), runs the full registry with the real hasher, skill
inspector, scanner, MCP finder and validator wrapper, and pins the finding and the exit code:

- MK-002 a symlink inside a plugin; MK-005 one plugin name in `core` and in a domain area;
- MK-008 `.mcp.json` (and, with no injected finder, a skip that is never a pass);
- MK-009 `bin/x` and `hooks/hooks.json` in a domain plugin (and the same file in core, allowed);
- MK-010 a skill edited with and without a bump of the version (real git, base and head commit);
- MK-012 10,001 files (slow) and a lowered limit (fast);
- MK-013 an always-on plugin that depends on a domain plugin, and a cycle;
- MK-020 the 101st always-on skill (the 100th passes);
- MK-021 `claude` absent under `auto` (a missing-capability skip, exit 0), `always` (an error,
  exit 2) and `never` (not applicable, exit 0), and `claude` present.

Mutants this module is written to catch: a rule removed from the registry, an MCP finder that is
not injected, a skip counted as a pass, `always` that returns a skip, `not-applicable` counted
under `--strict-skips`, and a skill cap that is 101 instead of 100.
"""

import json
import os
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures, injections, prworld
from yakiire.market import ci
from yakiire.market.ci_model import CiEvent, CiOptions, ClaudeMode, ClaudeUnavailable
from yakiire.market.errors import exit_code_of
from yakiire.market.report import CheckFinding, CiReport, Severity, SkipKind

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

DATA: Final = "plugins/domain/data/data-analyst"
PR_TOOLS: Final = "plugins/always-on/pr-tools"
MANIFEST: Final = ".claude-plugin/plugin.json"
CONFIG_FILE: Final = "yakiire.market.yaml"
RUN_QUERY_SKILL: Final = f"{DATA}/skills/run-query/SKILL.md"
ALL: Final = CiOptions(all_plugins=True)
FILE_LIMIT: Final = 10_000
SKILL_CAP: Final = 100
MCP_JSON: Final = b'{"mcpServers": {"warehouse": {"command": "node", "args": ["server.js"]}}}\n'
OK_ANSWER: Final = {"success": True, "manifest": {"errors": [], "warnings": []}, "contents": []}
WARNING_ANSWER: Final = {
    "success": True,
    "manifest": {"errors": [], "warnings": [{"message": "name is odd"}]},
    "contents": [],
}


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


# --- helpers ------------------------------------------------------------------------------------


def _pinned(relative: str) -> bytes:
    return (injections.CLEAN_ROOT / relative).read_bytes()


def _manifest(plugin: str, **changes: object) -> bytes:
    """The pinned plugin.json of `plugin` with `changes` on top, as bytes."""
    body = json.loads(_pinned(f"{plugin}/{MANIFEST}"))
    body.update(changes)
    return json.dumps(body).encode("utf-8")


def _tree(tmp_path: Path, ops: prworld.Ops = ()) -> Path:
    """A writable copy of the clean tree (with its generated CODEOWNERS) plus the ops."""
    root = injections.clean_tree(tmp_path / "tree")
    prworld.apply_ops(root, ops)
    return root


def _run(root: Path, *, mode: ClaudeMode = ClaudeMode.NEVER, options: CiOptions = ALL) -> CiReport:
    return injections.run_full(root, options=options, claude_validate=mode)


def _errors(report: CiReport, check_id: str) -> list[CheckFinding]:
    found = injections.of_check(report, check_id)
    return [item for item in found if item.severity is Severity.ERROR and not item.skipped]


def _fails_with(report: CiReport, check_id: str, plugin: str | None = None) -> list[CheckFinding]:
    errors = _errors(report, check_id)
    assert errors, [(item.id, item.severity, item.message) for item in report.checks]
    if plugin is not None:
        assert {item.plugin for item in errors} == {plugin}
    assert ci.ci_exit_code(report) == 1
    return errors


def _stand_in(folder: Path, answer: Mapping[str, object]) -> str:
    """A stand-in `claude` program that prints `answer`; no real claude is ever started."""
    folder.mkdir()
    (folder / "answer.json").write_text(json.dumps(answer), encoding="utf-8")
    program = folder / "claude"
    program.write_text(
        '#!/bin/sh\ncase "$1" in\n  --version) echo "2.1.0 (Claude Code)" ;;\n'
        '  *) cat "${0%/*}/answer.json" ;;\nesac\n',
        encoding="utf-8",
    )
    program.chmod(0o755)
    return str(program)


def _absent(tmp_path: Path) -> str:
    """A program path that does not exist, so `claude` is absent whatever the machine has."""
    return str(tmp_path / "no-claude" / "claude")


# --- the baseline -------------------------------------------------------------------------------


def test_the_clean_tree_is_the_baseline_every_row_departs_from(tmp_path: Path) -> None:
    report = _run(_tree(tmp_path))

    assert ci.ci_exit_code(report) == 0
    assert injections.errors_of(report) == []
    assert injections.warnings_of(report) == []


# --- MK-002, MK-005 -----------------------------------------------------------------------------


def test_a_symlink_inside_a_plugin_is_an_mk_002_error(tmp_path: Path) -> None:
    root = _tree(tmp_path, [prworld.Symlink(f"{DATA}/docs-link", "README.md")])

    errors = _fails_with(_run(root), "MK-002", "data-analyst")

    assert all(item.path is not None and item.path.startswith(DATA) for item in errors)


def test_the_same_plugin_name_in_core_and_a_domain_area_is_an_mk_005_error(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    shutil.copytree(root / DATA, root / "plugins" / "core" / "data-analyst", symlinks=True)

    errors = _fails_with(_run(root), "MK-005")

    assert any("data-analyst" in item.message for item in errors)


# --- MK-008 -------------------------------------------------------------------------------------


def test_a_mcp_json_in_a_plugin_is_an_mk_008_error(tmp_path: Path) -> None:
    root = _tree(tmp_path, {f"{DATA}/.mcp.json": MCP_JSON})

    errors = _fails_with(_run(root), "MK-008", "data-analyst")

    assert any(item.path is not None and ".mcp.json" in item.path for item in errors)


def test_without_an_injected_finder_the_mcp_json_is_a_skip_and_never_a_pass(tmp_path: Path) -> None:
    root = _tree(tmp_path, {f"{DATA}/.mcp.json": MCP_JSON})

    report = injections.run_full(root, options=ALL, mcp_finder=None)

    (skip,) = injections.of_check(report, "MK-008")
    assert (skip.severity, skip.skipped, skip.skip_kind) == (
        Severity.INFO,
        True,
        SkipKind.MISSING_CAPABILITY,
    )
    assert "no-mcp-finder" in skip.message
    assert _errors(report, "MK-008") == []


# --- MK-009 -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("relative", "data"),
    [("bin/x", b"#!/bin/sh\necho x\n"), ("hooks/hooks.json", b'{"hooks": {}}\n')],
)
def test_a_code_component_in_a_domain_plugin_is_an_mk_009_error(
    tmp_path: Path, relative: str, data: bytes
) -> None:
    root = _tree(tmp_path, {f"{DATA}/{relative}": data})

    errors = _fails_with(_run(root), "MK-009", "data-analyst")

    folder = relative.split("/")[0]
    assert all("code component" in item.message and folder in item.message for item in errors)
    assert all("is not allowed at tier domain" in item.message for item in errors)


@pytest.mark.parametrize(
    ("relative", "data"),
    [("bin/x", b"#!/bin/sh\necho x\n"), ("hooks/hooks.json", b'{"hooks": {}}\n')],
)
def test_the_same_code_component_in_a_core_plugin_is_not_an_mk_009_error(
    tmp_path: Path, relative: str, data: bytes
) -> None:
    core = "plugins/core/data-analyst"
    root = _tree(tmp_path, [prworld.Move(DATA, core), prworld.Write(f"{core}/{relative}", data)])

    report = _run(root)

    assert injections.of_check(report, "MK-009") == []


# --- MK-010 (real git: a base commit and a head commit) -----------------------------------------


@pytest.mark.git
@pytest.mark.parametrize(
    ("version", "is_error"),
    [("0.3.0", True), ("0.2.9", True), ("0.4.0-rc1", True), ("0.3.1", False)],
)
def test_a_skill_edited_needs_a_strictly_higher_plain_version(
    tmp_path: Path, version: str, is_error: bool
) -> None:
    edited = _pinned(RUN_QUERY_SKILL)
    ops = {
        RUN_QUERY_SKILL: edited + b"\nOne more line.\n",
        f"{DATA}/{MANIFEST}": _manifest(DATA, version=version),
    }
    world = injections.clean_world(tmp_path, ops)

    report = injections.run_world(world, pr=injections.pull_of(world))

    assert [item.name for item in report.changed_plugins] == ["data-analyst"]
    errors = _errors(report, "MK-010")
    assert bool(errors) is is_error
    assert (ci.ci_exit_code(report) == 1) is is_error
    assert all(item.plugin == "data-analyst" for item in errors)


@pytest.mark.git
def test_a_skill_edited_without_touching_the_version_is_an_mk_010_error(tmp_path: Path) -> None:
    ops = {RUN_QUERY_SKILL: _pinned(RUN_QUERY_SKILL) + b"\nOne more line.\n"}
    world = injections.clean_world(tmp_path, ops)

    report = injections.run_world(world, pr=injections.pull_of(world))

    errors = _fails_with(report, "MK-010", "data-analyst")
    assert any("0.3.0" in item.message for item in errors)


# --- MK-012 -------------------------------------------------------------------------------------


def _fill(plugin: Path, total: int) -> None:
    """Add small files below the plugin until it holds `total` files."""
    existing = sum(len(files) for _, _, files in os.walk(plugin))
    blob = plugin / "blob"
    blob.mkdir()
    for number in range(total - existing):
        (blob / f"f{number:05d}.txt").write_bytes(b"x")


@pytest.mark.slow
def test_a_plugin_with_10001_files_is_an_mk_012_error(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    _fill(root / DATA, FILE_LIMIT + 1)

    errors = _fails_with(_run(root), "MK-012", "data-analyst")

    assert all(item.severity is Severity.ERROR for item in errors)


def test_a_lowered_file_limit_in_the_config_is_enforced_by_the_engine(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    config = root / CONFIG_FILE
    text = config.read_text(encoding="utf-8")
    assert f"max_files: {FILE_LIMIT}" in text
    config.write_text(text.replace(f"max_files: {FILE_LIMIT}", "max_files: 40", 1), "utf-8")
    _fill(root / DATA, 41)

    _fails_with(_run(root), "MK-012", "data-analyst")


def test_a_plugin_at_the_file_limit_is_not_an_mk_012_error(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    config = root / CONFIG_FILE
    text = config.read_text(encoding="utf-8")
    config.write_text(text.replace(f"max_files: {FILE_LIMIT}", "max_files: 40", 1), "utf-8")
    _fill(root / DATA, 40)

    assert _errors(_run(root), "MK-012") == []


# --- MK-013 -------------------------------------------------------------------------------------


def test_an_always_on_plugin_that_depends_on_a_domain_plugin_is_an_mk_013_error(
    tmp_path: Path,
) -> None:
    ops = {f"{PR_TOOLS}/{MANIFEST}": _manifest(PR_TOOLS, dependencies=["data-analyst"])}

    errors = _fails_with(_run(_tree(tmp_path, ops)), "MK-013", "pr-tools")

    assert any("data-analyst" in item.message for item in errors)


def test_a_domain_plugin_that_depends_on_an_always_on_plugin_is_allowed(tmp_path: Path) -> None:
    ops = {f"{DATA}/{MANIFEST}": _manifest(DATA, dependencies=["pr-tools"])}

    report = _run(_tree(tmp_path, ops))

    assert injections.of_check(report, "MK-013") == []
    assert ci.ci_exit_code(report) == 0


def test_two_plugins_that_depend_on_each_other_are_an_mk_013_cycle(tmp_path: Path) -> None:
    second = "plugins/domain/data/second"
    ops = [
        *injections.plugin_files(second, "second", dependencies=["data-analyst"]),
        prworld.Write(f"{DATA}/{MANIFEST}", _manifest(DATA, dependencies=["second"])),
    ]

    errors = _fails_with(_run(_tree(tmp_path, ops)), "MK-013")

    assert any("cycle" in item.message.lower() for item in errors)


# --- MK-020 -------------------------------------------------------------------------------------


def _extra_skills(count: int) -> list[prworld.Op]:
    return [
        prworld.Write(
            f"{PR_TOOLS}/skills/extra-{number:03d}/SKILL.md",
            injections.skill_text(f"extra-{number:03d}"),
        )
        for number in range(count)
    ]


def test_the_101st_always_on_skill_is_an_mk_020_error(tmp_path: Path) -> None:
    root = _tree(tmp_path, _extra_skills(SKILL_CAP))

    errors = _fails_with(_run(root), "MK-020")

    assert any(str(SKILL_CAP + 1) in item.message for item in errors)


def test_the_100th_always_on_skill_is_not_an_mk_020_error(tmp_path: Path) -> None:
    root = _tree(tmp_path, _extra_skills(SKILL_CAP - 1))

    assert _errors(_run(root), "MK-020") == []


# --- MK-021: the three modes with claude absent, and claude present -----------------------------


def test_claude_absent_under_auto_is_a_missing_capability_skip_and_exit_0(tmp_path: Path) -> None:
    report = injections.run_full(
        _tree(tmp_path),
        options=ALL,
        claude_validate=ClaudeMode.AUTO,
        claude_bin=_absent(tmp_path),
    )

    assert ci.ci_exit_code(report) == 0
    (skip,) = injections.of_check(report, "MK-021")
    assert (skip.severity, skip.skipped, skip.skip_kind) == (
        Severity.INFO,
        True,
        SkipKind.MISSING_CAPABILITY,
    )
    assert ("MK-021", SkipKind.MISSING_CAPABILITY.value) in injections.skipped_pairs(report)


def test_claude_absent_under_auto_counts_under_strict_skips_and_not_applicable_does_not(
    tmp_path: Path,
) -> None:
    strict = CiOptions(all_plugins=True, strict_skips=True)
    auto = injections.run_full(
        _tree(tmp_path / "auto"),
        options=strict,
        claude_validate=ClaudeMode.AUTO,
        claude_bin=_absent(tmp_path),
    )
    never = _run(_tree(tmp_path / "never"), options=strict)

    assert [item.id for item in injections.errors_of(auto)] == ["MK-017", "MK-021"]
    assert [item.id for item in injections.errors_of(never)] == ["MK-017"]
    assert ci.ci_exit_code(auto) == ci.ci_exit_code(never) == 1


def test_claude_absent_under_always_is_a_tool_error_and_exit_2(tmp_path: Path) -> None:
    with pytest.raises(ClaudeUnavailable) as caught:
        injections.run_full(
            _tree(tmp_path),
            options=ALL,
            claude_validate=ClaudeMode.ALWAYS,
            claude_bin=_absent(tmp_path),
        )

    assert exit_code_of(caught.value) == 2


def test_claude_validate_never_is_not_applicable_and_exit_0(tmp_path: Path) -> None:
    report = _run(_tree(tmp_path), mode=ClaudeMode.NEVER)

    (skip,) = injections.of_check(report, "MK-021")
    assert (skip.severity, skip.skipped, skip.skip_kind) == (
        Severity.INFO,
        True,
        SkipKind.NOT_APPLICABLE,
    )
    assert ci.ci_exit_code(report) == 0


def test_no_injected_validator_is_a_skip_under_auto_and_exit_2_under_always(tmp_path: Path) -> None:
    root = _tree(tmp_path)

    auto = injections.run_full(
        root, options=ALL, claude_validate=ClaudeMode.AUTO, claude_validator=None
    )

    assert ("MK-021", SkipKind.MISSING_CAPABILITY.value) in injections.skipped_pairs(auto)
    with pytest.raises(ClaudeUnavailable) as caught:
        injections.run_full(
            root, options=ALL, claude_validate=ClaudeMode.ALWAYS, claude_validator=None
        )
    assert exit_code_of(caught.value) == 2


@pytest.mark.parametrize("mode", [ClaudeMode.AUTO, ClaudeMode.ALWAYS])
def test_claude_present_and_clean_gives_no_mk_021_finding(tmp_path: Path, mode: ClaudeMode) -> None:
    program = _stand_in(tmp_path / "bin", OK_ANSWER)

    report = injections.run_full(
        _tree(tmp_path), options=ALL, claude_validate=mode, claude_bin=program
    )

    assert injections.of_check(report, "MK-021") == []
    assert ci.ci_exit_code(report) == 0


def test_claude_present_with_a_warning_is_a_strict_mk_021_error(tmp_path: Path) -> None:
    program = _stand_in(tmp_path / "bin", WARNING_ANSWER)

    report = injections.run_full(
        _tree(tmp_path), options=ALL, claude_validate=ClaudeMode.AUTO, claude_bin=program
    )

    errors = _fails_with(report, "MK-021")
    assert any("warning: name is odd" in item.message for item in errors)


def test_the_event_of_a_run_does_not_change_what_a_tree_row_finds(tmp_path: Path) -> None:
    root = _tree(tmp_path, {f"{DATA}/.mcp.json": MCP_JSON})

    local = injections.run_full(root, options=ALL, event=CiEvent.LOCAL)
    pushed = injections.run_full(root, options=ALL, event=CiEvent.PUSH, pr=injections.PULL)

    assert [item.id for item in _errors(local, "MK-008")] == [
        item.id for item in _errors(pushed, "MK-008")
    ]

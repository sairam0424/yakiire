"""The harness tests itself: the temp world, the stubs, the fakes and the audit sink.

Mutation check: removing one variable from `support.env` turns the test named after it red
(the list below is its own copy, not imported from the support module).
"""

import ast
import json
import os
import re
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.w2_pins import HEALME_INSTALLED_SHA256, HEALME_SOURCE_SHA256
from tests.install.support import fixtures
from tests.install.support.audit import WriteAudit
from tests.install.support.env import (
    TempWorld,
    apply_world,
    assert_inside,
    build_world,
    verify_world,
)
from tests.install.support.locks import HEALME_LOCK_KEY, at_28_cases
from tests.install.support.market import PLUGINS, build_acme, write_acme_layers
from tests.install.support.runner import FakeRunner, RunResult
from tests.install.support.skills import build_hostile
from tests.install.support.stubs import DEFAULT_STUBS, SHEBANG, StubSpec, install_stubs

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

VARIABLES: Final = (
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "YAKIIRE_HOME",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_CLI_HOME",
    "CURSOR_CONFIG_DIR",
)
VERSION_PATTERNS: Final = {
    "claude": r"^(\d+\.\d+\.\d+)",
    "codex": r"^codex-cli (\S+)",
    "opencode": r"^\d+\.\d+\.\d+$",
    "cursor-agent": r"^\d{4}\.\d{2}\.\d{2}-[0-9a-f]+$",
    "gemini": r"(\d+\.\d+\.\d+)",
}


@pytest.mark.parametrize("name", VARIABLES)
def test_the_variable_points_inside_the_temp_tree(name: str, world: TempWorld) -> None:
    assert name in os.environ, f"{name} is not set by the harness"
    assert_inside(os.environ[name], world.root)


def test_home_and_expanduser_resolve_inside_the_temp_tree(world: TempWorld) -> None:
    assert Path.home() == world.home
    assert Path(os.path.expanduser("~")) == world.home
    assert_inside(Path("~/x").expanduser(), world.root)


def test_the_world_root_is_a_resolved_path(world: TempWorld) -> None:
    assert world.root == world.root.resolve()
    assert world.home.is_dir() and world.yakiire_home.is_dir() and world.bin_dir.is_dir()


def test_path_is_the_tmp_bin_then_the_system_dirs_git_needs() -> None:
    entries = os.environ["PATH"].split(os.pathsep)
    assert entries[1:] == ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    assert shutil.which("git") is not None


def test_git_global_config_is_empty_and_system_config_is_off(world: TempWorld) -> None:
    assert os.environ["GIT_CONFIG_GLOBAL"] == str(world.gitconfig)
    assert world.gitconfig.read_text() == ""
    assert os.environ["GIT_CONFIG_NOSYSTEM"] == "1"
    assert os.environ["GIT_TERMINAL_PROMPT"] == "0"
    listing = subprocess.run(
        ["git", "config", "--global", "--list"], capture_output=True, text=True, check=False
    )
    assert listing.stdout == ""


def test_assert_inside_refuses_a_path_outside_the_tree(world: TempWorld) -> None:
    with pytest.raises(AssertionError, match="outside"):
        assert_inside("/", world.root)
    with pytest.raises(AssertionError, match="outside"):
        assert_inside(world.root.parent, world.root)


def test_assert_inside_refuses_a_symlink_that_leaves_the_tree(world: TempWorld) -> None:
    link = world.home / "escape"
    link.symlink_to(world.root.parent)
    with pytest.raises(AssertionError, match="outside"):
        assert_inside(link / "x", world.root)


@pytest.mark.parametrize("name", VARIABLES)
def test_verify_world_fails_when_the_variable_points_outside(
    name: str, world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, "/etc")
    with pytest.raises(AssertionError):
        verify_world(world)


@pytest.mark.parametrize("name", VARIABLES)
def test_verify_world_fails_when_the_variable_is_missing(
    name: str, world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(name)
    with pytest.raises(AssertionError):
        verify_world(world)


def test_verify_world_fails_when_path_does_not_start_with_the_tmp_bin(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", "/usr/bin")
    with pytest.raises(AssertionError, match="PATH"):
        verify_world(world)


def test_verify_world_fails_when_git_prompts_are_on(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_TERMINAL_PROMPT", "1")
    with pytest.raises(AssertionError, match="GIT_TERMINAL_PROMPT"):
        verify_world(world)


def test_a_second_world_is_a_different_tree(tmp_path: Path, world: TempWorld) -> None:
    other = build_world(tmp_path / "other")
    assert other.root != world.root
    assert other.env["HOME"] != world.env["HOME"]


def test_apply_world_sets_every_variable_of_the_world(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = build_world(tmp_path / "again")
    apply_world(monkeypatch, other)
    assert {name: os.environ[name] for name in other.env} == dict(other.env)


# --- stubs ----------------------------------------------------------------------------------


@pytest.mark.parametrize("spec", DEFAULT_STUBS, ids=lambda spec: spec.name)
def test_a_stub_is_a_short_sh_wrapper_that_prints_its_version(
    spec: StubSpec, world: TempWorld
) -> None:
    wrapper = install_stubs(world)[spec.name]
    first_line = wrapper.read_text().split("\n")[0]
    assert first_line == SHEBANG == "#!/bin/sh"
    assert len(first_line) < 128
    assert os.access(wrapper, os.X_OK)
    ran = subprocess.run([str(wrapper), "--version"], capture_output=True, text=True, check=True)
    assert ran.stdout.strip() == spec.version_line
    assert re.search(VERSION_PATTERNS[spec.name], ran.stdout.strip())


def test_stubs_are_found_through_the_tmp_bin_only(world: TempWorld) -> None:
    assert shutil.which("codex") is None
    wrappers = install_stubs(world)
    assert shutil.which("codex") == str(wrappers["codex"])
    assert str(world.bin_dir) == os.environ["PATH"].split(os.pathsep)[0]


def test_the_opencode_stub_that_exits_137(world: TempWorld) -> None:
    wrapper = install_stubs(world, [StubSpec("opencode", "1.14.33", "exit137")])["opencode"]
    ran = subprocess.run([str(wrapper), "--version"], capture_output=True, text=True, check=False)
    assert (ran.returncode, ran.stdout) == (137, "")


def test_the_opencode_stub_that_sends_itself_sigkill(world: TempWorld) -> None:
    wrapper = install_stubs(world, [StubSpec("opencode", "1.14.33", "selfkill")])["opencode"]
    ran = subprocess.run([str(wrapper), "--version"], capture_output=True, text=True, check=False)
    assert ran.returncode in (-signal.SIGKILL, 128 + signal.SIGKILL)


def test_a_stub_logs_its_argv_and_folder(world: TempWorld) -> None:
    log = world.root / "calls.log"
    wrapper = install_stubs(world, [StubSpec("claude", "2.1.332")], log)["claude"]
    subprocess.run([str(wrapper), "plugin", "list"], cwd=world.home, check=True)
    entry = json.loads(log.read_text().strip())
    assert entry == {"argv": ["plugin", "list"], "cwd": str(world.home)}


# --- fakes ----------------------------------------------------------------------------------


def test_the_fake_runner_records_each_call_and_starts_nothing(tmp_path: Path) -> None:
    runner = FakeRunner([(("claude", "plugin"), RunResult(0, "ok"))])
    result = runner.run(["claude", "plugin", "list"], cwd=tmp_path, env={"A": "1"})
    assert result == RunResult(0, "ok", "")
    (call,) = runner.calls
    assert (call.argv, call.cwd, dict(call.env or {})) == (
        ("claude", "plugin", "list"),
        tmp_path,
        {"A": "1"},
    )


def test_the_fake_runner_refuses_an_unscripted_command() -> None:
    runner = FakeRunner()
    with pytest.raises(AssertionError, match="unscripted"):
        runner.run(["codex", "plugin", "add"])
    assert len(runner.calls) == 1


def test_the_fake_runner_calls_are_a_tuple_copy() -> None:
    runner = FakeRunner([((), RunResult())])
    runner.run(["a"])
    snapshot = runner.calls
    runner.run(["b"])
    assert len(snapshot) == 1 and len(runner.calls) == 2


@pytest.mark.parametrize(
    "case", ["a_source_hash", "b_installed_hash", "c_entry_deleted", "d_no_file"]
)
def test_the_fake_lock_verifier_gives_the_four_cases_of_at_28(case: str) -> None:
    verifier, expected = at_28_cases(HEALME_SOURCE_SHA256, HEALME_INSTALLED_SHA256)[case]
    assert verifier.check(HEALME_LOCK_KEY, HEALME_SOURCE_SHA256) == expected


def test_the_lock_binds_the_source_hash_never_the_installed_one() -> None:
    verifier, _ = at_28_cases(HEALME_SOURCE_SHA256, HEALME_INSTALLED_SHA256)["a_source_hash"]
    assert verifier.check(HEALME_LOCK_KEY, HEALME_INSTALLED_SHA256) == "mismatch"


def test_the_audit_sink_reports_a_write_outside_the_tree_and_resolves_links(tmp_path: Path) -> None:
    root = tmp_path.resolve() / "tree"
    (root / "in").mkdir(parents=True)
    outside = tmp_path.resolve() / "elsewhere"
    outside.mkdir()
    (root / "in" / "link").symlink_to(outside)
    sink = WriteAudit(root=root)
    sink.record(root / "in" / "file")
    assert sink.outside() == ()
    sink.record(root / "in" / "link" / "file")
    assert sink.outside() == (outside / "file",)
    assert len(sink.writes()) == 2


def test_the_session_audit_sink_starts_clean(write_audit: WriteAudit) -> None:
    assert write_audit.outside() == ()


# --- builders -------------------------------------------------------------------------------


def test_the_acme_market_has_six_plugins_and_two_always_on(tmp_path: Path) -> None:
    market = build_acme(tmp_path / "mk")
    catalog = json.loads(market.catalog.read_text())
    assert [entry["name"] for entry in catalog["plugins"]] == [name for name, _, _ in PLUGINS]
    always_on = [e["name"] for e in catalog["plugins"] if e["metadata"]["tier"] == "always-on"]
    assert always_on == ["core-pr", "core-chat"]
    assert (market.root / "plugins/data-analyst/skills/sql-explain/SKILL.md").is_file()
    assert (market.root / "config/personas/data-scientist.yaml").is_file()


def test_the_acme_layers_are_written_for_the_section_6_fixture(tmp_path: Path) -> None:
    written = write_acme_layers(tmp_path / "repo", tmp_path / "yk")
    assert [path.name for path in written] == [
        "yakiire.yaml",
        "yakiire.yaml",
        ".yakiire.local.yaml",
        "user.yaml",
    ]
    assert all(path.is_file() for path in written)


def test_the_hostile_builders_make_the_three_skill_defects(tmp_path: Path) -> None:
    assert (build_hostile(tmp_path / "s", "symlink") / "link").is_symlink()
    assert "Bad_Name" in (build_hostile(tmp_path / "b", "bad-name") / "SKILL.md").read_text()
    assert (
        "name: other" in (build_hostile(tmp_path / "m", "name-mismatch") / "SKILL.md").read_text()
    )
    with pytest.raises(ValueError, match="unknown"):
        build_hostile(tmp_path / "x", "nope")


INSTALL_TESTS: Final = Path(__file__).resolve().parent


def binds_the_temp_world(source: str) -> bool:
    """True when the module binds `world` at module level and marks every test with it."""
    bound = False
    marked = False
    for statement in ast.parse(source).body:
        if not isinstance(statement, ast.Assign):
            continue
        names = {target.id for target in statement.targets if isinstance(target, ast.Name)}
        bound = bound or "world" in names
        if "pytestmark" in names:
            marked = marked or any(
                isinstance(node, ast.Constant) and node.value == "world"
                for node in ast.walk(statement.value)
            )
    return bound and marked


def test_every_installer_test_module_binds_the_temp_world() -> None:
    modules = sorted(INSTALL_TESTS.glob("test_*.py"))
    assert len(modules) >= 6
    unbound = [m.name for m in modules if not binds_the_temp_world(m.read_text(encoding="utf-8"))]
    assert not unbound, f"these modules do not bind the temp world: {unbound}"


@pytest.mark.parametrize(
    "source",
    [
        "x = 1\n",
        "world = fixtures.world\n",
        "pytestmark = pytest.mark.usefixtures('world')\n",
        "world = 1\npytestmark = pytest.mark.usefixtures('tmp_path')\n",
    ],
)
def test_a_module_that_does_not_bind_and_mark_the_world_is_refused(source: str) -> None:
    assert not binds_the_temp_world(source)


def test_a_module_that_binds_and_marks_the_world_is_accepted() -> None:
    source = "world = fixtures.world\npytestmark = pytest.mark.usefixtures('world', 'x')\n"
    assert binds_the_temp_world(source)

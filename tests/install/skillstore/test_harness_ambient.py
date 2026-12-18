"""LENS-7 and the harness half of LENS-6: ambient variables are scrubbed, the cwd and TMPDIR sit
in the temp world, the real home has a canary, and an un-injected library call fails under `world`.

Mutation check: drop one prefix from `SCRUBBED_PREFIXES`, one fragment from `SCRUBBED_FRAGMENTS`,
the canary compare or the ambient guard, and a test below turns red.
"""

import os
import subprocess
import sys
import types
from pathlib import Path
from typing import Final

import pytest

from tests.install.skillstore.ambient_guard import (
    ORIGINALS,
    AmbientAccessError,
    ambient_allowed,
    guard_ambient,
)
from tests.install.skillstore.home_canary import assert_unchanged, snapshot
from tests.install.support import fixtures
from tests.install.support.env import TempWorld, apply_world, assert_inside, verify_world
from tests.install.support.runner import FakeRunner, RunCall, RunResult
from yakiire.core import config as config_module
from yakiire.install import roots as roots_module

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

ROOT: Final = Path(__file__).resolve().parents[3]
SECRET: Final = "s3cret-value-never-printed"
AMBIENT: Final = (
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_WORK_TREE",
    "GIT_SSH",
    "YAKIIRE_ALLOW_LOCAL_MARKETPLACE",
    "YAKIIRE_GROUP",
    "CLAUDE_CODE_OAUTH",
    "CLAUDECODE",
    "CODEX_API",
    "OPENCODE_CONFIG",
    "GEMINI_MODEL",
    "CURSOR_TRACE",
    "SSH_AUTH_SOCK",
    "GITHUB_TOKEN",
    "SERVICE_API_KEY",
    "MY_TOKEN_FILE",
)
KEPT: Final = ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME", "CURSOR_CONFIG_DIR")


def preset(monkeypatch: pytest.MonkeyPatch, names: tuple[str, ...]) -> None:
    for name in names:
        monkeypatch.setenv(name, SECRET)


@pytest.mark.parametrize("name", AMBIENT)
def test_apply_world_removes_the_ambient_variable(
    name: str, world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, SECRET)
    apply_world(monkeypatch, world)
    assert name not in os.environ
    verify_world(world)


def test_apply_world_keeps_the_variables_the_harness_sets_itself(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    preset(monkeypatch, AMBIENT)
    apply_world(monkeypatch, world)
    for name in KEPT:
        assert_inside(os.environ[name], world.root)
    assert os.environ["GIT_CONFIG_GLOBAL"] == str(world.gitconfig)


@pytest.mark.parametrize("name", AMBIENT)
def test_verify_world_fails_when_an_ambient_variable_is_present(
    name: str, world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, SECRET)
    with pytest.raises(AssertionError, match=name) as failure:
        verify_world(world)
    assert SECRET not in str(failure.value)


def test_the_world_sets_tmpdir_the_git_protocol_and_the_ssh_command(world: TempWorld) -> None:
    assert_inside(os.environ["TMPDIR"], world.root)
    assert os.environ["GIT_ALLOW_PROTOCOL"] == "file"
    assert os.environ["GIT_SSH_COMMAND"] == "false"
    assert Path(os.environ["TMPDIR"]) == world.tmp


@pytest.mark.parametrize(
    ("name", "bad"),
    [("TMPDIR", "/tmp"), ("GIT_ALLOW_PROTOCOL", "https"), ("GIT_SSH_COMMAND", "ssh")],
)
def test_verify_world_fails_when_the_pinned_variable_is_wrong(
    name: str, bad: str, world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(name, bad)
    with pytest.raises(AssertionError, match=name):
        verify_world(world)


def test_the_cwd_is_inside_the_temp_world_and_verify_world_checks_it(
    world: TempWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert_inside(Path.cwd(), world.root)
    assert Path.cwd() == world.cwd
    monkeypatch.chdir("/")
    with pytest.raises(AssertionError, match="cwd"):
        verify_world(world)


def test_a_fake_runner_call_never_prints_an_env_value_and_lists_the_keys() -> None:
    runner = FakeRunner([(("x",), RunResult())])
    runner.run(["x"], env={"B": "1", "API_TOKEN": SECRET})
    (call,) = runner.calls
    assert call.env_keys == ("API_TOKEN", "B")
    assert SECRET not in repr(call)
    assert SECRET not in repr(runner.calls)
    assert RunCall(("x",), None, None).env_keys == ()


# --- the real-home canary -----------------------------------------------------------------------


def build_decoy(base: Path) -> Path:
    home = base / "decoy-home"
    (home / ".agents" / "skills" / "kept").mkdir(parents=True)
    (home / ".agents" / "skills" / "kept" / "SKILL.md").write_text("x")
    (home / ".claude" / "skills").mkdir(parents=True)
    (home / ".yakiire").mkdir()
    return home


def test_an_untouched_decoy_home_is_unchanged(tmp_path: Path) -> None:
    home = build_decoy(tmp_path)
    assert_unchanged(snapshot(home), snapshot(home))


def test_a_new_file_in_a_watched_agent_directory_fails_the_canary(tmp_path: Path) -> None:
    home = build_decoy(tmp_path)
    before = snapshot(home)
    (home / ".agents" / "skills" / "kept" / "new.md").write_text("y")
    with pytest.raises(AssertionError, match=r"\.agents"):
        assert_unchanged(before, snapshot(home))


@pytest.mark.parametrize("root", [".codex", ".cursor", ".gemini", ".config/opencode", ".yakiire"])
def test_a_watched_directory_that_appears_fails_the_canary(tmp_path: Path, root: str) -> None:
    home = build_decoy(tmp_path)
    (home / ".yakiire").rmdir()
    before = snapshot(home)
    (home / root).mkdir(parents=True)
    with pytest.raises(AssertionError, match="real home"):
        assert_unchanged(before, snapshot(home))


def test_a_removed_file_and_a_rewritten_file_fail_the_canary(tmp_path: Path) -> None:
    home = build_decoy(tmp_path)
    before = snapshot(home)
    skill = home / ".agents" / "skills" / "kept" / "SKILL.md"
    skill.write_text("longer than before")
    with pytest.raises(AssertionError):
        assert_unchanged(before, snapshot(home))
    skill.unlink()
    with pytest.raises(AssertionError):
        assert_unchanged(before, snapshot(home))


def test_a_new_symlink_in_the_claude_skills_directory_fails_the_canary(tmp_path: Path) -> None:
    home = build_decoy(tmp_path)
    before = snapshot(home)
    (home / ".claude" / "skills" / "link").symlink_to(home)
    with pytest.raises(AssertionError, match="skills"):
        assert_unchanged(before, snapshot(home))


def test_a_file_the_live_agent_rewrites_itself_is_not_watched(tmp_path: Path) -> None:
    home = build_decoy(tmp_path)
    before = snapshot(home)
    (home / ".claude" / "history.jsonl").write_text("a live session line")
    assert_unchanged(before, snapshot(home))


def test_the_canary_failure_names_paths_and_never_contents(tmp_path: Path) -> None:
    home = build_decoy(tmp_path)
    before = snapshot(home)
    (home / ".agents" / "leak.txt").write_text(SECRET)
    with pytest.raises(AssertionError) as failure:
        assert_unchanged(before, snapshot(home))
    assert SECRET not in str(failure.value)


MODULE: Final = """
from pathlib import Path

import pytest

from tests.install.support import fixtures

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")


def test_touch() -> None:
    if {touch!r}:
        target = Path({decoy!r}) / ".agents" / "skills" / "planted"
        target.mkdir(parents=True)
"""


def run_session(tmp_path: Path, *, touch: bool) -> subprocess.CompletedProcess[str]:
    decoy = build_decoy(tmp_path)
    module = tmp_path / "test_canary_probe.py"
    module.write_text(MODULE.format(touch=touch, decoy=str(decoy)))
    ini = tmp_path / "probe.ini"
    ini.write_text("[pytest]\n")
    env = {"PATH": os.environ["PATH"], "HOME": str(decoy), "PYTHONDONTWRITEBYTECODE": "1"}
    argv = [sys.executable, "-m", "pytest", str(module), "-c", str(ini), "-p", "no:cacheprovider"]
    argv += ["--rootdir", str(tmp_path), "--basetemp", str(tmp_path / "probe-tmp")]
    return subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True, check=False)


def test_a_session_that_touches_the_real_home_fails_at_teardown(tmp_path: Path) -> None:
    assert run_session(tmp_path / "control", touch=False).returncode == 0
    touched = run_session(tmp_path / "touched", touch=True)
    assert touched.returncode != 0
    assert "real home" in touched.stdout


# --- the un-injected library call -----------------------------------------------------------------


def test_default_roots_called_by_library_code_fails_under_the_world() -> None:
    with pytest.raises(AmbientAccessError, match="default_roots"):
        roots_module.default_roots()


def test_home_dir_called_by_library_code_fails_under_the_world() -> None:
    with pytest.raises(AmbientAccessError, match="home_dir"):
        config_module.home_dir()


def test_an_opted_in_call_reaches_the_real_function(world: TempWorld) -> None:
    with ambient_allowed():
        assert roots_module.default_roots().home == world.home
        assert config_module.home_dir() == world.yakiire_home
    with pytest.raises(AmbientAccessError):
        roots_module.default_roots()


def test_the_opt_in_is_scoped_to_the_with_block_even_after_an_error() -> None:
    with pytest.raises(RuntimeError, match="boom"), ambient_allowed():
        raise RuntimeError("boom")
    with pytest.raises(AmbientAccessError):
        config_module.home_dir()


def test_a_library_module_that_copied_the_function_is_guarded_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = types.ModuleType("yakiire_ambient_probe")
    probe.__dict__["default_roots"] = ORIGINALS["default_roots"]
    monkeypatch.setitem(sys.modules, "yakiire_ambient_probe", probe)
    guard_ambient(monkeypatch)
    with pytest.raises(AmbientAccessError, match="default_roots"):
        probe.default_roots()

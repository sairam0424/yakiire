"""The context builders: roots, child environments, the marketplace and the configuration."""

from __future__ import annotations

import io
import sys
from pathlib import Path
from types import MappingProxyType

import pytest

from tests.install.support.market import build_acme
from tests.wiring.support import UNPICKED, World, build_world
from yakiire.install.auto_sync import sync_env
from yakiire.install.cli_deps import SyncSpawnRequest, default_deps
from yakiire.install.detect import detect_agent
from yakiire.install.errors import InstallError
from yakiire.install.roots import AGENT_DIR_VARIABLES
from yakiire.wiring.ambient import read_ambient
from yakiire.wiring.context import (
    NO_COPY_MESSAGE,
    config_for,
    context_deps,
    marketplace_dir_for,
    prompt_of,
    roots_for,
    trusted_marketplace,
)

SHA12 = "0123456789ab"


@pytest.fixture
def world(tmp_path: Path) -> World:
    return build_world(tmp_path)


def _local(state: Path, text: str) -> None:
    state.mkdir(parents=True, exist_ok=True)
    (state / "local.yaml").write_text(text, encoding="utf-8")


class _Stream(io.StringIO):
    """A standard stream that says whether it is a terminal."""

    def __init__(self, is_terminal: bool) -> None:
        super().__init__()
        self._is_terminal = is_terminal

    def isatty(self) -> bool:
        return self._is_terminal


def _synced(state: Path) -> Path:
    """A release of the acme marketplace that `current` points to."""
    market = state / "marketplaces" / "acme"
    release = market / "releases" / SHA12
    release.mkdir(parents=True)
    build_acme(release)
    (market / "current").symlink_to(Path("releases") / SHA12)
    return release


# --- the reading ----------------------------------------------------------------------------------


def test_the_process_is_read_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "state"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "stdin", io.StringIO())

    ambient = read_ambient()
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "later"))

    assert ambient.environ["YAKIIRE_HOME"] == str(tmp_path / "state")
    assert isinstance(ambient.environ, MappingProxyType)
    assert not ambient.is_terminal
    assert ambient.roots.home == tmp_path
    assert ambient.roots.state_home == tmp_path / "state"


@pytest.mark.parametrize(
    ("stdin_is", "stdout_is", "expected"),
    [(True, True, True), (True, False, False), (False, True, False), (False, False, False)],
)
def test_a_terminal_is_both_streams_and_a_line_is_read_with_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stdin_is: bool,
    stdout_is: bool,
    expected: bool,
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "stdin", _Stream(stdin_is))
    monkeypatch.setattr(sys, "stdout", _Stream(stdout_is))

    ambient = read_ambient()

    assert ambient.is_terminal is expected
    assert ambient.read_line is input


# --- roots ----------------------------------------------------------------------------------------


def test_without_home_the_folders_are_those_of_the_process_and_the_project_is_found(
    world: World,
) -> None:
    (world.work / "proj" / ".git").mkdir(parents=True)
    (world.work / "proj" / "sub").mkdir()

    roots = roots_for(world.ambient, None, Path("proj/sub"))

    assert roots.home == world.real_home
    assert roots.cwd == world.work / "proj" / "sub"
    assert roots.project == world.work / "proj"
    assert roots.agent_dirs == world.ambient.roots.agent_dirs
    assert roots.state_home == world.real_home / "state"


@pytest.mark.parametrize("given", ["absolute", "relative"])
def test_with_home_every_folder_lies_under_that_home(world: World, given: str) -> None:
    home = world.temp_home if given == "absolute" else Path("../temp-home")

    roots = roots_for(world.ambient, home, None)

    assert roots.home.resolve() == world.temp_home
    assert roots.state_home is not None
    assert roots.state_home.resolve() == world.temp_home / ".yakiire"
    for name in AGENT_DIR_VARIABLES:
        folder = roots.agent_dir(name)
        assert folder is not None
        assert folder.resolve().is_relative_to(world.temp_home)


def test_with_home_the_working_folder_and_the_project_follow_cwd(world: World) -> None:
    (world.work / "proj" / ".git").mkdir(parents=True)

    roots = roots_for(world.ambient, world.temp_home, Path("proj"))

    assert roots.home == world.temp_home
    assert roots.cwd == world.work / "proj"
    assert roots.project == world.work / "proj"


# --- child environments ---------------------------------------------------------------------------


def test_the_environment_names_a_home_only_from_the_roots(world: World) -> None:
    deps = context_deps(world.ambient)
    before = deps.environ()
    assert "HOME" not in before
    assert not set(AGENT_DIR_VARIABLES) & set(before)

    deps.roots_for(world.temp_home, None)
    after = deps.environ()

    assert after["HOME"] == str(world.temp_home)
    assert after["YAKIIRE_HOME"] == str(world.temp_home / ".yakiire")
    assert after["PATH"] == world.ambient.environ["PATH"]
    assert not set(AGENT_DIR_VARIABLES) & set(after)
    assert UNPICKED not in after


def test_without_home_the_folders_the_user_moved_are_kept(world: World) -> None:
    deps = context_deps(world.ambient)
    deps.roots_for(None, None)

    env = deps.environ()

    assert env["HOME"] == str(world.real_home)
    assert env["CLAUDE_CONFIG_DIR"] == str(world.real_home / "moved-claude")
    assert env["CODEX_HOME"] == str(world.real_home / "moved-codex")
    assert "GEMINI_CLI_HOME" not in env


def test_a_default_folder_the_user_wrote_stays_written(tmp_path: Path) -> None:
    written = str(tmp_path.resolve() / "real-home" / ".claude")
    world = build_world(tmp_path, extra={"CLAUDE_CONFIG_DIR": written})
    deps = context_deps(world.ambient)
    deps.roots_for(None, None)

    assert deps.environ()["CLAUDE_CONFIG_DIR"] == written


@pytest.mark.parametrize("handed", ["nothing", "the whole process environment"])
def test_the_claude_that_runs_gets_the_home_of_the_roots(world: World, handed: str) -> None:
    deps = context_deps(world.ambient)
    roots = deps.roots_for(world.temp_home, None)
    env = None if handed == "nothing" else dict(world.ambient.environ)

    result = deps.runner_for(roots).run([str(world.claude), "--version"], env=env)

    child = world.recorded()
    assert result.returncode == 0
    assert child["HOME"] == str(world.temp_home)
    assert not set(AGENT_DIR_VARIABLES) & set(child)
    assert not [value for value in child.values() if str(world.real_home) in value]
    if env is None:
        assert UNPICKED not in child


def test_a_child_runs_in_the_working_folder_of_the_roots(world: World) -> None:
    deps = context_deps(world.ambient)
    roots = deps.roots_for(world.temp_home, None)

    deps.runner_for(roots).run([str(world.claude), "--version"])

    assert world.recorded_cwd() == world.work


def test_detection_runs_claude_in_the_home_of_the_roots(world: World) -> None:
    deps = context_deps(world.ambient)
    roots = deps.roots_for(world.temp_home, None)

    found = detect_agent("claude-code", deps.environ(), deps.runner_for(roots))

    assert found.path == world.claude
    assert world.recorded()["HOME"] == str(world.temp_home)


@pytest.mark.parametrize("built_from", ["the deps environment", "the process environment"])
def test_the_background_sync_gets_the_home_and_folders_of_the_roots(
    world: World, built_from: str
) -> None:
    started: list[SyncSpawnRequest] = []

    def start(request: SyncSpawnRequest) -> None:
        started.append(request)

    deps = context_deps(world.ambient, start_sync=start)
    roots = deps.roots_for(world.temp_home, None)
    source = deps.environ() if built_from == "the deps environment" else world.ambient.environ
    request = SyncSpawnRequest(("python",), sync_env(roots, source), world.work, world.base / "log")

    deps.spawn(request)

    env = started[0].env
    assert env["HOME"] == str(world.temp_home)
    assert env["YAKIIRE_HOME"] == str(world.temp_home / ".yakiire")
    assert not set(AGENT_DIR_VARIABLES) & set(env)
    assert started[0].argv == request.argv


def test_no_sync_starts_before_the_roots_are_known(world: World) -> None:
    started: list[SyncSpawnRequest] = []

    def start(request: SyncSpawnRequest) -> None:
        started.append(request)

    deps = context_deps(world.ambient, start_sync=start)

    with pytest.raises(ValueError, match="no roots"):
        deps.spawn(SyncSpawnRequest(("python",), {}))
    assert started == []


# --- the prompt -----------------------------------------------------------------------------------


def test_there_is_no_prompt_without_a_terminal(world: World) -> None:
    assert prompt_of(world.ambient) is None
    assert context_deps(world.ambient).prompt is None


def test_the_prompt_takes_yes_only_and_no_answer_is_no(tmp_path: Path) -> None:
    world = build_world(tmp_path, is_terminal=True, answers=("y", " YES ", "no", ""))
    ask = prompt_of(world.ambient)
    assert ask is not None

    assert [ask("Install?") for _ in range(5)] == [True, True, False, False, False]


# --- the marketplace and the configuration --------------------------------------------------------


def test_only_the_state_folder_names_the_marketplace(world: World) -> None:
    (world.work / ".git").mkdir()
    (world.work / ".yakiire.local.yaml").write_text(
        "version: 1\nmarketplace: {name: elsewhere, url: 'https://example.com/other.git'}\n",
        encoding="utf-8",
    )
    roots = roots_for(world.ambient, world.temp_home, None)
    assert trusted_marketplace(roots) is None

    _local(
        world.temp_home / ".yakiire",
        "version: 1\nmarketplace: {name: acme, url: 'https://example.com/acme.git', ref: main}\n",
    )
    found = trusted_marketplace(roots)

    assert found is not None
    assert (found.name, found.url, found.ref, found.max_tier) == (
        "acme",
        "https://example.com/acme.git",
        "main",
        None,
    )


def test_the_marketplace_folder_is_the_current_release(world: World) -> None:
    roots = roots_for(world.ambient, world.temp_home, None)
    assert roots.state_home is not None
    _local(roots.state_home, "version: 1\nmarketplace: {name: acme}\n")
    assert marketplace_dir_for(roots) is None

    release = _synced(roots.state_home)

    assert marketplace_dir_for(roots) == release


def test_a_broken_local_file_hides_the_copy_and_the_configuration_reports_it(
    world: World,
) -> None:
    roots = roots_for(world.ambient, world.temp_home, None)
    assert roots.state_home is not None
    _local(roots.state_home, "version: 1\nnot_a_key: 1\n")

    assert marketplace_dir_for(roots) is None
    with pytest.raises(InstallError):
        config_for(roots, {})


def test_without_a_copy_the_layers_fold_and_the_catalog_says_what_to_do(world: World) -> None:
    roots = roots_for(world.ambient, world.temp_home, None)

    bundle = config_for(roots, {})

    assert bundle.docs
    with pytest.raises(InstallError) as refused:
        bundle.catalog_for(None)
    assert refused.value.code == "E_MARKETPLACE_INVALID"
    assert refused.value.message == NO_COPY_MESSAGE


@pytest.mark.parametrize(("cap", "expected"), [("", "external"), (", max_tier: domain", "domain")])
def test_the_catalog_of_the_copy_is_capped_by_the_local_file(
    world: World, cap: str, expected: str
) -> None:
    roots = roots_for(world.ambient, world.temp_home, None)
    assert roots.state_home is not None
    _local(roots.state_home, f"version: 1\nmarketplace: {{name: acme{cap}}}\n")
    _synced(roots.state_home)

    bundle = config_for(roots, {})
    catalog = bundle.catalog_for(None)

    assert catalog is bundle.catalog_for("acme")
    declared_always_on = catalog.plugin("core-pr")
    assert declared_always_on is not None
    assert declared_always_on.tier == expected
    with pytest.raises(InstallError):
        bundle.catalog_for("other")


def test_the_personas_variable_reaches_the_folded_configuration(tmp_path: Path) -> None:
    world = build_world(tmp_path, extra={"YAKIIRE_PERSONAS": "engineer"})
    deps = context_deps(world.ambient)
    roots = deps.roots_for(world.temp_home, None)

    assert deps.config_for(roots, {}).cfg.personas == ()
    assert deps.config_for(roots, deps.environ()).cfg.personas == ("engineer",)


def test_the_context_binds_the_configuration_and_the_marketplace_folder(world: World) -> None:
    deps = context_deps(world.ambient)

    assert deps.config_for is config_for
    assert deps.marketplace_dir_for is marketplace_dir_for


def test_the_context_leaves_the_engine_and_the_exec_function_unwired(world: World) -> None:
    deps = context_deps(world.ambient)

    assert deps.engine_for is default_deps().engine_for
    assert deps.exec_fn is default_deps().exec_fn
    with pytest.raises(InstallError, match="not wired"):
        deps.exec_fn("claude", [], {})
    assert not world.record.exists()

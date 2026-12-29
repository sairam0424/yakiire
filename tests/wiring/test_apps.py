"""The six installer apps over the wired dependencies, run as commands over temp folders with a
fake `claude` on the PATH that writes down every argument list it is given."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, closing
from dataclasses import dataclass, field
from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner, Result

from tests.wiring.support import World, build_world
from yakiire.core.clock import SystemClock
from yakiire.core.config import db_path
from yakiire.core.db import open_db
from yakiire.install.cli import InstallApps
from yakiire.install.cli_deps import SyncSpawnRequest
from yakiire.install.seam import InstalledRow
from yakiire.install.store import InstallStore, read_install_rows
from yakiire.supplychain.revocation import add_local_revocation
from yakiire.wiring.apps import wired_apps

SHA12 = "0123456789ab"
LOCAL = (
    "version: 1\nmarketplace: {name: acme, url: 'https://example.com/acme.git', max_tier: domain}\n"
)
DECLARED = "plugins: [{name: tools}]\nskills: [{name: wave}]\n"
OPT_IN = {"min_provenance": {"domain": 0}}
# `tools` is the plugin with the skill `greet`, `extras` the one with the skill `wave`.
PLUGINS = (("tools", "greet"), ("extras", "wave"))


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _skill_md(name: str) -> str:
    return f"---\nname: {name}\ndescription: Says {name}.\n---\n\n# {name}\n\nSay {name}.\n"


def _release(state: Path, listed: Mapping[str, str] | None = None) -> Path:
    """A synced release of the acme marketplace with two domain plugins. `listed` gives the name
    the catalog has for a plugin folder when it is not the folder's."""
    market = state / "marketplaces" / "acme"
    release = market / "releases" / SHA12
    metadata = {"tier": "domain", "area": "fixtures", "owners": ["acme"]}
    names = {} if listed is None else listed
    entries = [
        {
            "name": names.get(name, name),
            "source": f"./plugins/{name}",
            "version": "1.0.0",
            "metadata": metadata,
        }
        for name, _ in PLUGINS
    ]
    document = {"name": "acme", "owner": {"name": "Acme"}, "plugins": entries}
    _write(release / ".claude-plugin" / "marketplace.json", json.dumps(document))
    for name, skill in PLUGINS:
        plugin = release / "plugins" / name
        manifest = json.dumps({"name": name, "version": "1.0.0"})
        _write(plugin / ".claude-plugin" / "plugin.json", manifest)
        _write(plugin / "skills" / skill / "SKILL.md", _skill_md(skill))
    (market / "current").symlink_to(Path("releases") / SHA12)
    return release


def _log_arguments(world: World) -> Path:
    """Make the fake `claude` of `world` append each argument list to a log; the log's path."""
    log = world.base / "claude-argv.txt"
    world.claude.write_text(
        f'#!/bin/sh\necho "$*" >> "{log}"\n'
        'if [ "$1" = "--version" ]; then echo "2.1.0 (Claude Code)"; else echo "[]"; fi\n',
        encoding="utf-8",
    )
    return log


@dataclass
class Cli:
    world: World
    log: Path
    apps: InstallApps
    spawned: list[SyncSpawnRequest] = field(default_factory=list)

    @property
    def home(self) -> Path:
        return self.world.temp_home

    @property
    def state(self) -> Path:
        return self.home / ".yakiire"

    def owner_settings(self, declared: str | None = None) -> None:
        """The owner's own files: the marketplace, the policy and the declared items."""
        _write(self.state / "local.yaml", LOCAL)
        if declared is not None:
            _write(self.state / "user.yaml", "version: 1\n" + declared)
        _write(self.state / "security" / "policy.json", json.dumps(OPT_IN))
        self.state.chmod(0o700)
        (self.state / "security").chmod(0o700)

    def run(self, app: typer.Typer, *args: str) -> Result:
        return CliRunner().invoke(app, [*args, "--home", str(self.home)])

    def skill_folder(self, name: str) -> Path:
        return self.home / ".claude" / "skills" / name

    def claude_calls(self) -> list[str]:
        if not self.log.exists():
            return []
        return self.log.read_text(encoding="utf-8").splitlines()

    def assert_no_native_change(self) -> None:
        """The fake `claude` was never asked to change its plugins; the decoy home is untouched."""
        changes = ("plugin install", "plugin update", "plugin uninstall", "plugin marketplace")
        assert [call for call in self.claude_calls() if call.startswith(changes)] == []
        assert list(self.world.real_home.iterdir()) == []


@pytest.fixture
def cli(tmp_path: Path) -> Iterator[Cli]:
    world = build_world(tmp_path)
    log = _log_arguments(world)
    spawned: list[SyncSpawnRequest] = []

    def record(request: SyncSpawnRequest) -> None:
        spawned.append(request)

    with ExitStack() as resources:
        apps = wired_apps(world.ambient, resources=resources, start_sync=record)
        yield Cli(world, log, apps, spawned)


@pytest.fixture
def synced(cli: Cli) -> Cli:
    cli.owner_settings()
    _release(cli.state)
    return cli


def _ok(result: Result) -> str:
    assert result.exit_code == 0, result.output
    return result.output


# --- install --------------------------------------------------------------------------------------


def test_building_the_apps_reads_and_starts_nothing(synced: Cli) -> None:
    assert synced.claude_calls() == []
    assert synced.spawned == []
    assert not (synced.state / "yakiire.db").exists()


def test_install_puts_a_skill_in_the_folders_of_the_home(synced: Cli) -> None:
    _ok(synced.run(synced.apps.install, "skill:greet", "--agent", "claude-code", "--yes"))

    assert (synced.skill_folder("greet") / "SKILL.md").read_text("utf-8") == _skill_md("greet")
    assert "--version" in synced.claude_calls()
    assert synced.spawned == []
    synced.assert_no_native_change()


def test_a_background_sync_is_handed_the_folders_of_the_home(cli: Cli) -> None:
    cli.owner_settings()
    release = _release(cli.state)
    _write(release / "config" / "company.yaml", "version: 1\nsync: {auto_update: true}\n")

    _ok(cli.run(cli.apps.install, "skill:greet", "--agent", "claude-code", "--yes"))

    assert [request.env["HOME"] for request in cli.spawned] == [str(cli.home)]
    assert [request.env["YAKIIRE_HOME"] for request in cli.spawned] == [str(cli.state)]
    cli.assert_no_native_change()


def test_a_dry_run_shows_the_plan_and_writes_no_skill(synced: Cli) -> None:
    out = _ok(synced.run(synced.apps.install, "skill:greet", "--agent", "claude", "--dry-run"))

    assert "greet" in out
    assert not synced.skill_folder("greet").exists()
    synced.assert_no_native_change()


def test_the_declared_configuration_installs_its_skill_and_holds_back_the_plugin(
    cli: Cli,
) -> None:
    cli.owner_settings(DECLARED)
    _release(cli.state)

    result = cli.run(cli.apps.install, "--agent", "claude-code", "--yes")

    assert result.exit_code == 4, result.output
    assert "W_COMPONENT_NOT_INSTALLED" in result.output
    assert (cli.skill_folder("wave") / "SKILL.md").exists()
    assert not cli.skill_folder("greet").exists()
    cli.assert_no_native_change()


def test_install_of_a_claude_plugin_alone_is_refused_and_runs_no_native_command(
    synced: Cli,
) -> None:
    result = synced.run(synced.apps.install, "plugin:tools", "--agent", "claude-code", "--yes")

    assert result.exit_code != 0
    assert "native installs are refused" in result.output
    assert not synced.skill_folder("greet").exists()
    synced.assert_no_native_change()


def _record_older_native_plugin(cli: Cli) -> None:
    """A row for `tools` installed by the agent itself, at a version older than the release."""
    cli.state.chmod(0o700)
    cache = cli.home / ".claude" / "plugins" / "cache" / "acme" / "tools" / "0.9.0"
    cache.mkdir(parents=True)
    row = InstalledRow(
        id="01HZZZZZZZZZZZZZZZZZZZZZZZ",
        scope="user",
        scope_root=cli.home,
        agent="claude-code",
        kind="plugin",
        marketplace="acme",
        version="0.9.0",
        source_sha256="0" * 64,
        installed_sha256="0" * 64,
        mode="native",
        target_path=cache,
        status="installed",
        plugin="tools",
    )
    with closing(open_db(db_path(cli.state))) as conn:
        store = InstallStore(conn)
        with store.transaction():
            store.upsert_install(row)


def _plugin_versions(cli: Cli) -> list[str]:
    with closing(open_db(db_path(cli.state))) as conn:
        return [row.version for row in read_install_rows(conn) if row.kind == "plugin"]


def test_a_recorded_older_native_plugin_gets_neither_install_nor_update(cli: Cli) -> None:
    cli.owner_settings(DECLARED)
    _release(cli.state)
    _record_older_native_plugin(cli)
    assert _plugin_versions(cli) == ["0.9.0"]

    result = cli.run(cli.apps.install, "--agent", "claude-code", "--yes")

    assert result.exit_code == 4, result.output
    assert "native_installs_refused" in result.output
    assert _plugin_versions(cli) == ["0.9.0"]
    cli.assert_no_native_change()


def test_skipping_the_scan_on_a_terminal_installs_no_external_skill(tmp_path: Path) -> None:
    world = build_world(tmp_path, is_terminal=True, answers=("y", "y"))
    log = _log_arguments(world)

    with ExitStack() as resources:
        apps = wired_apps(world.ambient, resources=resources, start_sync=lambda request: None)
        cli = Cli(world, log, apps)
        cli.owner_settings()
        _write(cli.state / "local.yaml", LOCAL.replace(", max_tier: domain", ""))
        _release(cli.state)

        result = cli.run(
            apps.install, "skill:greet", "--agent", "claude-code", "--yes", "--no-scan"
        )

    assert result.exit_code == 3, result.output
    assert not cli.skill_folder("greet").exists()
    assert not (cli.home / ".agents" / "skills" / "greet").exists()
    cli.assert_no_native_change()


def _revoke_plugin(cli: Cli, name: str) -> None:
    """A local revocation of the plugin name `name` in the database of the state folder."""
    with closing(open_db(db_path(cli.state))) as conn:
        add_local_revocation(
            conn,
            kind="name",
            value=name,
            asset_kind="plugin",
            reason="withdrawn",
            reference=None,
            now_ms=SystemClock().now_ms(),
        )


@pytest.mark.parametrize("revoked", ["tools", "tools@acme", "toolkit", "toolkit@acme"])
def test_a_revoked_plugin_name_refuses_a_skills_dir_install_of_its_skill(
    cli: Cli, revoked: str
) -> None:
    cli.owner_settings()
    _release(cli.state, {"tools": "toolkit"})
    _revoke_plugin(cli, revoked)

    result = cli.run(cli.apps.skill, "add", "greet", "--agent", "claude-code", "--yes")

    assert result.exit_code == 3, result.output
    assert "revoked" in result.output
    assert not cli.skill_folder("greet").exists()
    assert not (cli.home / ".agents" / "skills" / "greet").exists()
    _ok(cli.run(cli.apps.skill, "add", "wave", "--agent", "claude-code", "--yes"))
    cli.assert_no_native_change()


def test_removing_a_recorded_native_plugin_runs_claude_in_the_home_of_the_command(
    cli: Cli,
) -> None:
    cli.owner_settings()
    _release(cli.state)
    _record_older_native_plugin(cli)
    log = cli.world.base / "claude-home.txt"
    cli.world.claude.write_text(
        f'#!/bin/sh\necho "$* HOME=$HOME" >> "{log}"\n'
        'if [ "$1" = "--version" ]; then echo "2.1.0 (Claude Code)"; else echo "[]"; fi\n',
        encoding="utf-8",
    )

    _ok(cli.run(cli.apps.plugin, "remove", "tools", "--agent", "claude-code"))

    calls = log.read_text(encoding="utf-8").splitlines()
    assert f"plugin uninstall tools@acme -s user HOME={cli.home}" in calls
    assert all(call.endswith(f"HOME={cli.home}") for call in calls)
    assert list(cli.world.real_home.iterdir()) == []


def test_without_a_synced_copy_an_install_says_to_sync(cli: Cli) -> None:
    result = cli.run(cli.apps.install, "skill:greet", "--yes")

    assert result.exit_code != 0
    assert "there is no marketplace copy" in result.output
    assert "internal error" not in result.output


def test_a_note_of_the_engine_goes_to_stderr(synced: Cli) -> None:
    _write(synced.state / "lock.json", "not json")

    result = synced.run(synced.apps.install, "skill:greet", "--agent", "claude-code", "--dry-run")

    assert result.exit_code == 0, result.output
    assert "warning: lock.json was not read" in result.stderr


# --- plugin and skill -----------------------------------------------------------------------------


def test_plugin_add_for_claude_is_refused_and_runs_no_native_command(synced: Cli) -> None:
    result = synced.run(synced.apps.plugin, "add", "tools", "--agent", "claude-code", "--yes")

    assert result.exit_code != 0
    assert "native installs are refused" in result.output
    synced.assert_no_native_change()


def test_plugin_add_as_links_installs_the_skills_of_the_plugin(synced: Cli) -> None:
    _ok(
        synced.run(
            synced.apps.plugin,
            "add",
            "tools",
            "--agent",
            "claude-code",
            "--mode",
            "skills-dir",
            "--yes",
        )
    )

    assert (synced.skill_folder("greet") / "SKILL.md").exists()
    listed = _ok(synced.run(synced.apps.plugin, "list", "--json"))
    assert "tools" in listed
    synced.assert_no_native_change()


def test_a_skill_is_added_listed_and_removed(synced: Cli) -> None:
    _ok(synced.run(synced.apps.skill, "add", "greet", "--agent", "claude-code", "--yes"))
    assert "greet" in _ok(synced.run(synced.apps.skill, "list", "--json"))
    assert "greet" in _ok(synced.run(synced.apps.skill, "info", "greet", "--json"))

    _ok(synced.run(synced.apps.skill, "remove", "greet", "--agent", "claude-code"))

    assert not synced.skill_folder("greet").exists()
    synced.assert_no_native_change()


# --- agent ----------------------------------------------------------------------------------------


def test_agent_list_and_detect_find_the_fake_claude(synced: Cli) -> None:
    assert "claude-code" in _ok(synced.run(synced.apps.agent, "list"))

    out = _ok(synced.run(synced.apps.agent, "detect", "--agent", "claude-code", "--json"))

    (found,) = json.loads(out)["agents"]
    assert (found["found"], found["path"]) == (True, str(synced.world.claude))
    synced.assert_no_native_change()


def test_agent_run_without_exec_previews_the_configuration(cli: Cli) -> None:
    cli.owner_settings(DECLARED)
    _release(cli.state)

    _ok(cli.run(cli.apps.agent, "run", "claude-code", "--no-exec", "--no-sync"))

    assert not cli.skill_folder("wave").exists()
    cli.assert_no_native_change()


def test_agent_run_of_claude_is_refused_before_anything_is_started(synced: Cli) -> None:
    result = synced.run(synced.apps.agent, "run", "claude-code", "--no-sync")

    assert result.exit_code == 1, result.output
    assert "claude is not started" in result.output
    assert synced.claude_calls() == []
    synced.assert_no_native_change()


def test_agent_run_of_another_agent_ends_without_starting_it(synced: Cli) -> None:
    log = synced.world.base / "codex-argv.txt"
    codex = synced.world.claude.with_name("codex")
    codex.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\necho "codex 1.0.0"\n', encoding="utf-8")
    codex.chmod(0o755)

    result = synced.run(synced.apps.agent, "run", "codex", "--no-sync")

    assert result.exit_code != 0
    assert "starting an agent is not wired in this build" in result.output
    assert set(log.read_text(encoding="utf-8").splitlines()) == {"--version"}
    synced.assert_no_native_change()


# --- config and persona ---------------------------------------------------------------------------


def test_config_shows_checks_and_locates_the_layers(synced: Cli) -> None:
    assert "acme" in _ok(synced.run(synced.apps.config, "show", "--json"))
    _ok(synced.run(synced.apps.config, "validate"))
    assert str(synced.state) in _ok(synced.run(synced.apps.config, "path"))
    synced.assert_no_native_change()


def test_a_persona_is_set_shown_and_unset(synced: Cli) -> None:
    listed = json.loads(_ok(synced.run(synced.apps.persona, "list", "--json")))
    name = listed["personas"][0]["name"]

    _ok(synced.run(synced.apps.persona, "set", name))
    assert name in (synced.state / "user.yaml").read_text(encoding="utf-8")
    assert name in _ok(synced.run(synced.apps.persona, "show", name))
    _ok(synced.run(synced.apps.persona, "unset", name))

    assert name not in (synced.state / "user.yaml").read_text(encoding="utf-8")
    assert (synced.state / "local.yaml").read_text(encoding="utf-8") == LOCAL
    synced.assert_no_native_change()


# --- import weight --------------------------------------------------------------------------------


def test_importing_the_module_loads_no_engine(tmp_path: Path) -> None:
    heavy = ("sqlite3", "yakiire.install.apply", "yakiire.install.gate", "yakiire.security")
    code = (
        "import sys, yakiire.wiring.apps; "
        f"print([name for name in {heavy!r} if name in sys.modules])"
    )

    done = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        env={"HOME": str(tmp_path), "PATH": str(tmp_path)},
    )

    assert done.stdout.strip() == "[]"

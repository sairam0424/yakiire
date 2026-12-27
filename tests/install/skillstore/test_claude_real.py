"""AT-S03-21, K-S03-1 and K-S03-2 against the REAL `claude` (free, no model call): HUMAN-RUN.

An agent never runs the claude binary (OD-W2-14), so every test here skips unless the run selects
the marker. The one command a person runs, with the finding of each probe printed:

    HOME="$(mktemp -d)" CLAUDE_CONFIG_DIR="$HOME/c" uv run --python 3.13 \
        pytest -m requires_claude tests/install -q -s

The `world` fixture then points HOME and every config dir of the test at the temp tree, and the
runner is handed an environment built from nothing but the temp tree and the directory of the
claude binary that was found before the fixture reset PATH.
"""

import json
import os
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from tests.install.support.env import SYSTEM_PATH_DIRS, TempWorld
from yakiire.install.adapters.claude import (
    ClaudeAdapter,
    parse_installed_plugins,
    parse_plugin_list,
)
from yakiire.install.roots import Roots
from yakiire.install.runner import Runner, require_success
from yakiire.install.seam import CatalogItem, PlanOptions, ScopeRef

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = [pytest.mark.requires_claude, pytest.mark.usefixtures("world", "write_audit")]

REAL_CLAUDE: Final = shutil.which("claude")  # looked up before any fixture resets PATH
FIXTURE: Final = "yakiire-fixture"
PLUGIN: Final = "probe-plug"
SKILL_BODY: Final = (
    "---\nname: plug-skill\ndescription: Fixture skill used only by AT-S03-21.\n---\nReply OK.\n"
)


@pytest.fixture
def human_run(request: pytest.FixtureRequest) -> str:
    """The path of the real claude, or a skip: only `-m requires_claude` runs these tests."""
    expression = str(request.config.getoption("markexpr", default="") or "")
    if "requires_claude" not in expression or "not requires_claude" in expression:
        pytest.skip("human-run: select it with -m requires_claude (OD-W2-14)")
    if REAL_CLAUDE is None:
        pytest.skip("the claude binary is not on PATH")
    return REAL_CLAUDE


def real_env(world: TempWorld, claude: str) -> dict[str, str]:
    path = os.pathsep.join((str(Path(claude).parent), *SYSTEM_PATH_DIRS))
    keys = (
        "HOME",
        "CLAUDE_CONFIG_DIR",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_TERMINAL_PROMPT",
    )
    return {"PATH": path, **{key: world.env[key] for key in keys}}


def write_release(root: Path, version: str) -> Path:
    """One release of the fixture marketplace: three files, as AT-S03-21 words them."""
    manifest = {
        "name": FIXTURE,
        "owner": {"name": "Yakiire Fixture"},
        "plugins": [{"name": PLUGIN, "source": f"./{PLUGIN}", "version": version}],
    }
    (root / ".claude-plugin").mkdir(parents=True)
    (root / ".claude-plugin" / "marketplace.json").write_text(json.dumps(manifest))
    plugin = root / PLUGIN
    (plugin / ".claude-plugin").mkdir(parents=True)
    (plugin / ".claude-plugin" / "plugin.json").write_text(
        json.dumps({"name": PLUGIN, "version": version})
    )
    (plugin / "skills" / "plug-skill").mkdir(parents=True)
    (plugin / "skills" / "plug-skill" / "SKILL.md").write_text(SKILL_BODY)
    return root


def item(version: str, source: Path) -> CatalogItem:
    return CatalogItem("plugin", PLUGIN, FIXTURE, version, source / PLUGIN, skills=("plug-skill",))


def registry_of(env: Mapping[str, str]) -> Path:
    return Path(env["CLAUDE_CONFIG_DIR"]) / "plugins" / "installed_plugins.json"


def test_at_s03_21_a_real_claude_installs_the_fixture_plugin_and_lists_it(
    world: TempWorld, human_run: str
) -> None:
    env = real_env(world, human_run)
    runner = Runner(env=env, cwd=world.home)
    market = write_release(world.root / FIXTURE, "0.0.1")
    adapter = ClaudeAdapter(runner, marketplace_current=lambda name: market)
    ops = adapter.plan_item(
        item("0.0.1", market), ScopeRef("user", world.home), Roots(world.home), PlanOptions()
    )
    results = [adapter.apply(op) for op in ops]
    assert [r.ok for r in results] == [True], results
    entries = {e.key: e for e in parse_installed_plugins(registry_of(env))}
    entry = entries[f"{PLUGIN}@{FIXTURE}"]
    assert (entry.scope, entry.version) == ("user", "0.0.1")
    listing = runner.run(["claude", "plugin", "list", "--json"])
    require_success("claude-code", listing, what="plugin list")
    ids = {row.id for row in parse_plugin_list(listing.stdout)}
    assert f"{PLUGIN}@{FIXTURE}" in ids  # the three cc-plugin-*@builtin rows are not asserted
    print(f"AT-S03-21: key {PLUGIN}@{FIXTURE} scope {entry.scope} version {entry.version}")


def test_k_s03_01_a_directory_marketplace_reached_through_current_follows_a_flip(
    world: TempWorld, human_run: str
) -> None:
    """yakiire registers a real folder that it rewrites in place, not a `current` link (S03
    lead-1; the name keeps its K prefix). Claude must say it reads the plugin in that folder,
    not in its install cache, and must follow the rewrite."""
    env = real_env(world, human_run)
    runner = Runner(env=env, cwd=world.home)
    market = write_release(world.root / "native" / FIXTURE, "0.0.1")
    adapter = ClaudeAdapter(runner, marketplace_current=lambda name: market)
    scope = ScopeRef("user", world.home)
    (op,) = adapter.plan_item(item("0.0.1", market), scope, Roots(world.home), PlanOptions())
    result = adapter.apply(op)
    assert result.ok, result
    print(f"K-S03-1: listed {result.listed}, readFromFolder {result.read_from}")
    assert result.listed is True
    assert result.read_from is not None
    assert os.path.realpath(result.read_from) == os.path.realpath(market / PLUGIN)
    shutil.rmtree(market)
    write_release(market, "0.0.2")
    for argv in (
        ["claude", "plugin", "marketplace", "update", FIXTURE],
        ["claude", "plugin", "update", f"{PLUGIN}@{FIXTURE}", "-s", "user"],
    ):
        require_success("claude-code", runner.run(argv), what=" ".join(argv[1:3]))
    versions = sorted(e.version or "" for e in parse_installed_plugins(registry_of(env)))
    print(f"K-S03-1: versions after the flip and both updates: {versions}")
    assert versions == ["0.0.2"], (
        "K-S03-1 failed: re-add the marketplace per release (spec fallback, +4 h)"
    )


def test_k_s03_02_scope_local_leaves_tracked_files_alone(world: TempWorld, human_run: str) -> None:
    env = real_env(world, human_run)
    project = world.root / "repo"
    project.mkdir()
    git = ["git", "-c", "user.name=probe", "-c", "user.email=probe@example.invalid"]
    (project / "tracked.txt").write_text("tracked\n")
    for argv in (["init", "-q"], ["add", "tracked.txt"], ["commit", "-q", "-m", "seed"]):
        subprocess.run([*git, *argv], cwd=project, env=env, check=True, capture_output=True)
    runner = Runner(env=env, cwd=world.home)
    market = write_release(world.root / FIXTURE, "0.0.1")
    adapter = ClaudeAdapter(runner, marketplace_current=lambda name: market)
    ref = ScopeRef("project", project)
    (op,) = adapter.plan_item(item("0.0.1", market), ref, Roots(world.home, project), PlanOptions())
    assert adapter.apply(op).ok
    status = subprocess.run(
        [*git, "status", "--porcelain"],
        cwd=project,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    print(f"K-S03-2: git status --porcelain after --scope local: {status!r}")
    tracked = [line for line in status.splitlines() if not line.startswith("??")]
    assert tracked == [], f"K-S03-2 failed: tracked files changed: {tracked}"

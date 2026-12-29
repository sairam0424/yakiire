"""The engine of one command: real detection, database, adapters, gate and context, over temp
folders with a fake `claude` on the PATH."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path

import pytest

from tests.supplychain.lock_support import basic_entry, lock_of
from tests.wiring.support import UNPICKED, World, build_world
from yakiire.core.clock import SystemClock
from yakiire.core.folderhash import MAX_FILE_BYTES
from yakiire.install.add_skill import add_skill
from yakiire.install.cli_ask import gate_choice
from yakiire.install.cli_deps import EngineParts, default_deps, engine_of
from yakiire.install.errors import InstallError
from yakiire.install.frozen import LockSnapshot
from yakiire.install.gate import GateCandidate, GateOutcome
from yakiire.install.member_gate import MemberCandidate
from yakiire.install.native_apply import SHIPPED_NATIVE_POLICY
from yakiire.install.remove import RemoveOptions, remove_items
from yakiire.install.roots import Roots
from yakiire.install.seam import ItemRequest
from yakiire.install.skillstore.hashroles import strict_folder_hash
from yakiire.security.models import RULESET_VERSION
from yakiire.supplychain.homecheck import ledger_mirror_path
from yakiire.supplychain.lockfile import lock_key, write_lock
from yakiire.supplychain.revocation import add_local_revocation
from yakiire.supplychain.views import RevocationKind
from yakiire.wiring.context import roots_for
from yakiire.wiring.engine import engine_for

SHA12 = "0123456789ab"
PLUGIN = "tools"
ENTRY = "toolkit"  # a catalog name that the folder and the plugin.json of PLUGIN do not have
SKILL = "greet"
LOCAL = (
    "version: 1\nmarketplace: {name: acme, url: 'https://example.com/acme.git', max_tier: domain}\n"
)
OPT_IN = {"min_provenance": {"domain": 0}}
EMPTY_LOCK = {
    "lockVersion": 1,
    "generatedAt": "2026-01-01T00:00:00Z",
    "marketplaces": {},
    "entries": [],
}
SKILL_MD = f"---\nname: {SKILL}\ndescription: Says hello.\n---\n\n# Greet\n\nSay hello.\n"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _release(state: Path, entry_name: str = PLUGIN) -> Path:
    """A synced release of the acme marketplace with one domain plugin holding one skill; the
    catalog lists the plugin as `entry_name`."""
    market = state / "marketplaces" / "acme"
    release = market / "releases" / SHA12
    entry = {
        "name": entry_name,
        "source": f"./plugins/{PLUGIN}",
        "version": "1.0.0",
        "metadata": {"tier": "domain", "area": "fixtures", "owners": ["acme"]},
    }
    document = {"name": "acme", "owner": {"name": "Acme"}, "plugins": [entry]}
    _write(release / ".claude-plugin" / "marketplace.json", json.dumps(document))
    plugin = release / "plugins" / PLUGIN
    _write(
        plugin / ".claude-plugin" / "plugin.json",
        json.dumps({"name": PLUGIN, "version": "1.0.0"}),
    )
    _write(plugin / "skills" / SKILL / "SKILL.md", SKILL_MD)
    (market / "current").symlink_to(Path("releases") / SHA12)
    return release


@dataclass(frozen=True)
class Stage:
    world: World
    roots: Roots
    resources: ExitStack
    warnings: list[str]

    @property
    def state(self) -> Path:
        return self.world.temp_home / ".yakiire"

    @property
    def release(self) -> Path:
        return self.state / "marketplaces" / "acme" / "releases" / SHA12

    def owner_settings(self, policy: object = OPT_IN) -> None:
        """The owner's own files: the marketplace with its tier cap, and the policy."""
        _write(self.state / "local.yaml", LOCAL)
        self.state.chmod(0o700)
        if policy is not None:
            _write(self.state / "security" / "policy.json", json.dumps(policy))
            (self.state / "security").chmod(0o700)

    def parts(self, *, no_scan: bool = False) -> EngineParts:
        choice = gate_choice(yes=True, no_scan=no_scan, prompt=None)
        return engine_for(
            self.world.ambient,
            self.roots,
            choice,
            resources=self.resources,
            warn=self.warnings.append,
        )

    def install(self, parts: EngineParts) -> Path:
        """Install the skill for claude-code in the user scope; the folder it lands in."""
        add_skill(
            SKILL,
            scope="user",
            agent="claude-code",
            dry_run=False,
            roots=self.roots,
            deps=parts.install_deps,
        )
        return self.world.temp_home / ".claude" / "skills" / SKILL


def _stage(world: World, resources: ExitStack) -> Stage:
    roots = roots_for(world.ambient, world.temp_home, world.work)
    return Stage(world, roots, resources, [])


@pytest.fixture
def stage(tmp_path: Path) -> Iterator[Stage]:
    world = build_world(tmp_path)
    with ExitStack() as resources:
        yield _stage(world, resources)


@pytest.fixture
def synced(stage: Stage) -> Stage:
    stage.owner_settings()
    _release(stage.state)
    return stage


@pytest.fixture
def project(tmp_path: Path) -> Iterator[Stage]:
    world = build_world(tmp_path)
    (world.work / ".git").mkdir()
    with ExitStack() as resources:
        yield _stage(world, resources)


def _candidate(stage: Stage, tier: str) -> GateCandidate:
    tree = stage.release / "plugins" / PLUGIN / "skills" / SKILL
    return GateCandidate(
        kind="skill", name=SKILL, origin="acme", tier=tier, tree=tree, version="1.0.0"
    )


def _answer(outcome: GateOutcome) -> tuple[str, str]:
    return outcome.decision, outcome.reason


def _revoke(parts: EngineParts, kind: RevocationKind, value: str, *, named: str = "skill") -> None:
    add_local_revocation(
        parts.install_deps.db,
        kind=kind,
        value=value,
        asset_kind=named if kind == "name" else None,
        reason="withdrawn",
        reference=None,
        now_ms=SystemClock().now_ms(),
    )


def test_the_parts_hold_the_answerers_of_the_choice(synced: Stage) -> None:
    bound = partial(
        engine_for, synced.world.ambient, resources=synced.resources, warn=synced.warnings.append
    )
    choice = gate_choice(yes=True, no_scan=False, prompt=None)

    parts = engine_of(replace(default_deps(), engine_for=bound), synced.roots, choice)

    assert parts.install_deps.asker is choice.asker
    assert parts.install_deps.override is choice.override
    assert parts.install_deps.configured_marketplace == "acme"


def test_detection_runs_in_the_folders_of_the_roots(synced: Stage) -> None:
    hosts = synced.parts().install_deps.hosts

    assert hosts["claude-code"].found and hosts["claude-code"].runnable
    assert not hosts["codex"].found
    assert synced.world.recorded()["HOME"] == str(synced.world.temp_home)
    assert UNPICKED not in synced.world.recorded()
    assert list(synced.world.real_home.iterdir()) == []


def test_an_installed_skill_shows_in_the_state_and_on_disk(synced: Stage) -> None:
    parts = synced.parts()

    target = synced.install(parts)

    assert (target / "SKILL.md").read_text(encoding="utf-8") == SKILL_MD
    (row,) = parts.install_deps.state_for().rows
    assert (row.target_path, row.status) == (target, "installed")
    assert parts.install_deps.disk_for() == {target: row.installed_sha256}
    assert list(synced.world.real_home.iterdir()) == []


def test_a_changed_and_then_a_missing_folder_show_on_disk(synced: Stage) -> None:
    parts = synced.parts()
    target = synced.install(parts)
    (row,) = parts.install_deps.state_for().rows

    (target / "SKILL.md").write_text("changed\n", encoding="utf-8")

    assert parts.install_deps.disk_for()[target] not in (None, row.installed_sha256)

    shared = synced.world.temp_home / ".agents" / "skills" / SKILL
    shared.rename(synced.world.base / "moved-shared")

    assert parts.install_deps.disk_for() == {target: None}

    target.rename(synced.world.base / "moved-away")

    assert parts.install_deps.disk_for() == {target: None}
    assert parts.install_deps.state_for().rows[0].status == "missing"


def _link_in_the_shared_folder(shared: Path, target: Path, aside: Path) -> None:
    (shared / "extra.md").symlink_to(aside)


def _pipe_in_the_shared_folder(shared: Path, target: Path, aside: Path) -> None:
    os.mkfifo(shared / "pipe")


def _oversize_file_in_the_shared_folder(shared: Path, target: Path, aside: Path) -> None:
    with (shared / "big.bin").open("wb") as handle:
        handle.truncate(MAX_FILE_BYTES + 1)


def _shared_folder_behind_a_link(shared: Path, target: Path, aside: Path) -> None:
    shared.rename(aside)
    shared.symlink_to(aside)


def _agent_link_to_another_folder(shared: Path, target: Path, aside: Path) -> None:
    _write(aside / "SKILL.md", SKILL_MD)
    target.unlink()
    target.symlink_to(aside)


def _agent_link_to_itself(shared: Path, target: Path, aside: Path) -> None:
    target.unlink()
    target.symlink_to(target)


@pytest.mark.parametrize(
    "change",
    [
        _link_in_the_shared_folder,
        _pipe_in_the_shared_folder,
        _oversize_file_in_the_shared_folder,
        _shared_folder_behind_a_link,
        _agent_link_to_another_folder,
        _agent_link_to_itself,
    ],
)
def test_a_changed_link_or_shared_folder_measures_as_different(
    synced: Stage, change: Callable[[Path, Path, Path], None]
) -> None:
    parts = synced.parts()
    target = synced.install(parts)
    (row,) = parts.install_deps.state_for().rows
    assert parts.install_deps.disk_for() == {target: row.installed_sha256}

    shared = synced.world.temp_home / ".agents" / "skills" / SKILL
    change(shared, target, synced.world.base / "aside")

    assert parts.install_deps.disk_for()[target] not in (None, row.installed_sha256)


def test_without_the_owner_policy_a_domain_skill_is_refused(stage: Stage) -> None:
    stage.owner_settings(policy=None)
    _release(stage.state)

    with pytest.raises(InstallError) as refused:
        stage.install(stage.parts())

    assert "provenance" in f"{refused.value} {refused.value.details}"
    assert not (stage.world.temp_home / ".claude" / "skills" / SKILL).exists()


@pytest.mark.parametrize("no_scan", [False, True])
def test_a_recorded_revocation_refuses_the_skill(synced: Stage, no_scan: bool) -> None:
    parts = synced.parts(no_scan=no_scan)
    _revoke(parts, "name", SKILL)

    outcome = parts.install_deps.gate.decide(_candidate(synced, "external"))

    assert _answer(outcome) == ("deny", "revoked")


def _renamed(stage: Stage) -> Path:
    """A synced release whose catalog entry `toolkit` is the plugin of the folder `tools`."""
    stage.owner_settings()
    return _release(stage.state, ENTRY)


@pytest.mark.parametrize("no_scan", [False, True])
def test_the_gate_refuses_a_skill_by_the_catalog_name_of_its_plugin(
    stage: Stage, no_scan: bool
) -> None:
    _renamed(stage)
    parts = stage.parts(no_scan=no_scan)
    _revoke(parts, "name", ENTRY, named="plugin")

    outcome = parts.install_deps.gate.decide(_candidate(stage, "external"))

    assert _answer(outcome) == ("deny", "revoked")


def test_the_lock_verifier_asks_the_catalog_name_of_the_plugin(stage: Stage) -> None:
    release = _renamed(stage)
    digest = strict_folder_hash(release / "plugins" / PLUGIN / "skills" / SKILL)
    basic = basic_entry(name=SKILL, origin="acme", folder_hash=digest)
    entry = replace(
        basic,
        tier="external",
        approved_at_tier="external",
        scan=replace(basic.scan, ruleset_version=RULESET_VERSION),
    )
    write_lock(stage.state / "skills.lock", lock_of(entry))
    parts = stage.parts()
    assert parts.skills_lock is not None
    key = lock_key("skill", SKILL, "acme")
    assert parts.skills_lock.check(key, digest) == "match"

    _revoke(parts, "name", ENTRY, named="plugin")

    assert parts.skills_lock.check(key, digest) == "mismatch"


@pytest.mark.parametrize("no_scan", [False, True])
def test_a_revoked_member_refuses_the_whole_plugin(synced: Stage, no_scan: bool) -> None:
    parts = synced.parts(no_scan=no_scan)
    plugin = synced.release / "plugins" / PLUGIN
    member = strict_folder_hash(plugin / "skills" / SKILL)
    _revoke(parts, "skill_sha256", member)
    candidate = MemberCandidate(
        kind="plugin",
        name=PLUGIN,
        origin="acme",
        tier="external",
        tree=plugin,
        version="1.0.0",
        member_hashes=(member,),
    )

    assert _answer(parts.install_deps.gate.decide(candidate)) == ("deny", "revoked")


def test_skipping_the_scan_refuses_every_tier(synced: Stage) -> None:
    gate = synced.parts(no_scan=True).install_deps.gate

    for tier in ("always-on", "core", "domain", "external"):
        assert gate.decide(_candidate(synced, tier)).decision == "deny", tier


def test_skipping_the_scan_keeps_a_refusal_by_policy(stage: Stage) -> None:
    stage.owner_settings(policy={"forbidden": [f"{SKILL}@acme"]})
    _release(stage.state)
    gate = stage.parts(no_scan=True).install_deps.gate

    assert _answer(gate.decide(_candidate(stage, "external"))) == ("deny", "revoked")


def test_the_context_carries_the_shipped_native_policy_and_the_roots(synced: Stage) -> None:
    context = synced.parts().install_deps.ctx_for({})

    assert context.options.native_policy == SHIPPED_NATIVE_POLICY
    assert context.roots == synced.roots


def test_a_removal_takes_the_folder_away_and_is_recorded(synced: Stage) -> None:
    parts = synced.parts()
    target = synced.install(parts)
    built = parts.install_deps

    remove_items(
        [ItemRequest("skill", SKILL)],
        cfg=built.base_cfg,
        state=built.state_for(),
        adapters_for=built.adapters_for,
        db=built.db,
        ctx=built.ctx_for({}),
        withdraw=parts.withdraw,
        options=RemoveOptions(),
    )

    assert not target.exists()
    mirror = ledger_mirror_path(synced.state).read_text(encoding="utf-8")
    events = [json.loads(line) for line in mirror.splitlines()]
    assert f"skill:{SKILL}@acme" in json.dumps([e for e in events if "remove" in e.values()])


def test_without_a_synced_copy_the_engine_builds_and_the_catalog_is_refused(stage: Stage) -> None:
    deps = stage.parts().install_deps

    assert deps.configured_marketplace == ""
    with pytest.raises(InstallError) as refused:
        deps.catalog_for(None)
    assert refused.value.code == "E_MARKETPLACE_INVALID"


def test_no_lock_files_mean_no_lock_parts(synced: Stage) -> None:
    parts = synced.parts()

    assert parts.lock is None
    assert parts.skills_lock is None


def test_the_user_lock_files_are_read_from_the_state_folder(synced: Stage) -> None:
    _write(synced.state / "lock.json", json.dumps(EMPTY_LOCK))
    _write(synced.state / "skills.lock", "{}")

    parts = synced.parts()

    assert parts.lock == LockSnapshot(())
    assert parts.skills_lock is not None


def test_a_project_reads_its_own_lock_file(project: Stage) -> None:
    project.owner_settings()
    _write(project.state / "lock.json", "not json")
    _write(project.world.work / ".yakiire" / "lock.json", json.dumps(EMPTY_LOCK))

    assert project.parts().lock == LockSnapshot(())
    assert project.warnings == []


def test_an_unreadable_lock_file_is_reported_and_matches_nothing(synced: Stage) -> None:
    _write(synced.state / "lock.json", "not json")

    parts = synced.parts()

    assert parts.lock == LockSnapshot(())
    assert any("lock.json" in note for note in synced.warnings)


def test_the_notes_of_the_project_policy_reach_the_caller(project: Stage) -> None:
    project.owner_settings()
    weaker = {"min_provenance": {"core": 0}}
    _write(project.world.work / ".yakiire" / "security-policy.json", json.dumps(weaker))

    project.parts()

    assert any(note.startswith("project policy:") for note in project.warnings)


def test_closing_the_resources_closes_the_database(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    with ExitStack() as resources:
        db = _stage(world, resources).parts().install_deps.db
        db.execute("SELECT 1")

    with pytest.raises(sqlite3.ProgrammingError):
        db.execute("SELECT 1")


def test_importing_the_module_loads_no_engine(tmp_path: Path) -> None:
    heavy = ("sqlite3", "yakiire.install.apply", "yakiire.install.gate", "yakiire.security")
    code = (
        "import sys, yakiire.wiring.engine; "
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

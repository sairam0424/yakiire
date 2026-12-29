"""`sync` over a made-up process: the marketplace of `local.yaml`, the install gate and the
updater, with a fake remote and fake agent programs."""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any, Final

import pytest
from typer.testing import CliRunner, Result

from tests.install.support import pure_arms
from tests.install.support.sync_fakes import FakeRemote, tar_of
from tests.wiring.support import MOVED, UNPICKED, World, build_world
from yakiire.core.clock import SystemClock
from yakiire.core.config import db_path
from yakiire.core.db import open_db
from yakiire.core.folderhash import folder_hash
from yakiire.core.ids import UlidGenerator
from yakiire.install.adapters import AdapterDeps, build_adapters
from yakiire.install.apply import apply_plan
from yakiire.install.gate_plan import gate_plan
from yakiire.install.gate_s12 import S12Gate, open_gate
from yakiire.install.native_policy import HELD_CODE
from yakiire.install.native_source import marketplace_folder
from yakiire.install.reconcile import plan_reconcile
from yakiire.install.seam import InstalledRow, InstalledState, PlanOptions
from yakiire.install.store import InstallStore, MarketplaceRecord
from yakiire.install.sync.feed import FEED_RELATIVE
from yakiire.install.sync.gitrun import ProcGit
from yakiire.install.sync.release import SyncLayout
from yakiire.supplychain.baseline_event import ledger_for
from yakiire.supplychain.lock_context import LockDeps
from yakiire.supplychain.revocation import add_local_revocation
from yakiire.supplychain.terminal_gate import SystemTerminal
from yakiire.wiring.apply_context import apply_context
from yakiire.wiring.context import child_environ, config_for, roots_for, runner_for
from yakiire.wiring.sync import sync_app_for, sync_deps_factory

URL: Final = "https://example.com/acme.git"
OLD_SHA: Final = "1" * 40
NEW_SHA: Final = "2" * 40
FEED_SHA: Final = "e" * 40
OLD_BODY: Final = "Write the notes as a short list, one point per line."
NEW_BODY: Final = "Write the notes as a numbered list, one point per line."
OFFERED_BODY: Final = "Write the notes as a table, one point per row."
REFUSED: Final = [f"{pure_arms.EXP_ID}:candidate_revoked"]
DOMAIN_OPT_IN: Final = {"min_provenance": {"domain": 0}}


def _skill_md(body: str) -> str:
    return (
        "---\nname: tidy\n"
        "description: Puts meeting notes into a short list. Use when asked to tidy notes.\n---\n\n"
        f"# Tidy notes\n\n{body}\n"
    )


def _release(version: str, body: str, listed: str = "p") -> bytes:
    """A release of one skill. `listed` is the name the catalog has for the plugin; its folder and
    its plugin.json name stay `p`."""
    plugin = {
        "name": listed,
        "source": "./plugins/p",
        "version": version,
        "metadata": {"tier": "domain"},
    }
    catalog = {"name": "acme", "owner": {"name": "Acme"}, "plugins": [plugin]}
    return tar_of(
        {
            ".claude-plugin/marketplace.json": json.dumps(catalog).encode(),
            "plugins/p/.claude-plugin/plugin.json": json.dumps(
                {"name": "p", "version": version}
            ).encode(),
            "plugins/p/skills/tidy/SKILL.md": _skill_md(body).encode(),
        }
    )


def _remote(sha: str, version: str, body: str, listed: str = "p") -> FakeRemote:
    return FakeRemote({"release": sha}, {sha: _release(version, body, listed)})


def _old(listed: str = "p") -> FakeRemote:
    return _remote(OLD_SHA, "1.0.0", OLD_BODY, listed)


def _new(listed: str = "p") -> FakeRemote:
    return _remote(NEW_SHA, "1.1.0", NEW_BODY, listed)


@dataclass(frozen=True)
class Kit:
    world: World
    state: Path
    calls: Path

    def sync(self, remote: FakeRemote, *args: str) -> Result:
        app = sync_app_for(self.world.ambient, transport=remote)
        return CliRunner().invoke(app, list(args))

    def local_yaml(self, **marketplace: str) -> None:
        lines = "".join(f"  {key}: {json.dumps(value)}\n" for key, value in marketplace.items())
        (self.state / "local.yaml").write_text(
            f"version: 1\nmarketplace:\n{lines}", encoding="utf-8"
        )

    def configured(self, **changes: str) -> None:
        self.local_yaml(**{"name": "acme", "url": URL, "max_tier": "domain", **changes})

    def policy(self, document: Mapping[str, object]) -> None:
        folder = self.state / "security"
        folder.mkdir(mode=0o700, exist_ok=True)
        (folder / "policy.json").write_text(json.dumps(document), encoding="utf-8")

    @contextmanager
    def store(self) -> Iterator[InstallStore]:
        """The install store of the state folder, in one committed transaction."""
        clock = SystemClock()
        with closing(open_db(db_path(self.state))) as conn:
            store = InstallStore(conn, clock, UlidGenerator(clock))
            with store.transaction():
                yield store

    def marketplaces(self) -> tuple[MarketplaceRecord, ...]:
        with self.store() as store:
            return store.marketplaces()

    def program_calls(self) -> list[str]:
        return self.calls.read_text("utf-8").splitlines() if self.calls.exists() else []


def _program(path: Path, calls: Path, record: Path, version_line: str) -> None:
    path.write_text(
        f'#!/bin/sh\necho "{path.name} $*" >> "{calls}"\n/usr/bin/env > "{record}"\n'
        f'echo "{version_line}"\n',
        encoding="utf-8",
    )
    path.chmod(0o755)


@pytest.fixture
def kit(tmp_path: Path) -> Kit:
    base = tmp_path.resolve()
    world = build_world(base, extra={"PATH": str(base / "bin")})
    calls = base / "program-calls.txt"
    _program(world.claude, calls, world.record, "2.1.0 (Claude Code)")
    _program(world.claude.with_name("codex"), calls, base / "codex-env.txt", "codex-cli 0.50.0")
    state = Path(world.ambient.environ["YAKIIRE_HOME"])
    state.mkdir(mode=0o700)
    return Kit(world, state, calls)


def _lock_deps(cwd: Path) -> LockDeps:
    from yakiire.core.events import NullSink

    clock = SystemClock()
    return LockDeps(clock, UlidGenerator(clock), {}, SystemTerminal(), NullSink(), cwd)


def _install(kit: Kit, cwd: Path | None = None) -> None:
    """Install what the layers of `cwd` ask for, from the synced release, for codex."""
    ambient = kit.world.ambient
    roots = roots_for(ambient, None, cwd)
    env = child_environ(ambient, roots)
    bundle = config_for(roots, env)
    catalog = bundle.catalog_for(None)
    native = kit.state / "native"
    deps = AdapterDeps(runner_for(ambient, roots), partial(marketplace_folder, native))
    hosts = {agent: each.detect(env) for agent, each in build_adapters(deps).items()}
    plan = plan_reconcile(
        bundle.cfg,
        catalog,
        hosts,
        InstalledState(()),
        PlanOptions(prune=False, force=False),
        roots=roots,
    )
    deps_of_gate = _lock_deps(roots.cwd or kit.state)
    with open_gate(kit.state, deps_of_gate, catalog=catalog) as gate:
        tokens = gate_plan(plan, catalog, gate)
    clock = SystemClock()
    with closing(open_db(db_path(kit.state))) as conn:
        ctx = apply_context(roots, conn=conn, clock=clock, ids=UlidGenerator(clock), tokens=tokens)
        report = apply_plan(
            plan,
            lambda applier: build_adapters(replace(deps, applier=applier)),
            conn,
            ctx=ctx,
        )
    assert [each.status for each in report.outcomes] == ["applied"], report.outcomes


def _installed(
    kit: Kit, extra: str = "", *, wanted: str = "skills: [tidy]", listed: str = "p"
) -> Path:
    """A first sync, then `wanted` installed for the user; the SKILL.md of `tidy`."""
    kit.configured()
    kit.policy(DOMAIN_OPT_IN)
    assert kit.sync(_old(listed)).exit_code == 0
    (kit.state / "user.yaml").write_text(
        f"version: 1\nagents: [codex]\n{wanted}\n{extra}", encoding="utf-8"
    )
    _install(kit)
    installed = kit.world.real_home / ".agents" / "skills" / "tidy" / "SKILL.md"
    assert OLD_BODY in installed.read_text("utf-8")
    return installed


def _json(result: Result) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(result.output)
    return document


# --- the marketplace ------------------------------------------------------------------------------


def test_the_marketplace_of_local_yaml_is_recorded_and_synced(kit: Kit) -> None:
    kit.configured()

    result = kit.sync(_old(), "--json")

    assert result.exit_code == 0, result.output
    (run,) = _json(result)["syncs"]
    assert (run["marketplace"], run["status"], run["to_sha"]) == ("acme", "ok", OLD_SHA)
    (row,) = kit.marketplaces()
    assert (row.name, row.url, row.ref, row.current_sha) == ("acme", URL, "release", OLD_SHA)


def test_only_the_marketplace_of_local_yaml_is_synced(kit: Kit) -> None:
    with kit.store() as store:
        store.upsert_marketplace("other", "https://example.com/other.git")
    kit.configured()
    remote = _old()

    result = kit.sync(remote, "--json")

    assert [each["marketplace"] for each in _json(result)["syncs"]] == ["acme"]
    assert ("ensure_repo", "other.git") not in remote.calls
    assert [call for call in remote.calls if call[0] == "fetch"] == [("fetch", "release")]


@pytest.mark.parametrize("marketplace", [None, {"name": "acme", "max_tier": "domain"}])
def test_without_a_url_in_local_yaml_nothing_is_fetched(
    kit: Kit, marketplace: dict[str, str] | None
) -> None:
    with kit.store() as store:
        store.upsert_marketplace("acme", URL)
    if marketplace is not None:
        kit.local_yaml(**marketplace)
    remote = _old()

    result = kit.sync(remote)

    assert result.exit_code == 0, result.output
    assert "no marketplaces recorded" in result.output
    assert remote.calls == []


def test_a_project_folder_cannot_name_the_marketplace(kit: Kit) -> None:
    (kit.world.work / ".yakiire.local.yaml").write_text(
        "version: 1\nmarketplace: {name: elsewhere, url: https://example.com/x.git}\n",
        encoding="utf-8",
    )
    remote = _old()

    result = kit.sync(remote)

    assert result.exit_code == 0, result.output
    assert remote.calls == []
    assert kit.marketplaces() == ()


@pytest.mark.parametrize(
    "url", ["http://example.com/acme.git", "https://user:secretword@example.com/acme.git"]
)
def test_a_url_the_sync_does_not_fetch_is_refused_and_not_recorded(kit: Kit, url: str) -> None:
    kit.configured(url=url)
    remote = _old()

    result = kit.sync(remote)

    assert result.exit_code == 2, result.output
    assert "acme: refused (E_URL_SCHEME)" in result.output
    assert "secretword" not in result.output
    assert remote.calls == []
    assert kit.marketplaces() == ()


def test_a_local_yaml_that_does_not_parse_is_reported(kit: Kit) -> None:
    (kit.state / "local.yaml").write_text("version: 1\nmarketplace: [\n", encoding="utf-8")

    result = kit.sync(_old())

    assert result.exit_code != 0
    assert isinstance(result.exception, SystemExit)
    assert result.output.startswith("error: ")


# --- the updater ----------------------------------------------------------------------------------


def test_an_installed_skill_follows_the_new_release(kit: Kit) -> None:
    installed = _installed(kit)

    result = kit.sync(_new(), "--json")

    assert result.exit_code == 0, result.output
    (run,) = _json(result)["syncs"]
    assert (run["items_updated"], run["partial"]) == (1, False)
    assert NEW_BODY in installed.read_text("utf-8")


def _no_opt_in(kit: Kit) -> None:
    kit.policy({})


def _no_tier_cap(kit: Kit) -> None:
    kit.local_yaml(name="acme", url=URL)


def _revoked_name(kit: Kit, value: str = "tidy", asset_kind: str = "skill") -> None:
    deps = _lock_deps(kit.world.work)
    handle = ledger_for(kit.state, deps.clock, deps.ids, write=True)
    assert handle is not None
    with closing(handle):
        add_local_revocation(
            handle.conn,
            kind="name",
            value=value,
            asset_kind=asset_kind,
            reason="withdrawn",
            reference=None,
            now_ms=deps.clock.now_ms(),
        )


def _broken_policy(kit: Kit) -> None:
    (kit.state / "security" / "policy.json").write_text("{", encoding="utf-8")


@pytest.mark.parametrize("change", [_no_opt_in, _no_tier_cap, _revoked_name, _broken_policy])
def test_an_update_the_gate_refuses_is_reported_and_not_applied(kit: Kit, change: Any) -> None:
    installed = _installed(kit)
    change(kit)

    result = kit.sync(_new(), "--json")

    assert result.exit_code == 4, result.output
    (run,) = _json(result)["syncs"]
    assert run["items_updated"] == 0
    assert [note for note in run["notes"] if note.startswith("update_failed:")]
    assert OLD_BODY in installed.read_text("utf-8")


@pytest.mark.parametrize("listed", ["p", "writing"])
def test_a_plugin_revoked_by_name_refuses_the_update_of_its_skill(kit: Kit, listed: str) -> None:
    installed = _installed(kit, listed=listed)
    _revoked_name(kit, listed, "plugin")

    result = kit.sync(_new(listed), "--json")

    assert result.exit_code == 4, result.output
    (run,) = _json(result)["syncs"]
    assert run["items_updated"] == 0
    assert OLD_BODY in installed.read_text("utf-8")


def test_the_project_policy_of_a_recorded_root_holds_its_update_back(kit: Kit) -> None:
    kit.configured()
    kit.policy(DOMAIN_OPT_IN)
    assert kit.sync(_old()).exit_code == 0
    repo = kit.world.base / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".yakiire").mkdir()
    (repo / ".yakiire" / "yakiire.yaml").write_text(
        "version: 1\nagents: [codex]\nskills: [tidy]\n", encoding="utf-8"
    )
    _install(kit, repo)
    installed = repo / ".agents" / "skills" / "tidy" / "SKILL.md"
    (repo / ".yakiire" / "security-policy.json").write_text(
        json.dumps({"min_provenance": {"domain": 3}}), encoding="utf-8"
    )

    result = kit.sync(_new(), "--json")

    assert result.exit_code == 4, result.output
    assert OLD_BODY in installed.read_text("utf-8")


def test_auto_update_false_syncs_the_release_and_updates_nothing(kit: Kit) -> None:
    installed = _installed(kit, "sync: {auto_update: false}\n")

    result = kit.sync(_new(), "--json")

    assert result.exit_code == 0, result.output
    (run,) = _json(result)["syncs"]
    assert (run["to_sha"], run["items_updated"]) == (NEW_SHA, 0)
    assert OLD_BODY in installed.read_text("utf-8")


@pytest.mark.parametrize(
    ("beside_a_skill", "code"), [(False, "E_SECURITY_GATE"), (True, HELD_CODE)]
)
def test_a_recorded_native_plugin_is_never_installed_or_updated_by_claude(
    kit: Kit, beside_a_skill: bool, code: str
) -> None:
    installed = _installed(kit, wanted="plugins: [p]") if beside_a_skill else None
    if installed is None:
        kit.configured()
        kit.policy(DOMAIN_OPT_IN)
        assert kit.sync(_old()).exit_code == 0
    (kit.state / "user.yaml").write_text(
        "version: 1\nagents: [codex, claude-code]\nplugins: [p]\n", encoding="utf-8"
    )
    native = InstalledRow(
        id="",
        scope="user",
        scope_root=kit.world.real_home,
        agent="claude-code",
        kind="plugin",
        marketplace="acme",
        version="1.0.0",
        source_sha256="0" * 64,
        installed_sha256="0" * 64,
        mode="native",
        target_path=kit.world.real_home / ".claude" / "plugins" / "p",
        status="installed",
        plugin="p",
    )
    with kit.store() as store:
        store.upsert_install(native)

    result = kit.sync(_new(), "--json")

    (run,) = _json(result)["syncs"]
    assert f"update_failed:{code}" in run["notes"], run
    asked = kit.program_calls()
    assert asked
    assert [line for line in asked if "plugin install" in line or "plugin update" in line] == []
    if installed is not None:
        assert NEW_BODY in installed.read_text("utf-8")


# --- the experiment feed --------------------------------------------------------------------------


def _with_experiment(kit: Kit, listed: str = "p") -> FakeRemote:
    """The synced release, and an `experiments` ref that offers another body of `tidy`."""
    released = SyncLayout(kit.state).current("acme") / "plugins" / "p" / "skills" / "tidy"
    offered = kit.world.base / "offered" / "tidy"
    offered.mkdir(parents=True)
    (offered / "SKILL.md").write_text(_skill_md(OFFERED_BODY), encoding="utf-8")
    (offered / "SKILL.md").chmod(0o644)
    entry = pure_arms.entry(
        skill_key="tidy",
        control_hash=pure_arms.PREFIX + folder_hash(released),
        candidate_hash=pure_arms.PREFIX + folder_hash(offered),
        path=f"trees/{pure_arms.EXP_ID}/tidy",
    )
    files = {
        FEED_RELATIVE: pure_arms.render(pure_arms.doc(experiments=[entry])),
        f"trees/{pure_arms.EXP_ID}/tidy/SKILL.md": _skill_md(OFFERED_BODY).encode(),
    }
    return FakeRemote(
        {"release": OLD_SHA, "experiments": FEED_SHA},
        {OLD_SHA: _release("1.0.0", OLD_BODY, listed), FEED_SHA: tar_of(files)},
    )


def _feed_notes(result: Result) -> list[str]:
    (run,) = _json(result)["syncs"]
    return [note for note in run["notes"] if note.startswith(pure_arms.EXP_ID)]


@pytest.mark.parametrize(
    ("listed", "revoked", "notes"),
    [
        ("p", None, []),
        ("p", "p", REFUSED),
        ("writing", "writing", REFUSED),
        ("writing", "p", REFUSED),
    ],
)
def test_a_feed_candidate_is_refused_with_the_plugin_that_holds_its_skill(
    kit: Kit, listed: str, revoked: str | None, notes: list[str]
) -> None:
    _installed(kit, listed=listed)
    if revoked is not None:
        _revoked_name(kit, revoked, "plugin")

    result = kit.sync(_with_experiment(kit, listed), "--json")

    assert result.exit_code == 0, result.output
    assert _feed_notes(result) == notes, result.output


def test_a_busy_ledger_refuses_the_feed_candidate(
    kit: Kit, monkeypatch: pytest.MonkeyPatch
) -> None:
    _installed(kit)
    remote = _with_experiment(kit)

    def busy(*_: object) -> str | None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(S12Gate, "revoked", busy)

    result = kit.sync(remote, "--json")

    assert result.exit_code == 0, result.output
    assert _feed_notes(result) == REFUSED, result.output


# --- the parts ------------------------------------------------------------------------------------


def test_the_feed_is_given_the_gate_and_its_revocation_hook(kit: Kit) -> None:
    from yakiire.install.cli_sync import SyncOptions

    _revoked_name(kit)
    tree = kit.world.base / "candidate" / "tidy"
    tree.mkdir(parents=True)
    (tree / "SKILL.md").write_text("---\nname: tidy\ndescription: d\n---\n", encoding="utf-8")
    options = SyncOptions(kit.state, False, False, "manual", False, False, False)

    deps = sync_deps_factory(kit.world.ambient)(options)

    from yakiire.install.gate import GateCandidate

    candidate = GateCandidate("skill", "tidy", "acme", "domain", tree, "1.0.0")
    assert deps.revoked is not None
    assert deps.revoked(candidate, folder_hash(tree)) == "local:name"
    assert deps.gate.decide(candidate).reason == "revoked"
    assert isinstance(deps.transport, ProcGit)


def test_the_agent_programs_run_with_the_folders_of_the_roots(kit: Kit) -> None:
    _installed(kit)

    kit.sync(_new())

    seen = kit.world.recorded()
    assert seen["HOME"] == str(kit.world.real_home)
    assert seen["CLAUDE_CONFIG_DIR"] == str(kit.world.real_home / MOVED["CLAUDE_CONFIG_DIR"])
    assert UNPICKED not in seen


def test_the_home_option_names_the_only_state_folder_read_and_written(kit: Kit) -> None:
    shutil.rmtree(kit.state)
    other = kit.world.temp_home / "state"
    other.mkdir(mode=0o700)
    moved = replace(kit, state=other)
    moved.configured()

    result = moved.sync(_old(), "--home", str(other))

    assert result.exit_code == 0, result.output
    assert db_path(other).is_file()
    assert not kit.state.exists()


def test_the_state_folder_of_the_roots_is_the_default(
    kit: Kit, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(kit.world.temp_home))
    kit.configured()
    ambient = kit.world.ambient
    unset = {name: value for name, value in ambient.environ.items() if name != "YAKIIRE_HOME"}
    app = sync_app_for(replace(ambient, environ=unset), transport=_old())

    result = CliRunner().invoke(app, [])

    assert result.exit_code == 0, result.output
    assert [row.current_sha for row in kit.marketplaces()] == [OLD_SHA]


def test_background_starts_the_command_and_builds_no_engine(kit: Kit) -> None:
    started: list[Mapping[str, str]] = []

    def spawner(argv: list[str], **given: Any) -> int:
        started.append(given["env"])
        return 4242

    app = sync_app_for(kit.world.ambient, spawner=spawner)

    result = CliRunner().invoke(app, ["--background"])

    assert result.exit_code == 0, result.output
    assert "4242" in result.output
    assert [env["YAKIIRE_HOME"] for env in started] == [str(kit.state)]
    assert not db_path(kit.state).exists()

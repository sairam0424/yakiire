"""CT-05, install to telemetry: what S03 writes on apply, the S05 hook and rollup read.

One yakiire home, one `yakiire.db`. A bare skill, a flattened plugin and a Claude native plugin are
applied through `apply_plan` and the real adapters; the native one runs over a `FakeRunner`, so no
program is started. Then the bare skill is updated and removed. No transport from a client to
another host is claimed.
"""

import json
import re
import shutil
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

import pytest

from tests.contracts import w2_ct_world as world
from tests.install.skillstore.persist_helpers import make_db
from tests.install.support import apply_scenarios as scenarios
from tests.install.support import apply_world as aw
from tests.install.support.audit import WriteAudit
from tests.install.support.env import apply_world, build_world
from tests.install.support.runner import FakeRunner, RunResult
from tests.support.trees import write_tree
from yakiire.core.ids import UlidGenerator
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.claude import LIST_ARGV, ClaudeAdapter, read_installed_plugins
from yakiire.install.apply import ApplyContext, apply_plan
from yakiire.install.gate import GateCandidate, ScanGate
from yakiire.install.gate_plan import key_of
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.member_gate import MemberCandidate
from yakiire.install.plan_model import InstallPlan
from yakiire.install.seam import PlannedOp

PLUGIN: Final = "core-pr"
FLAT_PLUGIN: Final = "tooling"
FLAT_SKILL: Final = "helper"
FLAT_KEY: Final = f"{FLAT_PLUGIN}:{FLAT_SKILL}"
_HEX64: Final = re.compile(r"[0-9a-f]{64}")
_ULID: Final = re.compile(r"[0-7][0-9A-HJKMNP-TV-Z]{25}")
_MS_TIME: Final = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")


def _skill_md(name: str, body: str = "hello") -> bytes:
    text = f"---\nname: {name}\ndescription: d\ndisable-model-invocation: true\n---\n{body}\n"
    return text.encode()


class LandingRunner(FakeRunner):
    """A `FakeRunner` that also leaves on disk what `claude plugin install` would leave."""

    def __init__(self, source: Path, config: Path) -> None:
        self.source = source
        self.copy = config / "plugins" / "cache" / aw.VERSION
        self.registry = config / "plugins" / "installed_plugins.json"
        entry = {"scope": "user", "installPath": str(self.copy), "version": aw.VERSION}
        listed = {**entry, "id": f"{PLUGIN}@{aw.MARKETPLACE}", "enabled": True}
        self._entry = entry
        super().__init__(
            ((LIST_ARGV, RunResult(stdout=json.dumps([listed]))), (("claude",), RunResult()))
        )

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> RunResult:
        if tuple(argv[:3]) == ("claude", "plugin", "install"):
            shutil.copytree(self.source, self.copy)
            plugins = {f"{PLUGIN}@{aw.MARKETPLACE}": [self._entry]}
            self.registry.write_text(json.dumps({"version": 2, "plugins": plugins}))
        return super().run(argv, cwd=cwd, env=env)


@dataclass(frozen=True, slots=True)
class Applied:
    """The home after the applies, with the source hash of every installed key."""

    home: Path
    hashes: Mapping[str, str]
    native: str
    commands: tuple[tuple[str, ...], ...]


def _token(name: str, tree: Path) -> GateToken:
    candidate = GateCandidate(
        kind="skill", name=name, origin="market", tier="domain", tree=tree, version=None
    )
    (token,) = gate_to_tokens(ScanGate(), [candidate])
    return token


def _skill_apply(arena: aw.ApplyWorld, op: PlannedOp, token: GateToken | None) -> None:
    planned = op if token is None else replace(op, source_sha256=token.source_sha256)
    tokens = {} if token is None else {key_of(planned): token}
    scenarios.require_applied(scenarios.run_plan(arena, [planned], tokens))


def _native_apply(arena: aw.ApplyWorld, tmp_path: Path) -> tuple[LandingRunner, str]:
    source = write_tree(
        tmp_path / "market-copy" / PLUGIN,
        {
            ".claude-plugin/plugin.json": b'{"name": "core-pr"}\n',
            "skills/alpha/SKILL.md": _skill_md("alpha"),
        },
    )
    candidate = MemberCandidate("plugin", PLUGIN, aw.MARKETPLACE, "domain", source, aw.VERSION, ())
    (token,) = gate_to_tokens(ScanGate(), [candidate])
    op = PlannedOp(
        "install",
        "claude-code",
        "plugin",
        PLUGIN,
        aw.MARKETPLACE,
        aw.VERSION,
        "native",
        "user",
        arena.roots.home,
        plugin=PLUGIN,
        source_sha256=token.source_sha256,
    )
    config = arena.roots.home / ".claude"
    (config / "plugins").mkdir(parents=True, exist_ok=True)
    runner = LandingRunner(source, config)

    def adapters_for(applier: DirectoryApplier) -> Mapping[Any, AgentAdapter]:
        adapter = ClaudeAdapter(runner, marketplace_current=lambda _mk: source, applier=applier)
        return {"claude-code": adapter}

    ctx = ApplyContext(
        roots=arena.roots,
        tokens={key_of(op): token},
        store=arena.db.store,
        recorder=scenarios.make_recorder(arena, arena.db),
        ids=arena.ids,
        jail_for=aw.jail_factory(arena.audit),
        registry_for=lambda _roots: read_installed_plugins(runner.registry),
        exclude_writer=aw.new_recorder(),
    )
    report = apply_plan(InstallPlan((op,)), adapters_for, arena.db.conn, ctx=ctx)
    scenarios.require_applied(report)
    return runner, token.source_sha256


def _apply_all(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[aw.ApplyWorld, Applied]:
    """Install the three items, then update the bare skill; the arena stays open."""
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    monkeypatch.delenv("YAKIIRE_TELEMETRY", raising=False)
    base = tmp_path / "s03"
    base.mkdir()
    built = build_world(base)
    apply_world(monkeypatch, built)
    arena = aw.build_apply_world(built, WriteAudit(root=tmp_path.resolve()))
    db = make_db(built.yakiire_home / "yakiire.db")
    arena = replace(arena, db=db, ids=UlidGenerator(db.clock))
    bare = world.healme_tree(tmp_path / "first")
    _skill_apply(
        arena, aw.skill_op(arena, "codex", world.SKILL, scope="user"), _token("healme", bare)
    )
    flat = write_tree(tmp_path / "flat" / FLAT_SKILL, {"SKILL.md": _skill_md(FLAT_SKILL)})
    flat_token = _token(FLAT_SKILL, flat)
    flat_op = aw.skill_op(arena, "cursor", FLAT_SKILL, scope="user", plugin=FLAT_PLUGIN)
    _skill_apply(arena, flat_op, flat_token)
    runner, native = _native_apply(arena, tmp_path)
    changed = write_tree(
        tmp_path / "second" / world.SKILL, {"SKILL.md": _skill_md(world.SKILL, "changed")}
    )
    changed_token = _token("healme", changed)
    update = aw.skill_op(arena, "codex", world.SKILL, scope="user", op="update")
    db.clock.ms -= 5000  # the clock steps back: the event times still must not
    _skill_apply(arena, update, changed_token)
    hashes = {
        world.SKILL: changed_token.source_sha256,
        FLAT_KEY: flat_token.source_sha256,
    }
    commands = tuple(call.argv for call in runner.calls)
    return arena, Applied(built.yakiire_home, hashes, native, commands)


def _remove_bare(arena: aw.ApplyWorld) -> None:
    _skill_apply(arena, aw.skill_op(arena, "codex", world.SKILL, scope="user", op="remove"), None)


def _rows(home: Path, sql: str) -> list[dict[str, Any]]:
    conn = sqlite3.connect(home / "yakiire.db")
    conn.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in conn.execute(sql)]
    finally:
        conn.close()


def _installed(home: Path) -> dict[str, Any]:
    document = json.loads((home / "state" / "installed-skills.json").read_bytes())
    assert document["schema"] == 1
    skills: dict[str, Any] = document["skills"]
    return skills


def _spooled(home: Path) -> list[str]:
    spool = home / "telemetry" / "spool"
    found = sorted(path for path in spool.rglob("*") if path.is_file())
    return [line for path in found for line in path.read_text(encoding="utf-8").splitlines()]


def test_apply_writes_the_events_and_the_file_the_hook_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    arena, applied = _apply_all(tmp_path, monkeypatch)
    home = applied.home
    assert ("claude", "plugin", "install") in {argv[:3] for argv in applied.commands}

    skills = _installed(home)
    assert {key: skills[key]["sha256"] for key in applied.hashes} == dict(applied.hashes)
    assert [*home.parent.rglob("yakiire.db")] == [home / "yakiire.db"]

    world.telemetry_on(home)
    for number, key in enumerate(sorted(applied.hashes)):
        world.activate(home, key, f"session-{number}")
    lines = _spooled(home)
    for key, sha256 in applied.hashes.items():
        stamped = [line for line in lines if json.dumps(key) in line]
        assert stamped, key
        assert all(sha256 in line for line in stamped), key

    _remove_bare(arena)
    arena.db.conn.close()
    assert world.SKILL not in _installed(home)

    events = _rows(home, "SELECT * FROM ins_event ORDER BY rowid")
    named = [(e["kind"], e["agent"], e["plugin"], e["skill"]) for e in events if e["skill"]]
    assert named == [
        ("item_installed", "codex", None, "healme"),
        ("item_installed", "cursor", FLAT_PLUGIN, FLAT_SKILL),
        ("item_installed", "codex", None, "healme"),
        ("item_removed", "codex", None, "healme"),
    ]
    assert [e["kind"] for e in events if e["agent"] == "claude-code"] == ["item_installed"]
    installed_as = {
        (e["agent"], e["skill"]): e["source_sha256"]
        for e in events
        if e["kind"] == "item_installed"
    }
    assert installed_as[("codex", world.SKILL)] == applied.hashes[world.SKILL]
    assert installed_as[("cursor", FLAT_SKILL)] == applied.hashes[FLAT_KEY]
    assert [sha for (agent, _), sha in installed_as.items() if agent == "claude-code"] == [
        applied.native
    ]
    ids = [e["id"] for e in events]
    assert ids == sorted(set(ids))
    times = [e["ts"] for e in events]
    assert times == sorted(times)
    for event in events:
        assert _ULID.fullmatch(event["id"]), event
        assert _MS_TIME.fullmatch(event["ts"]), event
        assert event["scope_key"], event
        assert event["delivered_at"] is None, event
        if event["kind"] == "item_installed":
            assert _HEX64.fullmatch(event["source_sha256"]), event
        assert not str(event["source_sha256"]).startswith("sha256:"), event


def test_rollup_drains_the_events_once_under_a_pseudonym(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    arena, applied = _apply_all(tmp_path, monkeypatch)
    home = applied.home
    _remove_bare(arena)
    arena.db.conn.close()
    world.telemetry_on(home)
    world.rollup(home)

    events = _rows(home, "SELECT * FROM ins_event")
    assert events
    assert [e["id"] for e in events if e["delivered_at"] is None] == []
    drained = _rows(home, "SELECT * FROM tel_install_event ORDER BY ts, event_key")
    assert sorted(row["event_key"] for row in drained) == sorted(
        e["id"] for e in events if e["skill"]
    )
    assert [(row["agent"], row["action"]) for row in drained] == [
        ("codex", "install"),
        ("cursor", "install"),
        ("codex", "update"),
        ("codex", "remove"),
    ]
    assert {row["skill_key"] for row in drained if row["agent"] == "codex"} == {"healme"}
    (user_key,) = {row["user_key"] for row in drained}
    assert user_key
    assert world.USER_REF not in user_key

    world.rollup(home)
    assert _rows(home, "SELECT * FROM tel_install_event ORDER BY ts, event_key") == drained


def test_rollup_of_a_disabled_identity_leaves_the_events_undelivered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    arena, applied = _apply_all(tmp_path, monkeypatch)
    home = applied.home
    arena.db.conn.close()
    world.telemetry_on(home)
    identity = home / "telemetry" / "identity.json"
    document = json.loads(identity.read_bytes())
    identity.write_text(json.dumps({**document, "enabled": False}), encoding="utf-8")
    world.rollup(home)

    events = _rows(home, "SELECT * FROM ins_event")
    assert events
    assert [e["delivered_at"] for e in events] == [None] * len(events)
    assert _rows(home, "SELECT * FROM tel_install_event") == []

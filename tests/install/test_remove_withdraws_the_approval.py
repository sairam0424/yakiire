"""After an item is removed, the install gate asks for its approval again.

The whole chain is real: `lock approve` writes the approval, the S12 install gate reads it, and
the removal writes its `remove` row through `LedgerWithdrawSink` into the same ledger. One skill
and one native plugin, because the two are keyed and hashed by different paths. `lock add` files
its approval under the origin `local`, so two more cases remove an item that such an approval let
in: a skill, and a native plugin whose folder `lock add` files as kind skill. The last case is two
agents that share one skill folder, where the row of one keeps the hash of the earlier content.
"""

import shutil
from dataclasses import replace
from pathlib import Path
from typing import Final, Literal

import pytest

from tests.install.support import apply_world as aw
from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support import pure_reconcile as pr
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld
from tests.supplychain.lock_cli_support import challenge_from_writes
from tests.supplychain.lock_support import basic_entry
from tests.supplychain.lock_write_support import Session, write_lock
from yakiire.install import gate_s12
from yakiire.install.apply_report import ApplyReport
from yakiire.install.errors import InstallError
from yakiire.install.gate_plan import GateKey
from yakiire.install.layers import EffectiveConfig
from yakiire.install.remove import remove_items
from yakiire.install.seam import AgentId, InstalledState, ItemRequest
from yakiire.install.withdraw import LedgerWithdrawSink
from yakiire.supplychain.lock_context import default_deps, open_ledger

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

SKILL: Final = "slugify"
PLUGIN: Final = "data-analyst"


@pytest.fixture
def apply_world(world: TempWorld, write_audit: WriteAudit) -> aw.ApplyWorld:
    return aw.build_apply_world(world, write_audit)


def rated_external(chain: flow.Chain) -> flow.Chain:
    """The chain with every plugin at tier external, where the gate asks for an approval."""
    plugins = tuple(replace(plugin, tier="external") for plugin in chain.catalog.plugins)
    return replace(chain, catalog=replace(chain.catalog, plugins=plugins))


def install(chain: flow.Chain, cfg: EffectiveConfig, home: Path, cwd: Path) -> ApplyReport:
    """One install through the S12 gate of `home`, opened for this run."""
    deps = replace(default_deps(), environ={}, cwd=cwd)
    with gate_s12.open_gate(home, deps, catalog=chain.catalog) as gate:
        _, report = replace(chain, gate=gate).install(cfg)
    return report


def remove_item(
    chain: flow.Chain,
    request: ItemRequest,
    cfg: EffectiveConfig,
    home: Path,
    agent: AgentId | None = None,
) -> None:
    """One removal; `agent` narrows the state to its rows, as `skill remove --agent` does."""
    rows = chain.state().rows
    seen = InstalledState(tuple(row for row in rows if agent is None or row.agent == agent))
    handle = open_ledger(home, default_deps(), write=True)
    assert handle is not None
    try:
        report = remove_items(
            [request],
            cfg=pr.build_config(),
            state=seen,
            adapters_for=chain.adapters_for,
            db=chain.apply_world.db.conn,
            ctx=chain.ctx({}),
            withdraw=LedgerWithdrawSink(handle.ledger),
        )
    finally:
        handle.close()
    assert [outcome.status for outcome in report.outcomes] == ["applied"]


@pytest.mark.parametrize(
    ("kind", "name", "agent"), [("skill", SKILL, "codex"), ("plugin", PLUGIN, "claude-code")]
)
def test_an_approved_item_that_was_removed_is_refused_until_it_is_approved_again(
    apply_world: aw.ApplyWorld,
    tmp_path: Path,
    kind: Literal["plugin", "skill"],
    name: str,
    agent: AgentId,
) -> None:
    native = PLUGIN if kind == "plugin" else None
    chain = rated_external(flow.build_chain(apply_world, agent, native=native))
    make_cfg = flow.plugin_cfg if kind == "plugin" else flow.skill_cfg
    cfg = make_cfg(name, "user", agent)
    (op,) = chain.plan(cfg).ops
    session = Session(tmp_path, answers=[challenge_from_writes, challenge_from_writes])
    with pytest.raises(InstallError) as before:
        install(chain, cfg, session.home, session.cwd)
    assert before.value.code == "E_SECURITY_GATE"

    key = GateKey(kind, aw.MARKETPLACE, name, None)
    approve(session, key, op.source_sha256 or "")
    assert install(chain, cfg, session.home, session.cwd).exit_status == 0

    remove_item(chain, ItemRequest(kind, name), cfg, session.home)
    with pytest.raises(InstallError) as after:
        install(chain, cfg, session.home, session.cwd)
    assert after.value.code == "E_SECURITY_GATE"

    approve(session, key, op.source_sha256 or "")
    assert install(chain, cfg, session.home, session.cwd).exit_status == 0


def test_removing_an_installed_skill_withdraws_the_approval_that_lock_add_wrote(
    apply_world: aw.ApplyWorld, tmp_path: Path
) -> None:
    chain = rated_external(flow.build_chain(apply_world, "codex"))
    cfg = flow.skill_cfg(SKILL, "user", "codex")
    session = Session(tmp_path, answers=[challenge_from_writes])
    (source,) = (apply_world.world.root / "market").glob(f"plugins/*/skills/{SKILL}")
    shutil.copytree(source, session.cwd / "skills" / SKILL)
    added = session.invoke("add", f"skills/{SKILL}", "--approve")
    assert added.exit_code == 0, added.stderr
    (row,) = [each for each in session.rows() if each["event"] == "approve"]
    assert row["subject_key"] == f"skill:{SKILL}@local"
    assert install(chain, cfg, session.home, session.cwd).exit_status == 0

    remove_item(chain, ItemRequest("skill", SKILL), cfg, session.home)
    with pytest.raises(InstallError) as after:
        install(chain, cfg, session.home, session.cwd)
    assert after.value.code == "E_SECURITY_GATE"


def test_removing_a_native_plugin_withdraws_the_approval_that_lock_add_wrote(
    apply_world: aw.ApplyWorld, tmp_path: Path
) -> None:
    chain = rated_external(flow.build_chain(apply_world, "claude-code", native=PLUGIN))
    cfg = flow.plugin_cfg(PLUGIN, "user", "claude-code")
    session = Session(tmp_path, answers=[challenge_from_writes])
    owner = chain.catalog.plugin(PLUGIN)
    assert owner is not None
    shutil.copytree(owner.path, session.cwd / "plugins" / PLUGIN)
    added = session.invoke("add", f"plugins/{PLUGIN}", "--approve")
    assert added.exit_code == 0, added.stderr
    (row,) = [each for each in session.rows() if each["event"] == "approve"]
    assert row["subject_key"] == f"skill:{PLUGIN}@local"
    assert install(chain, cfg, session.home, session.cwd).exit_status == 0

    remove_item(chain, ItemRequest("plugin", PLUGIN), cfg, session.home)
    with pytest.raises(InstallError) as after:
        install(chain, cfg, session.home, session.cwd)
    assert after.value.code == "E_SECURITY_GATE"


def test_removing_the_agent_whose_row_is_behind_withdraws_the_hash_of_the_shared_folder(
    apply_world: aw.ApplyWorld, tmp_path: Path
) -> None:
    first = rated_external(flow.build_chain(apply_world, "codex", "cursor"))
    codex = flow.skill_cfg(SKILL, "user", "codex")
    cursor = flow.skill_cfg(SKILL, "user", "cursor")
    session = Session(tmp_path, answers=[challenge_from_writes, challenge_from_writes])
    key = GateKey("skill", aw.MARKETPLACE, SKILL, None)
    old = first.plan(codex).ops[0].source_sha256 or ""
    approve(session, key, old)
    assert install(first, codex, session.home, session.cwd).exit_status == 0
    assert install(first, cursor, session.home, session.cwd).exit_status == 0

    (source,) = (apply_world.world.root / "market").glob(f"plugins/*/skills/{SKILL}")
    plugin = source.parent.parent.name
    second = rated_external(flow.with_edited_skill(first, "market-v2", plugin, SKILL))
    new = second.plan(codex).ops[0].source_sha256 or ""
    assert new not in ("", old)
    approve(session, key, new)
    assert install(second, codex, session.home, session.cwd).exit_status == 0
    held = {row.agent: row.source_sha256 for row in second.state().rows}
    assert held == {"codex": new, "cursor": old}

    remove_item(second, ItemRequest("skill", SKILL), cursor, session.home, agent="cursor")
    assert approvals(session, new) == ()
    assert approvals(session, old) == ()
    with pytest.raises(InstallError) as after:
        install(second, cursor, session.home, session.cwd)
    assert after.value.code == "E_SECURITY_GATE"


def approvals(session: Session, folder_hash: str) -> tuple[object, ...]:
    """The approvals the gate would read for this hash at tier external."""
    handle = open_ledger(session.home, default_deps(), write=False)
    assert handle is not None
    try:
        return handle.ledger.approvals_for(folder_hash, "external")
    finally:
        handle.close()


def approve(session: Session, key: GateKey, folder_hash: str) -> None:
    """`lock approve` of the item the key names, at the hash the install plans."""
    entry = basic_entry(
        kind=key.kind,
        name=key.name,
        origin=key.marketplace,
        folder_hash=folder_hash,
    )
    write_lock(session.lock_file, entry)
    result = session.approve(key=entry.key, hash_hex=folder_hash)
    assert result.exit_code == 0, result.stderr

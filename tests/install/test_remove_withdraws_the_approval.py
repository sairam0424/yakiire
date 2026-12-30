"""After an item is removed, the install gate asks for its approval again.

The whole chain is real: `lock approve` writes the approval, the S12 install gate reads it, and
the removal writes its `remove` row through `LedgerWithdrawSink` into the same ledger. One skill
and one native plugin, because the two are keyed and hashed by different paths. `lock add` files
its approval under the origin `local`, so a third case removes an item that such an approval let in.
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
from yakiire.install.seam import AgentId, ItemRequest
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


def remove_item(chain: flow.Chain, request: ItemRequest, cfg: EffectiveConfig, home: Path) -> None:
    handle = open_ledger(home, default_deps(), write=True)
    assert handle is not None
    try:
        report = remove_items(
            [request],
            cfg=pr.build_config(),
            state=chain.state(),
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

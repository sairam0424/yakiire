"""The one builder of `ApplyContext`: the shipped native policy and the folders of the roots."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path

import pytest

from yakiire.core.clock import SystemClock
from yakiire.core.db import open_db
from yakiire.core.ids import UlidGenerator
from yakiire.install.apply import ApplyContext, ApplyOptions
from yakiire.install.native_apply import SHIPPED_NATIVE_POLICY
from yakiire.install.roots import Roots
from yakiire.install.state_file import StateFiles
from yakiire.supplychain.homecheck import ledger_mirror_path
from yakiire.wiring.apply_context import apply_context


@pytest.fixture
def roots(tmp_path: Path) -> Roots:
    base = tmp_path.resolve()
    home = base / "home"
    home.mkdir(mode=0o700)
    return Roots(home=home, state_home=home / ".yakiire", cwd=base)


@pytest.fixture
def conn(roots: Roots) -> Iterator[sqlite3.Connection]:
    assert roots.state_home is not None
    connection = open_db(roots.state_home / "yakiire.db")
    yield connection
    connection.close()


def _build(
    roots: Roots,
    conn: sqlite3.Connection,
    options: ApplyOptions | None = None,
    intervals: Mapping[str, int | None] | None = None,
) -> ApplyContext:
    clock = SystemClock()
    ids = UlidGenerator(clock)
    return apply_context(
        roots, conn=conn, clock=clock, ids=ids, options=options, intervals=intervals
    )


def test_the_policy_is_the_shipped_one_without_options(
    roots: Roots, conn: sqlite3.Connection
) -> None:
    ctx = _build(roots, conn)

    assert SHIPPED_NATIVE_POLICY == "refuse"
    assert ctx.options == ApplyOptions(native_policy=SHIPPED_NATIVE_POLICY)
    assert ctx.roots is roots
    assert dict(ctx.tokens) == {}


def test_the_options_of_a_caller_are_kept_but_for_the_policy(
    roots: Roots, conn: sqlite3.Connection
) -> None:
    given = ApplyOptions(actor="user", force=True, dry_run=True, native_policy="verify")

    ctx = _build(roots, conn, given)

    assert ctx.options == replace(given, native_policy=SHIPPED_NATIVE_POLICY)
    assert given.native_policy == "verify"
    later = replace(ctx.options, force=False, require_live_row=True)
    assert later.native_policy == SHIPPED_NATIVE_POLICY


def test_the_folders_are_those_of_the_roots(roots: Roots, conn: sqlite3.Connection) -> None:
    ctx = _build(roots, conn)

    assert roots.state_home is not None
    assert ctx.native_root == roots.state_home / "native" / "claude"
    jail = ctx.jail_for("user", roots.home)
    assert jail.scope_root == roots.home
    assert jail.skills_roots == (".agents/skills", ".claude/skills")


@pytest.mark.parametrize("moved", [False, True])
def test_the_registry_is_read_in_the_claude_folder_of_the_roots(
    roots: Roots, conn: sqlite3.Connection, moved: bool
) -> None:
    folder = roots.home / ("moved-claude" if moved else ".claude")
    (folder / "plugins").mkdir(parents=True)
    (folder / "plugins" / "installed_plugins.json").write_text(
        json.dumps({"version": 2, "plugins": {}}), encoding="utf-8"
    )
    agent_dirs = (("CLAUDE_CONFIG_DIR", folder),) if moved else ()
    chosen = replace(roots, agent_dirs=agent_dirs)
    ctx = _build(chosen, conn)

    assert ctx.registry_for is not None
    assert ctx.registry_for(chosen).status == "ok"


def test_the_sync_intervals_reach_the_state_files(roots: Roots, conn: sqlite3.Connection) -> None:
    ctx = _build(roots, conn, intervals={"acme": 45})
    ctx.store.upsert_marketplace("acme", "https://example.com/acme.git")

    assert ctx.recorder.refresh_state()

    assert roots.state_home is not None
    written = StateFiles(roots.state_home).sync_status_path.read_text(encoding="utf-8")
    assert json.loads(written)["marketplaces"]["acme"]["interval"] == 45


def test_a_skipped_scan_is_recorded_in_the_ledger(roots: Roots, conn: sqlite3.Connection) -> None:
    ctx = _build(roots, conn)
    assert ctx.skipped_gate is not None

    ctx.skipped_gate(
        kind="skill",
        name="pr-review",
        origin="acme",
        folder_hash="a" * 64,
        tier="external",
        actor="user",
    )

    assert roots.state_home is not None
    mirror = ledger_mirror_path(roots.state_home).read_text(encoding="utf-8")
    assert "skill:pr-review@acme" in mirror


def test_roots_without_a_state_folder_are_refused(roots: Roots, conn: sqlite3.Connection) -> None:
    with pytest.raises(ValueError, match="state folder"):
        _build(replace(roots, state_home=None), conn)

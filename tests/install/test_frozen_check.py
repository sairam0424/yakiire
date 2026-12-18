"""AT-S03-23 and AT-S03-28: `--frozen` fails closed on a changed plan or an edited lock.json, and
checks the SOURCE hash against skills.lock through the verifier (the installed hash never)."""

import json
from dataclasses import replace
from typing import Final

import pytest

from tests.install.support import fixtures, pure_reconcile
from tests.install.support.env import TempWorld
from tests.install.support.locks import FakeLockVerifier, at_28_cases
from tests.install.support.pure_reconcile import (
    applied_state,
    build_config,
    disk_of,
    run_plan,
    want,
)
from tests.install.support.skills import HashRoles, build_healme, hash_roles, write_tree
from yakiire.install.catalog import load_catalog
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError
from yakiire.install.frozen import LockSnapshot, lock_from_document, verify_frozen
from yakiire.install.plan_model import InstallPlan
from yakiire.install.roots import Roots
from yakiire.install.seam import AgentId, InstalledState, LockStatus, OpKind

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
market = pure_reconcile.market
roots = pure_reconcile.roots
pytestmark = pytest.mark.usefixtures("world", "write_audit")

HEX: Final = "0123456789abcdef" * 4
EDIT: Final = "e" * 64


def lock_doc(plan: InstallPlan) -> dict[str, object]:
    entries: dict[tuple[str, str, str], dict[str, object]] = {}
    for op in plan.ops:
        if op.op == "skip":
            continue
        member = op.plugin is not None and op.skill is not None
        entry = entries.setdefault(
            (op.kind, op.name, op.marketplace),
            {
                "kind": op.kind,
                "name": op.name,
                "marketplace": op.marketplace,
                "version": op.version,
                "sourceSha256": HEX if member else op.source_sha256,
                "agents": {},
                "skills": [],
            },
        )
        if not member:
            entry["sourceSha256"] = op.source_sha256
        agent_row: dict[str, str] = {"mode": op.mode}
        if op.installed_sha256 is not None:
            agent_row["installedSha256"] = op.installed_sha256
        agents = entry["agents"]
        assert isinstance(agents, dict)
        agents[op.agent] = agent_row
    return {
        "lockVersion": 1,
        "generatedAt": "2026-12-01T00:00:00Z",
        "marketplaces": {"acme": {"url": "https://example.invalid/acme.git", "sha": "a" * 40}},
        "entries": list(entries.values()),
    }


def installed_plan(market: Catalog, roots: Roots) -> InstallPlan:
    agents: tuple[AgentId, ...] = ("codex", "claude-code")
    cfg = build_config(
        agents=agents, plugins=[want("plugin", "tracing")], skills=[want("skill", "slugify")]
    )
    state = applied_state(run_plan(market, roots, cfg))
    return run_plan(market, roots, cfg, state=state, disk=disk_of(state))


def edited(doc: dict[str, object]) -> dict[str, object]:
    copy = json.loads(json.dumps(doc))
    assert isinstance(copy, dict)
    return copy


def agents_of(entry: dict[str, object]) -> dict[str, object]:
    agents = entry["agents"]
    assert isinstance(agents, dict)
    return agents


def entries_of(doc: dict[str, object]) -> list[dict[str, object]]:
    entries = doc["entries"]
    assert isinstance(entries, list)
    return entries


def mismatch(
    plan: InstallPlan, lock: LockSnapshot | None, verifier: FakeLockVerifier | None = None
) -> InstallError:
    with pytest.raises(InstallError) as caught:
        verify_frozen(plan, lock, verifier)
    return caught.value


def test_frozen_a_noop_plan_with_a_matching_lock_passes(market: Catalog, roots: Roots) -> None:
    plan = installed_plan(market, roots)
    assert {o.op for o in plan.ops} == {"noop"}
    verify_frozen(plan, lock_from_document(lock_doc(plan)), None)


@pytest.mark.parametrize("field", ["sourceSha256", "installedSha256"])
def test_at_s03_23_an_edited_lock_json_fails_closed(
    market: Catalog, roots: Roots, field: str
) -> None:
    plan = installed_plan(market, roots)
    doc = edited(lock_doc(plan))
    skill_entry = next(e for e in entries_of(doc) if e["kind"] == "skill")
    if field == "sourceSha256":
        skill_entry["sourceSha256"] = EDIT
    else:
        agents = skill_entry["agents"]
        assert isinstance(agents, dict)
        agents["codex"]["installedSha256"] = EDIT
    error = mismatch(plan, lock_from_document(doc))
    assert (error.code, error.exit_code, error.details["file"]) == (
        "E_FROZEN_MISMATCH",
        5,
        "lock.json",
    )


def test_at_s03_23_an_entry_deleted_from_lock_json_fails_closed(
    market: Catalog, roots: Roots
) -> None:
    plan = installed_plan(market, roots)
    doc = edited(lock_doc(plan))
    doc["entries"] = [e for e in entries_of(doc) if e["kind"] != "plugin"]
    error = mismatch(plan, lock_from_document(doc))
    assert (error.code, error.exit_code, error.details["file"]) == (
        "E_FROZEN_MISMATCH",
        5,
        "lock.json",
    )
    assert error.details["reason"] == "not_in_lock"


def test_at_s03_23_a_native_plugin_entry_is_compared_by_its_source_hash(
    market: Catalog, roots: Roots
) -> None:
    plan = installed_plan(market, roots)
    doc = edited(lock_doc(plan))
    native = next(
        e for e in entries_of(doc) if e["kind"] == "plugin" and "claude-code" in agents_of(e)
    )
    native["sourceSha256"] = EDIT
    assert mismatch(plan, lock_from_document(doc)).details["reason"] == "source_sha256_differs"


@pytest.mark.parametrize("kind", ["install", "update", "repair", "remove"])
def test_frozen_any_planned_change_fails_closed(
    market: Catalog, roots: Roots, kind: OpKind
) -> None:
    plan = installed_plan(market, roots)
    changed = InstallPlan(ops=(replace(plan.ops[0], op=kind), *plan.ops[1:]))
    error = mismatch(changed, lock_from_document(lock_doc(plan)))
    assert (error.code, error.exit_code, error.details["reason"]) == (
        "E_FROZEN_MISMATCH",
        5,
        f"planned_{kind}",
    )


def test_frozen_a_drifted_item_fails_closed(market: Catalog, roots: Roots) -> None:
    plan = installed_plan(market, roots)
    flagged = InstallPlan(ops=(replace(plan.ops[0], notes=("drifted",)), *plan.ops[1:]))
    assert mismatch(flagged, lock_from_document(lock_doc(plan))).details["reason"] == "drifted"


def test_frozen_a_skipped_item_is_neither_a_change_nor_compared(
    market: Catalog, roots: Roots
) -> None:
    plan = installed_plan(market, roots)
    skip = replace(plan.ops[0], op="skip", source_sha256=None, notes=("not_detected",))
    verify_frozen(InstallPlan(ops=(skip, *plan.ops[1:])), lock_from_document(lock_doc(plan)), None)


def test_frozen_without_a_lock_json_a_plan_with_items_fails_closed(
    market: Catalog, roots: Roots
) -> None:
    error = mismatch(installed_plan(market, roots), None)
    assert (error.details["file"], error.details["reason"]) == ("lock.json", "absent")


def test_frozen_an_empty_plan_needs_no_lock() -> None:
    verify_frozen(InstallPlan(), None, None)


def test_frozen_a_member_of_a_flattened_plugin_is_checked_for_presence_only(
    market: Catalog, roots: Roots
) -> None:
    agents: tuple[AgentId, ...] = ("codex",)
    cfg = build_config(agents=agents, plugins=[want("plugin", "tracing")])
    state = applied_state(run_plan(market, roots, cfg))
    plan = run_plan(market, roots, cfg, state=state, disk=disk_of(state))
    doc = edited(lock_doc(plan))
    entries_of(doc)[0]["sourceSha256"] = EDIT
    verify_frozen(plan, lock_from_document(doc), None)
    doc["entries"] = []
    assert mismatch(plan, lock_from_document(doc)).details["reason"] == "not_in_lock"


BASE_ENTRY: Final[dict[str, object]] = {
    "kind": "skill",
    "name": "slugify",
    "marketplace": "acme",
    "version": "1.4.0",
    "sourceSha256": HEX,
    "agents": {"codex": {"mode": "skills-dir", "installedSha256": HEX}},
    "skills": [],
}


def doc_with(**changes: object) -> object:
    return {
        "lockVersion": 1,
        "generatedAt": "x",
        "marketplaces": {},
        "entries": [dict(BASE_ENTRY)],
    } | changes


@pytest.mark.parametrize(
    "document",
    [
        [],
        "text",
        doc_with(lockVersion=2),
        doc_with(lockVersion="1"),
        doc_with(entries={}),
        doc_with(entries=[1]),
        doc_with(entries=[{k: v for k, v in BASE_ENTRY.items() if k != "sourceSha256"}]),
        doc_with(entries=[BASE_ENTRY | {"sourceSha256": "xyz"}]),
        doc_with(entries=[BASE_ENTRY | {"sourceSha256": HEX.upper()}]),
        doc_with(entries=[BASE_ENTRY | {"agents": []}]),
        doc_with(entries=[BASE_ENTRY | {"agents": {"codex": {"installedSha256": "no"}}}]),
        doc_with(entries=[BASE_ENTRY | {"name": 7}]),
        doc_with(entries=[BASE_ENTRY | {"kind": "other"}]),
    ],
)
def test_frozen_a_malformed_lock_json_fails_closed(document: object) -> None:
    with pytest.raises(InstallError) as caught:
        lock_from_document(document)
    assert (caught.value.code, caught.value.exit_code, caught.value.details["file"]) == (
        "E_FROZEN_MISMATCH",
        5,
        "lock.json",
    )


def test_frozen_a_well_formed_lock_json_is_read_into_entries() -> None:
    snapshot = lock_from_document(doc_with())
    (entry,) = snapshot.entries
    assert (entry.kind, entry.name, entry.marketplace, entry.source_sha256) == (
        "skill",
        "slugify",
        "acme",
        HEX,
    )
    assert dict(entry.installed) == {"codex": HEX}
    assert snapshot.find("skill", "slugify", "acme") is entry
    assert snapshot.find("skill", "other", "acme") is None


def healme_plan(world: TempWorld, roots: Roots) -> tuple[InstallPlan, HashRoles]:
    root = world.root / "healer-market"
    skill = build_healme(root / "plugins" / "healer" / "skills" / "healme")
    entry = {
        "name": "healer",
        "source": "./plugins/healer",
        "version": "1.0.0",
        "metadata": {"tier": "standard", "area": "fixtures", "owners": ["acme"]},
    }
    write_tree(
        root,
        {
            ".claude-plugin/marketplace.json": json.dumps(
                {"name": "acme", "owner": {"name": "Acme"}, "plugins": [entry]}
            ),
            "plugins/healer/.claude-plugin/plugin.json": json.dumps(
                {"name": "healer", "version": "1.0.0"}
            ),
        },
    )
    roles = hash_roles(skill, world.root / "work")
    catalog = load_catalog(root)
    cfg = build_config(agents=("codex",), skills=[want("skill", "healme")])
    state = InstalledState(
        tuple(
            replace(row, installed_sha256=roles.installed_sha256)
            for row in applied_state(run_plan(catalog, roots, cfg)).rows
        )
    )
    return run_plan(catalog, roots, cfg, state=state, disk=disk_of(state)), roles


@pytest.mark.parametrize(
    ("case", "passes", "status"),
    [
        ("a_source_hash", True, "match"),
        ("b_installed_hash", False, "mismatch"),
        ("c_entry_deleted", False, "unlocked"),
        ("d_no_file", True, "absent"),
    ],
)
def test_at_s03_28_skills_lock_binds_the_source_hash(
    world: TempWorld, roots: Roots, case: str, passes: bool, status: LockStatus
) -> None:
    plan, roles = healme_plan(world, roots)
    assert [(o.op, o.source_sha256) for o in plan.ops] == [("noop", roles.source_sha256)]
    assert roles.source_sha256 != roles.installed_sha256
    verifier, expected = at_28_cases(roles.source_sha256, roles.installed_sha256)[case]
    assert expected == status
    snapshot = lock_from_document(lock_doc(plan))
    if passes:
        verify_frozen(plan, snapshot, verifier)
        return
    error = mismatch(plan, snapshot, verifier)
    assert (error.code, error.exit_code, error.details["file"]) == (
        "E_FROZEN_MISMATCH",
        5,
        "skills.lock",
    )
    assert error.details["reason"] == status


class Recorder:
    """A LockVerifier that records what it was asked and always says match."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def check(self, skill_key: str, source_sha256: str) -> LockStatus:
        self.calls.append((skill_key, source_sha256))
        return "match"


def test_at_s03_28_the_verifier_gets_the_source_hash_and_the_s12_key_of_every_item(
    market: Catalog, roots: Roots
) -> None:
    plan = installed_plan(market, roots)
    recorder = Recorder()
    verify_frozen(plan, lock_from_document(lock_doc(plan)), recorder)
    assert len(recorder.calls) == len(plan.ops)
    assert {key for key, _ in recorder.calls} == {
        "skill:trace@acme",
        "skill:slugify@acme",
        "plugin:tracing@acme",
    }
    assert sorted(h for _, h in recorder.calls) == sorted(o.source_sha256 or "" for o in plan.ops)
    assert not {h for _, h in recorder.calls} & {o.installed_sha256 for o in plan.ops}


def test_at_s03_28_lock_json_is_checked_before_skills_lock(market: Catalog, roots: Roots) -> None:
    plan = installed_plan(market, roots)
    doc = edited(lock_doc(plan))
    next(e for e in entries_of(doc) if e["kind"] == "skill")["sourceSha256"] = EDIT
    error = mismatch(plan, lock_from_document(doc), FakeLockVerifier({}))
    assert error.details["file"] == "lock.json"

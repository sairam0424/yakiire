"""R-12 (H2-S03 hardening): the `skills.lock` half of `--frozen` goes on past an `absent` entry.

On main the check stopped at the FIRST key the lock did not know, so a later item whose hash did
not match was never compared. Now `absent` means "this key is not recorded here" and the next item
is checked; every other status that is not `match` still fails closed in plan order. The verifier
keys are also pinned to the key shape of the lock model (`<kind>:<name>@<origin>`): a flattened
member is looked up as `skill:<member>@<mk>` and never as `plugin:<plugin>@<mk>`, so the hash of a
plugin tree is never compared with the hash of one member. Only the verifier side is pinned here;
which keys the lock WRITER stores for a plugin is not changed by this wave.
"""

from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from tests.install.support import fixtures
from yakiire.install.errors import InstallError
from yakiire.install.frozen import LockEntry as FrozenEntry
from yakiire.install.frozen import LockSnapshot, lock_key, verify_frozen
from yakiire.install.plan_model import InstallPlan
from yakiire.install.seam import ItemKind, LockStatus, PlannedOp
from yakiire.supplychain.lockfile import (
    LockEntry,
    Lockfile,
    LockProvenance,
    LockScan,
    LockSource,
    with_entry,
)
from yakiire.supplychain.lockfile import lock_key as lockfile_key

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

MARKET: Final = "acme"
HASHES: Final = {"s1": "1" * 64, "s2": "2" * 64, "s3": "3" * 64}
PLUGIN_HASH: Final = "9" * 64


def skill_op(name: str, *, source: str | None = None) -> PlannedOp:
    return PlannedOp(
        op="noop", agent="codex", kind="skill", name=name, marketplace=MARKET, version="1.0.0",
        mode="skills-dir", scope="user", scope_root=Path("/h"), targets=(), plugin=None,
        skill=name, source_sha256=source or HASHES[name], installed_sha256=None,
        declared_by=(), notes=(),
    )  # fmt: skip


def member_op(plugin: str, skill: str, *, source: str | None) -> PlannedOp:
    return PlannedOp(
        op="noop", agent="codex", kind="plugin", name=plugin, marketplace=MARKET, version="1.0.0",
        mode="skills-dir", scope="user", scope_root=Path("/h"), targets=(), plugin=plugin,
        skill=skill, source_sha256=source, installed_sha256=None,
        declared_by=(), notes=(),
    )  # fmt: skip


def native_op(plugin: str) -> PlannedOp:
    return PlannedOp(
        op="noop", agent="claude-code", kind="plugin", name=plugin, marketplace=MARKET,
        version="1.0.0", mode="native", scope="user", scope_root=Path("/h"), targets=(),
        plugin=None, skill=None, source_sha256=PLUGIN_HASH, installed_sha256=None,
        declared_by=(), notes=(),
    )  # fmt: skip


def bare_skill_op(name: str) -> PlannedOp:
    return skill_op(name)


def lock_json_of(plan: InstallPlan) -> LockSnapshot:
    """A `lock.json` that agrees with every op, so only `skills.lock` can fail."""
    return LockSnapshot(
        tuple(
            FrozenEntry(op.kind, op.name, op.marketplace, op.source_sha256 or PLUGIN_HASH)
            for op in plan.ops
        )
    )


class Scripted:
    """A `skills.lock` that answers each key from a table (default `match`) and records calls."""

    def __init__(self, statuses: dict[str, LockStatus]) -> None:
        self.statuses = statuses
        self.calls: list[tuple[str, str]] = []

    def check(self, skill_key: str, source_sha256: str) -> LockStatus:
        self.calls.append((skill_key, source_sha256))
        return self.statuses.get(skill_key, "match")


def refusal(plan: InstallPlan, verifier: Scripted) -> InstallError:
    with pytest.raises(InstallError) as caught:
        verify_frozen(plan, lock_json_of(plan), verifier)
    return caught.value


def three_skills() -> InstallPlan:
    return InstallPlan(ops=(skill_op("s1"), skill_op("s2"), skill_op("s3")))


def test_h2s03_frozen_an_absent_entry_does_not_end_the_skills_lock_check() -> None:
    verifier = Scripted({"skill:s1@acme": "absent", "skill:s2@acme": "mismatch"})
    error = refusal(three_skills(), verifier)
    assert (error.code, error.exit_code) == ("E_FROZEN_MISMATCH", 5)
    assert error.details["file"] == "skills.lock"
    assert error.details["reason"] == "mismatch"
    assert error.details["item"] == "skill:s2@acme"


def test_h2s03_frozen_a_match_after_an_absent_entry_is_followed_by_the_next_item() -> None:
    verifier = Scripted({"skill:s1@acme": "absent", "skill:s3@acme": "mismatch"})
    error = refusal(three_skills(), verifier)
    assert error.details["item"] == "skill:s3@acme"
    assert [key for key, _ in verifier.calls] == ["skill:s1@acme", "skill:s2@acme", "skill:s3@acme"]


def test_h2s03_frozen_every_entry_absent_passes_and_each_key_is_asked() -> None:
    verifier = Scripted({f"skill:{n}@acme": "absent" for n in HASHES})
    plan = three_skills()
    verify_frozen(plan, lock_json_of(plan), verifier)
    assert verifier.calls == [(f"skill:{n}@acme", HASHES[n]) for n in ("s1", "s2", "s3")]


def test_h2s03_frozen_the_first_failing_item_in_plan_order_is_the_one_reported() -> None:
    verifier = Scripted({"skill:s1@acme": "unlocked", "skill:s2@acme": "mismatch"})
    error = refusal(three_skills(), verifier)
    assert (error.details["item"], error.details["reason"]) == ("skill:s1@acme", "unlocked")
    assert verifier.calls == [("skill:s1@acme", HASHES["s1"])]


@pytest.mark.parametrize("status", ["mismatch", "unlocked"])
def test_h2s03_frozen_every_status_other_than_match_or_absent_still_fails_closed(
    status: LockStatus,
) -> None:
    error = refusal(three_skills(), Scripted({"skill:s2@acme": status}))
    assert (error.details["file"], error.details["reason"]) == ("skills.lock", status)
    assert error.details["item"] == "skill:s2@acme"


def test_h2s03_frozen_an_item_without_a_source_hash_is_skipped_by_skills_lock() -> None:
    plan = InstallPlan(
        ops=(skill_op("s1"), member_op("tracing", "trace", source=None), skill_op("s3"))
    )
    verifier = Scripted({"skill:s1@acme": "absent", "skill:s3@acme": "mismatch"})
    error = refusal(plan, verifier)
    assert error.details["item"] == "skill:s3@acme"
    assert [key for key, _ in verifier.calls] == ["skill:s1@acme", "skill:s3@acme"]


def test_h2s03_frozen_without_a_verifier_skills_lock_is_not_checked() -> None:
    plan = three_skills()
    verify_frozen(plan, lock_json_of(plan), None)


def lock_entry(kind: ItemKind, name: str, origin: str) -> LockEntry:
    """An approval built through the lock model, the way a writer of `skills.lock` builds one."""
    return LockEntry(
        kind=kind,
        name=name,
        origin=origin,
        tier="external",
        approved_at_tier="external",
        folder_hash="a" * 64,
        file_count=1,
        total_bytes=1,
        has_scripts=False,
        external_urls=(),
        risk_class="R0",
        scan=LockScan(
            tool="yakiire-scan",
            version="1.0.0",
            ruleset_version="1.0.0",
            mode="static",
            recommendation="SAFE",
            complete=True,
        ),
        provenance=LockProvenance(level=0, basis="tofu"),
        source=LockSource(type="path", path=f"{kind}s/{name}"),
    )


@pytest.mark.parametrize(
    ("op", "kind", "name"),
    [
        (member_op("tracing", "trace", source="4" * 64), "skill", "trace"),
        (bare_skill_op("s1"), "skill", "s1"),
        (native_op("tracing"), "plugin", "tracing"),
    ],
    ids=["flattened_member", "bare_skill", "native_plugin"],
)
def test_h2s03_frozen_lock_keys_are_the_keys_of_the_lock_model(
    op: PlannedOp, kind: ItemKind, name: str
) -> None:
    entry = lock_entry(kind, name, MARKET)
    assert lock_key(op) == lockfile_key(kind, name, MARKET)
    assert lock_key(op) == entry.key
    assert lock_key(op) == lock_of(entry).entries[entry.key].key


def lock_of(*entries: LockEntry) -> Lockfile:
    lock = Lockfile()
    for entry in entries:
        lock = with_entry(lock, entry.key, entry)
    return lock


class LockfileVerifier:
    """A `LockVerifier` over a real `Lockfile`: the entry's `folder_hash` is the recorded hash."""

    def __init__(self, lock: Lockfile) -> None:
        self.lock = lock
        self.keys: list[str] = []

    def check(self, skill_key: str, source_sha256: str) -> LockStatus:
        self.keys.append(skill_key)
        entry = self.lock.entries.get(skill_key)
        if entry is None:
            return "unlocked"
        return "match" if entry.folder_hash == source_sha256 else "mismatch"


def test_h2s03_frozen_a_flattened_member_is_never_looked_up_under_the_plugin_key() -> None:
    member_hash = "4" * 64
    plan = InstallPlan(ops=(member_op("tracing", "trace", source=member_hash),))
    plugin_entry = replace(lock_entry("plugin", "tracing", MARKET), folder_hash=member_hash)
    verifier = LockfileVerifier(lock_of(plugin_entry))
    with pytest.raises(InstallError) as caught:
        verify_frozen(plan, lock_json_of(plan), verifier)
    assert verifier.keys == ["skill:trace@acme"]
    assert (caught.value.details["file"], caught.value.details["reason"]) == (
        "skills.lock",
        "unlocked",
    )
    assert caught.value.details["item"] == "skill:trace@acme"


def test_h2s03_frozen_a_flattened_member_matches_its_own_skill_entry() -> None:
    member_hash = "4" * 64
    plan = InstallPlan(ops=(member_op("tracing", "trace", source=member_hash),))
    member = replace(lock_entry("skill", "trace", MARKET), folder_hash=member_hash)
    plugin = lock_entry("plugin", "tracing", MARKET)
    assert member.key != plugin.key
    verifier = LockfileVerifier(lock_of(member, plugin))
    verify_frozen(plan, lock_json_of(plan), verifier)
    assert verifier.keys == ["skill:trace@acme"]

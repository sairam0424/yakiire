"""S12 step 6: `verify_lock` (S12 5.7), every status, with the two resolvers.

Trees are real folders in a temporary directory, hashed by `core.folderhash`; the resolver rows say
what S03 recorded (`source_sha256`, the tree as published, and `installed_sha256`, the directory an
agent reads). Verify compares the lock's hash with `source_sha256` and the disk with
`installed_sha256`, and never the lock's `folder_hash` with the disk. Nothing is repaired.
"""

import inspect
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from tests.supplychain.lock_support import (
    BASIC_KEY,
    HEX_A,
    HEX_B,
    FakeRevocations,
    basic_entry,
    lock_of,
    make_tree,
)

if TYPE_CHECKING:
    from yakiire.supplychain.lockfile import Lockfile
    from yakiire.supplychain.resolver import FixtureResolver
    from yakiire.supplychain.verify import VerifyReport

SKILL_MD = "---\nname: basic\ndescription: d\n---\nhello\n"


def _tree(tmp_path: Path, name: str = "basic") -> tuple[Path, str]:
    from yakiire.core.folderhash import folder_hash

    root = make_tree(tmp_path / name, {"SKILL.md": SKILL_MD, "scripts/run.sh": "echo hi\n"})
    return root, folder_hash(root)


def _setup(tmp_path: Path, **changes: Any) -> "tuple[Lockfile, FixtureResolver, Path, str]":
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    root, digest = _tree(tmp_path)
    entry = basic_entry(folder_hash=digest, **changes)
    row = ResolvedTree(path=root, skill=None, source_sha256=digest, installed_sha256=digest)
    return lock_of(entry), FixtureResolver({BASIC_KEY: [row]}), root, digest


def _verify(lock: "Lockfile", resolver: Any, **overrides: Any) -> "VerifyReport":
    from yakiire.supplychain.policy import Policy
    from yakiire.supplychain.verify import verify_lock

    arguments: dict[str, Any] = {
        "revocations": FakeRevocations(),
        "ruleset_version": "1.0.0",
    }
    policy = overrides.pop("policy", Policy())
    arguments.update(overrides)
    return verify_lock(lock, resolver, policy, **arguments)


def _seen(report: "VerifyReport") -> list[tuple[str, str, str | None, str | None]]:
    return [(f.key, f.status, f.reason, f.skill) for f in report.findings]


def test_a_clean_install_is_ok_and_the_report_is_ok(tmp_path: Path) -> None:
    lock, resolver, _root, _digest = _setup(tmp_path)
    report = _verify(lock, resolver)
    assert _seen(report) == [(BASIC_KEY, "ok", None, None)]
    assert report.ok
    assert report.exit_code(frozen=True) == 0


def test_a_row_whose_source_differs_from_the_lock_is_drift_source_changed(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    lock, _resolver, root, digest = _setup(tmp_path)
    row = ResolvedTree(path=root, skill=None, source_sha256=HEX_A, installed_sha256=digest)
    report = _verify(lock, FixtureResolver({BASIC_KEY: [row]}))
    assert _seen(report) == [(BASIC_KEY, "drift", "source_changed", None)]
    assert not report.ok


def test_an_edited_file_is_drift_installed_modified(tmp_path: Path) -> None:
    lock, resolver, root, _digest = _setup(tmp_path)
    (root / "scripts" / "run.sh").write_text("echo pwned\n", encoding="utf-8")
    report = _verify(lock, resolver)
    assert _seen(report) == [(BASIC_KEY, "drift", "installed_modified", None)]


def test_a_new_and_a_deleted_file_are_both_installed_modified(tmp_path: Path) -> None:
    lock, resolver, root, _digest = _setup(tmp_path)
    (root / "extra.txt").write_text("x", encoding="utf-8")
    assert _seen(_verify(lock, resolver)) == [(BASIC_KEY, "drift", "installed_modified", None)]
    (root / "extra.txt").unlink()
    (root / "scripts" / "run.sh").unlink()
    assert _seen(_verify(lock, resolver)) == [(BASIC_KEY, "drift", "installed_modified", None)]


def test_both_reasons_are_reported_when_both_hold(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    lock, _resolver, root, digest = _setup(tmp_path)
    (root / "SKILL.md").write_text("edited\n", encoding="utf-8")
    row = ResolvedTree(path=root, skill=None, source_sha256=HEX_B, installed_sha256=digest)
    report = _verify(lock, FixtureResolver({BASIC_KEY: [row]}))
    assert _seen(report) == [
        (BASIC_KEY, "drift", "installed_modified", None),
        (BASIC_KEY, "drift", "source_changed", None),
    ]


def test_an_entry_the_resolver_has_no_row_for_is_missing(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver

    lock, _resolver, _root, _digest = _setup(tmp_path)
    assert _seen(_verify(lock, FixtureResolver({}))) == [(BASIC_KEY, "missing", None, None)]
    assert _seen(_verify(lock, FixtureResolver({BASIC_KEY: []}))) == [
        (BASIC_KEY, "missing", None, None)
    ]


def test_a_row_whose_folder_or_file_is_gone_is_missing(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    lock, _resolver, root, digest = _setup(tmp_path)
    gone = ResolvedTree(
        path=tmp_path / "nowhere", skill=None, source_sha256=digest, installed_sha256=digest
    )
    assert _seen(_verify(lock, FixtureResolver({BASIC_KEY: [gone]}))) == [
        (BASIC_KEY, "missing", None, None)
    ]
    plain = ResolvedTree(
        path=root / "SKILL.md", skill=None, source_sha256=digest, installed_sha256=digest
    )
    assert _seen(_verify(lock, FixtureResolver({BASIC_KEY: [plain]}))) == [
        (BASIC_KEY, "missing", None, None)
    ]


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read a file whose mode is 000")
def test_a_tree_that_cannot_be_hashed_is_refused(tmp_path: Path) -> None:
    lock, resolver, root, _digest = _setup(tmp_path)
    secret = root / "SKILL.md"
    secret.chmod(0)
    try:
        report = _verify(lock, resolver)
    finally:
        secret.chmod(0o644)
    assert _seen(report) == [(BASIC_KEY, "refused", None, None)]
    assert not report.ok


def test_a_revoked_hash_is_revoked_and_the_call_names_the_asset(tmp_path: Path) -> None:
    from yakiire.core.folderhash import tree_manifest

    lock, resolver, root, digest = _setup(tmp_path)
    revocations = FakeRevocations(skill_hashes={digest})
    report = _verify(lock, resolver, revocations=revocations)
    assert (BASIC_KEY, "revoked", None, None) in _seen(report)
    first = revocations.calls[0]
    assert first["skill_sha256"] == digest
    assert (first["name"], first["asset_kind"], first["origin"]) == ("basic", "skill", "local")
    assert set(first["file_sha256s"]) == {f.sha256 for f in tree_manifest(root).files}


def test_a_revoked_name_is_revoked(tmp_path: Path) -> None:
    lock, resolver, _root, _digest = _setup(tmp_path)
    report = _verify(lock, resolver, revocations=FakeRevocations(names={"basic"}))
    assert (BASIC_KEY, "revoked", None, None) in _seen(report)


def test_a_policy_that_forbids_the_asset_marks_it_revoked(tmp_path: Path) -> None:
    from yakiire.supplychain.policy import Policy

    lock, resolver, _root, _digest = _setup(tmp_path)
    report = _verify(lock, resolver, policy=Policy(forbidden=("basic@local",)))
    assert (BASIC_KEY, "revoked", None, None) in _seen(report)


def test_a_revocation_store_that_cannot_be_read_is_an_error_not_none_revoked(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.errors import StoreError

    class Broken:
        feed_age_hours = None

        def is_revoked(self, **_ignored: Any) -> None:
            raise StoreError("sec_revocation", "cannot read")

    lock, resolver, _root, _digest = _setup(tmp_path)
    with pytest.raises(StoreError):
        _verify(lock, resolver, revocations=Broken())


def test_the_revocation_view_and_the_ruleset_are_required_keywords() -> None:
    from yakiire.supplychain.verify import verify_lock

    parameters = inspect.signature(verify_lock).parameters
    for name in ("revocations", "ruleset_version"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
        assert parameters[name].default is inspect.Parameter.empty


def _core_entry(level: int, **changes: Any) -> Any:
    from yakiire.supplychain.lockfile import LockProvenance

    return basic_entry(
        tier="core",
        approved_at_tier="core",
        provenance=LockProvenance(level=level),
        **changes,
    )


def test_a_recorded_level_below_the_policy_for_the_approved_tier_is_below_policy(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.policy import Policy
    from yakiire.supplychain.provenance import provenance_level
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    root, digest = _tree(tmp_path)
    pinned = provenance_level(None, hash_matches_index=True, commit_pinned=True, signer=None)
    assert pinned == 1
    row = ResolvedTree(path=root, skill=None, source_sha256=digest, installed_sha256=digest)
    resolver = FixtureResolver({BASIC_KEY: [row]})
    lock = lock_of(_core_entry(pinned, folder_hash=digest))
    below = _verify(lock, resolver)
    assert _seen(below) == [(BASIC_KEY, "provenance_below_policy", None, None)]
    relaxed = _verify(lock, resolver, policy=Policy(min_provenance=(("core", 1),)))
    assert _seen(relaxed) == [(BASIC_KEY, "ok", None, None)]
    raised = _verify(
        lock_of(_core_entry(2, folder_hash=digest)),
        resolver,
        policy=Policy(min_provenance=(("core", 3),)),
    )
    assert _seen(raised) == [(BASIC_KEY, "provenance_below_policy", None, None)]


def test_the_external_tier_needs_no_provenance(tmp_path: Path) -> None:
    lock, resolver, _root, _digest = _setup(tmp_path)
    assert lock.entries[BASIC_KEY].provenance.level == 0
    assert _verify(lock, resolver).ok


@pytest.mark.parametrize(
    ("recorded", "current", "stale"),
    [
        ("0.9.0", "1.0.0", True),
        ("1.0.0", "1.0.0", False),
        ("1.1.0", "1.0.0", False),
        ("1.9.0", "1.10.0", True),
        ("1.10.0", "1.9.0", False),
        ("bogus", "1.0.0", True),
        ("", "1.0.0", True),
    ],
)
def test_a_ruleset_older_than_the_current_one_is_scan_stale(
    tmp_path: Path, recorded: str, current: str, stale: bool
) -> None:
    from yakiire.supplychain.lockfile import LockScan

    scan = LockScan(
        tool="yakiire-scan",
        version="1.0.0",
        ruleset_version=recorded,
        mode="static",
        recommendation="SAFE",
        complete=True,
    )
    lock, resolver, _root, _digest = _setup(tmp_path, scan=scan)
    seen = _seen(_verify(lock, resolver, ruleset_version=current))
    assert ((BASIC_KEY, "scan_stale", None, None) in seen) is stale
    assert ((BASIC_KEY, "ok", None, None) in seen) is not stale


def test_a_catalog_tier_that_differs_from_the_approved_tier_is_tier_changed(tmp_path: Path) -> None:
    from yakiire.supplychain.verify import CatalogRecord

    lock, resolver, _root, _digest = _setup(tmp_path)
    moved = _verify(lock, resolver, catalog={BASIC_KEY: CatalogRecord(tier="core", sha=None)})
    assert _seen(moved) == [(BASIC_KEY, "tier_changed", None, None)]
    same = _verify(lock, resolver, catalog={BASIC_KEY: CatalogRecord(tier="external", sha=None)})
    assert same.ok
    unlisted = _verify(lock, resolver, catalog={"skill:other@local": CatalogRecord("core", None)})
    assert unlisted.ok
    assert _verify(lock, resolver).ok


def test_a_catalog_sha_that_differs_from_the_locked_commit_is_commit_mismatch(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.lockfile import LockSource
    from yakiire.supplychain.verify import CatalogRecord

    pinned = LockSource(type="github", url="https://github.com/acme/mk", commit="a" * 40)
    lock, resolver, _root, _digest = _setup(tmp_path, source=pinned)
    other = CatalogRecord(tier="external", sha="b" * 40)
    assert _seen(_verify(lock, resolver, catalog={BASIC_KEY: other})) == [
        (BASIC_KEY, "commit_mismatch", None, None)
    ]
    same = CatalogRecord(tier="external", sha="a" * 40)
    assert _verify(lock, resolver, catalog={BASIC_KEY: same}).ok
    no_sha = CatalogRecord(tier="external", sha=None)
    assert _verify(lock, resolver, catalog={BASIC_KEY: no_sha}).ok
    lock2, resolver2, _r, _d = _setup(tmp_path / "again")
    assert _verify(lock2, resolver2, catalog={BASIC_KEY: other}).ok


def test_an_installed_item_that_is_not_in_the_lock_is_unlocked(tmp_path: Path) -> None:
    lock, resolver, _root, _digest = _setup(tmp_path)
    report = _verify(lock, resolver, installed=[BASIC_KEY, "skill:ghost@local", "plugin:a@b"])
    assert _seen(report) == [
        ("plugin:a@b", "unlocked", None, None),
        ("skill:basic@local", "ok", None, None),
        ("skill:ghost@local", "unlocked", None, None),
    ]


def test_the_statuses_are_the_ten_of_the_spec() -> None:
    from yakiire.supplychain.verify import REASONS, STATUSES

    assert set(STATUSES) == {
        "ok", "drift", "missing", "refused", "revoked", "provenance_below_policy",
        "scan_stale", "tier_changed", "commit_mismatch", "unlocked",
    }  # fmt: skip
    assert len(STATUSES) == 10
    assert set(REASONS) == {"source_changed", "installed_modified"}


def test_frozen_turns_every_status_but_ok_into_exit_one() -> None:
    from yakiire.supplychain.verify import STATUSES, VerifyFinding, VerifyReport

    for status in STATUSES:
        report = VerifyReport(findings=(VerifyFinding(key=BASIC_KEY, status=status),))
        assert report.exit_code(frozen=True) == (0 if status == "ok" else 1), status
        assert report.exit_code(frozen=False) == 0
        assert report.ok is (status == "ok")


def test_verify_repairs_nothing(tmp_path: Path) -> None:
    lock, resolver, root, _digest = _setup(tmp_path)
    (root / "SKILL.md").write_text("edited\n", encoding="utf-8")
    lock_file = tmp_path / "skills.lock"
    from yakiire.supplychain.lockfile import dump_lock

    lock_file.write_text(dump_lock(lock), encoding="utf-8")
    before = {p: p.read_bytes() for p in (*root.rglob("*"), lock_file) if p.is_file()}
    report = _verify(lock, resolver, installed=["skill:ghost@local"])
    assert not report.ok
    after = {p: p.read_bytes() for p in (*root.rglob("*"), lock_file) if p.is_file()}
    assert after == before


def test_findings_are_in_key_order_for_any_resolver_order(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    root_a, hash_a = _tree(tmp_path, "alpha")
    root_z, hash_z = _tree(tmp_path, "zeta")
    entries = (
        basic_entry(name="zeta", folder_hash=hash_z),
        basic_entry(name="alpha", folder_hash=hash_a),
    )
    rows = {
        "skill:zeta@local": [ResolvedTree(root_z, None, hash_z, hash_z)],
        "skill:alpha@local": [ResolvedTree(root_a, None, hash_a, hash_a)],
    }
    report = _verify(lock_of(*entries), FixtureResolver(rows))
    assert [f.key for f in report.findings] == ["skill:alpha@local", "skill:zeta@local"]
    assert report.ok


# --- links in the installed tree (S12G-7) -------------------------------------------------------


def test_a_symlink_in_the_installed_tree_is_drift_although_the_hash_ignores_it(
    tmp_path: Path,
) -> None:
    from yakiire.core.folderhash import folder_hash

    lock, resolver, root, digest = _setup(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(elsewhere, root / "link")
    assert folder_hash(root) == digest  # the hash does not see a link: the manifest check must
    assert _seen(_verify(lock, resolver)) == [(BASIC_KEY, "drift", "installed_modified", None)]


def test_a_symlink_whose_target_changed_stays_drift(tmp_path: Path) -> None:
    lock, resolver, root, _digest = _setup(tmp_path)
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    link = root / "link"
    os.symlink(first, link)
    assert _seen(_verify(lock, resolver)) == [(BASIC_KEY, "drift", "installed_modified", None)]
    link.unlink()
    os.symlink(second, link)
    assert _seen(_verify(lock, resolver)) == [(BASIC_KEY, "drift", "installed_modified", None)]


def test_a_named_pipe_in_the_installed_tree_is_drift(tmp_path: Path) -> None:
    lock, resolver, root, _digest = _setup(tmp_path)
    os.mkfifo(root / "pipe")
    assert _seen(_verify(lock, resolver)) == [(BASIC_KEY, "drift", "installed_modified", None)]


def test_an_installed_root_that_is_itself_a_symlink_is_drift(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    lock, _resolver, root, digest = _setup(tmp_path)
    alias = tmp_path / "alias"
    os.symlink(root, alias)
    row = ResolvedTree(path=alias, skill=None, source_sha256=digest, installed_sha256=digest)
    assert _seen(_verify(lock, FixtureResolver({BASIC_KEY: [row]}))) == [
        (BASIC_KEY, "drift", "installed_modified", None)
    ]


# --- plugin entries with per-skill rows ---------------------------------------------------------


def _plugin(tmp_path: Path) -> "tuple[Lockfile, Path, str, Path, str]":
    plugin_root = make_tree(tmp_path / "plug", {".claude-plugin/plugin.json": "{}\n"})
    skill_root = make_tree(plugin_root / "skills" / "analyze", {"SKILL.md": SKILL_MD})
    from yakiire.core.folderhash import folder_hash

    plugin_hash, skill_hash = folder_hash(plugin_root), folder_hash(skill_root)
    entry = basic_entry(
        kind="plugin",
        name="plug",
        folder_hash=plugin_hash,
        skills={"analyze": skill_hash},
    )
    return lock_of(entry), plugin_root, plugin_hash, skill_root, skill_hash


def test_a_plugin_is_checked_per_skill_with_the_hash_of_the_skills_map(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    lock, plugin_root, plugin_hash, skill_root, skill_hash = _plugin(tmp_path)
    key = "plugin:plug@local"
    rows = [
        ResolvedTree(plugin_root, None, plugin_hash, plugin_hash),
        ResolvedTree(skill_root, "analyze", skill_hash, skill_hash),
    ]
    assert _seen(_verify(lock, FixtureResolver({key: rows}))) == [(key, "ok", None, None)]
    bad_skill = [rows[0], ResolvedTree(skill_root, "analyze", HEX_A, skill_hash)]
    assert _seen(_verify(lock, FixtureResolver({key: bad_skill}))) == [
        (key, "drift", "source_changed", "analyze")
    ]
    only_plugin = [rows[0]]
    assert _seen(_verify(lock, FixtureResolver({key: only_plugin}))) == [
        (key, "missing", None, "analyze")
    ]
    stranger = [*rows, ResolvedTree(skill_root, "stranger", skill_hash, skill_hash)]
    assert _seen(_verify(lock, FixtureResolver({key: stranger}))) == [
        (key, "unlocked", None, "stranger")
    ]


# --- the `--root` resolver ----------------------------------------------------------------------


def test_the_source_tree_resolver_gives_both_hashes_the_value_of_the_entry(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import SourceTreeResolver

    _tree_root, digest = _tree(tmp_path / "root" / "skills", "basic")
    entry = basic_entry(folder_hash=digest)
    rows = SourceTreeResolver(tmp_path / "root").paths(entry)
    assert len(rows) == 1
    assert rows[0].path == tmp_path / "root" / "skills" / "basic"
    assert (rows[0].skill, rows[0].source_sha256, rows[0].installed_sha256) == (
        None,
        digest,
        digest,
    )
    assert _verify(lock_of(entry), SourceTreeResolver(tmp_path / "root")).ok


def test_an_edited_source_tree_is_installed_modified_never_source_changed(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import SourceTreeResolver

    root, digest = _tree(tmp_path / "root" / "skills", "basic")
    (root / "SKILL.md").write_text("edited\n", encoding="utf-8")
    entry = basic_entry(folder_hash=digest)
    report = _verify(lock_of(entry), SourceTreeResolver(tmp_path / "root"))
    assert _seen(report) == [(BASIC_KEY, "drift", "installed_modified", None)]


def test_a_source_path_that_leaves_the_root_is_refused_by_the_resolver(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import LockSource
    from yakiire.supplychain.resolver import SourceTreeResolver

    for path in ("../outside", "skills/../../outside", "/etc"):
        entry = basic_entry(source=LockSource(type="path", path=path))
        with pytest.raises(ValueError, match="source path"):
            SourceTreeResolver(tmp_path).paths(entry)


def test_a_source_entry_without_a_path_is_the_root_itself(tmp_path: Path) -> None:
    from yakiire.supplychain.lockfile import LockSource
    from yakiire.supplychain.resolver import SourceTreeResolver

    root, digest = _tree(tmp_path, "tree")
    entry = basic_entry(folder_hash=digest, source=LockSource(type="github"))
    rows = SourceTreeResolver(root).paths(entry)
    assert [r.path for r in rows] == [root]


def test_a_resolved_tree_refuses_a_malformed_hash(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import ResolvedTree

    for bad in ("", "sha256:" + HEX_A, HEX_A.upper(), HEX_A[:63]):
        with pytest.raises(ValueError, match="sha256"):
            ResolvedTree(path=tmp_path, skill=None, source_sha256=bad, installed_sha256=HEX_A)
        with pytest.raises(ValueError, match="sha256"):
            ResolvedTree(path=tmp_path, skill=None, source_sha256=HEX_A, installed_sha256=bad)


# --- fix round of S12 step 6: the report, the revocation of skill hashes, the ruleset ------------


def test_a_report_with_an_ok_finding_and_a_failing_one_is_not_ok_and_exits_one_when_frozen() -> (
    None
):
    from yakiire.supplychain.verify import VerifyFinding, VerifyReport

    clean = VerifyFinding(key=BASIC_KEY, status="ok")
    drifted = VerifyFinding(key="skill:other@local", status="drift", reason="installed_modified")
    for findings in ((clean, drifted), (drifted, clean)):
        report = VerifyReport(findings=findings)
        assert not report.ok
        assert report.exit_code(frozen=True) == 1
        assert report.exit_code(frozen=False) == 0
    assert VerifyReport(findings=(clean, clean)).ok
    assert VerifyReport(findings=()).ok


def test_a_lock_with_one_clean_and_one_drifted_entry_is_not_ok_and_fails_frozen(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    root_a, hash_a = _tree(tmp_path, "alpha")
    root_z, hash_z = _tree(tmp_path, "zeta")
    (root_z / "SKILL.md").write_text("edited\n", encoding="utf-8")
    entries = (
        basic_entry(name="alpha", folder_hash=hash_a),
        basic_entry(name="zeta", folder_hash=hash_z),
    )
    rows = {
        "skill:alpha@local": [ResolvedTree(root_a, None, hash_a, hash_a)],
        "skill:zeta@local": [ResolvedTree(root_z, None, hash_z, hash_z)],
    }
    report = _verify(lock_of(*entries), FixtureResolver(rows))
    assert _seen(report) == [
        ("skill:alpha@local", "ok", None, None),
        ("skill:zeta@local", "drift", "installed_modified", None),
    ]
    assert not report.ok
    assert report.exit_code(frozen=True) == 1
    assert report.exit_code(frozen=False) == 0


def _plugin_rows(
    tmp_path: Path,
) -> "tuple[Lockfile, FixtureResolver, str, str]":
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    lock, plugin_root, plugin_hash, skill_root, skill_hash = _plugin(tmp_path)
    rows = [
        ResolvedTree(plugin_root, None, plugin_hash, plugin_hash),
        ResolvedTree(skill_root, "analyze", skill_hash, skill_hash),
    ]
    return lock, FixtureResolver({"plugin:plug@local": rows}), plugin_hash, skill_hash


def test_a_revoked_hash_of_one_skill_of_a_plugin_revokes_the_plugin(tmp_path: Path) -> None:
    key = "plugin:plug@local"
    lock, resolver, plugin_hash, skill_hash = _plugin_rows(tmp_path)
    assert plugin_hash != skill_hash
    assert _seen(_verify(lock, resolver, revocations=FakeRevocations())) == [
        (key, "ok", None, None)
    ]
    revocations = FakeRevocations(skill_hashes={skill_hash})
    report = _verify(lock, resolver, revocations=revocations)
    assert _seen(report) == [(key, "revoked", None, None)]
    (finding,) = report.findings
    assert dict(finding.detail) == {"kind": "skill_sha256", "source": "local"}
    assert skill_hash in [call["skill_sha256"] for call in revocations.calls]
    assert not report.ok
    assert report.exit_code(frozen=True) == 1
    only_plugin = _verify(lock, resolver, revocations=FakeRevocations(skill_hashes={plugin_hash}))
    assert _seen(only_plugin) == [(key, "revoked", None, None)]


def test_a_policy_that_forbids_the_hash_of_one_skill_of_a_plugin_marks_it_revoked(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.policy import Policy, SkillSha256Indicator

    key = "plugin:plug@local"
    lock, resolver, _plugin_hash, skill_hash = _plugin_rows(tmp_path)
    policy = Policy(forbidden_indicators=(SkillSha256Indicator(skill_hash),))
    report = _verify(lock, resolver, policy=policy)
    assert _seen(report) == [(key, "revoked", None, None)]
    assert dict(report.findings[0].detail) == {"source": "policy"}
    other = Policy(forbidden_indicators=(SkillSha256Indicator(HEX_A),))
    assert _verify(lock, resolver, policy=other).ok


def test_a_policy_that_forbids_one_file_hash_of_the_installed_tree_marks_it_revoked(
    tmp_path: Path,
) -> None:
    from yakiire.core.folderhash import tree_manifest
    from yakiire.supplychain.policy import FileSha256Indicator, Policy

    lock, resolver, root, _digest = _setup(tmp_path)
    digests = sorted(f.sha256 for f in tree_manifest(root).files)
    assert len(digests) == 2
    for digest in digests:
        policy = Policy(forbidden_indicators=(FileSha256Indicator(digest),))
        report = _verify(lock, resolver, policy=policy)
        assert _seen(report) == [(BASIC_KEY, "revoked", None, None)]
        assert dict(report.findings[0].detail) == {"source": "policy"}
    unrelated = Policy(forbidden_indicators=(FileSha256Indicator(HEX_A),))
    assert _verify(lock, resolver, policy=unrelated).ok


@pytest.mark.parametrize(
    "current",
    ["", "abc", "1.0.0-beta", "1.2.3.4.5", "v1.0", " 1.0", "1.0\n", "1..0", "1.", ".1"],
)
def test_a_current_ruleset_that_is_not_a_dotted_number_is_an_error_not_never_stale(
    tmp_path: Path, current: str
) -> None:
    lock, resolver, _root, _digest = _setup(tmp_path)
    with pytest.raises(ValueError, match="ruleset version"):
        _verify(lock, resolver, ruleset_version=current)


@pytest.mark.parametrize("current", ["1", "1.0", "1.0.0", "1.2.3.4", "10.20.30.40"])
def test_a_current_ruleset_of_one_to_four_numbers_is_read(tmp_path: Path, current: str) -> None:
    lock, resolver, _root, _digest = _setup(tmp_path)
    assert _verify(lock, resolver, ruleset_version=current).findings


def test_a_plugin_entry_resolved_under_a_root_has_its_skills_below_skills(tmp_path: Path) -> None:
    from yakiire.core.folderhash import folder_hash
    from yakiire.supplychain.lockfile import LockSource
    from yakiire.supplychain.resolver import SourceTreeResolver

    root = tmp_path / "root"
    base = make_tree(root / "plugins" / "plug", {".claude-plugin/plugin.json": "{}\n"})
    first = make_tree(base / "skills" / "analyze", {"SKILL.md": SKILL_MD})
    second = make_tree(base / "skills" / "review", {"SKILL.md": SKILL_MD + "more\n"})
    plugin_hash, first_hash, second_hash = (folder_hash(p) for p in (base, first, second))
    assert len({plugin_hash, first_hash, second_hash}) == 3
    entry = basic_entry(
        kind="plugin",
        name="plug",
        folder_hash=plugin_hash,
        skills={"analyze": first_hash, "review": second_hash},
        source=LockSource(type="path", path="plugins/plug"),
    )
    resolver = SourceTreeResolver(root)
    rows = resolver.paths(entry)
    assert [(r.path, r.skill, r.source_sha256, r.installed_sha256) for r in rows] == [
        (base, None, plugin_hash, plugin_hash),
        (base / "skills" / "analyze", "analyze", first_hash, first_hash),
        (base / "skills" / "review", "review", second_hash, second_hash),
    ]
    key = "plugin:plug@local"
    assert _seen(_verify(lock_of(entry), resolver)) == [(key, "ok", None, None)]
    (first / "SKILL.md").write_text("edited\n", encoding="utf-8")
    assert _seen(_verify(lock_of(entry), resolver)) == [
        (key, "drift", "installed_modified", None),
        (key, "drift", "installed_modified", "analyze"),
    ]


@pytest.mark.parametrize("tail", ["\n", "0", "g", "a" * 64])
def test_a_resolved_tree_refuses_a_hash_with_anything_after_its_64_characters(
    tmp_path: Path, tail: str
) -> None:
    from yakiire.supplychain.resolver import ResolvedTree

    with pytest.raises(ValueError, match="sha256"):
        ResolvedTree(path=tmp_path, skill=None, source_sha256=HEX_A + tail, installed_sha256=HEX_A)
    with pytest.raises(ValueError, match="sha256"):
        ResolvedTree(path=tmp_path, skill=None, source_sha256=HEX_A, installed_sha256=HEX_B + tail)

"""Wave 2 S12-C, unit U11: `lock verify`, its findings and its two side effects.

Each test runs the command through the unregistered app of `build_lock_app(deps)` with a real home,
a real lock file, real trees and a real store. The installer seam is `deps.resolver`; the rest is
the ordinary path (`--root`). The ledger is read back read-only. No guard module and no source
module is imported at the top: the code under test is imported inside the functions.
"""

import dataclasses
import json
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest
from typer.testing import CliRunner, Result

from tests.supplychain.lock_cli_support import RecordingSink
from tests.supplychain.lock_support import basic_entry, make_tree
from tests.supplychain.lock_write_support import (
    FIXED_MS,
    NO_SUCH_OPTION,
    Session,
    detail_of,
    reason_lines,
    stored_rows_of,
    write_lock,
)

if TYPE_CHECKING:
    from yakiire.supplychain.lockfile import LockEntry
    from yakiire.supplychain.resolver import LockResolver
    from yakiire.supplychain.views import RevocationHit, RevocationKind

KEY: Final = "skill:basic@local"
DRIFT_EVENT: Final = "security.integrity.drift"
HIT_EVENT: Final = "security.revocation.hit"
OTHER_HASH: Final = "e" * 64
FILES: Final = {"SKILL.md": "---\nname: basic\ndescription: basic\n---\nhello\n", "n.txt": "n\n"}


class OrderSink(RecordingSink):
    """A sink that notes how many ledger rows the home held at the moment of each event."""

    def __init__(self, home: Path) -> None:
        super().__init__()
        self._home = home
        self.rows_seen: list[int] = []

    def emit(self, name: str, payload: Mapping[str, object]) -> None:
        self.rows_seen.append(len(stored_rows_of(self._home)))
        super().emit(name, payload)


@dataclasses.dataclass
class World:
    """One home with a lock of one entry and the tree that entry was locked from."""

    session: Session
    root: Path
    skill: Path
    entry: "LockEntry"

    @property
    def digest(self) -> str:
        return self.entry.folder_hash


def make_world(tmp_path: Path, **changes: object) -> World:
    from yakiire.core.folderhash import folder_hash

    session = Session(tmp_path)
    root = session.cwd / "trees"
    skill = make_tree(root / "skills" / "basic", FILES)
    entry = basic_entry(folder_hash=folder_hash(skill), **changes)
    write_lock(session.lock_file, entry)
    session.initial_names = session.names()
    return World(session, root, skill, entry)


def invoke(
    session: Session,
    *argv: str,
    resolver: "LockResolver | None" = None,
    sink: RecordingSink | None = None,
) -> Result:
    from yakiire.core.clock import FixedClock
    from yakiire.supplychain.cli_lock import build_lock_app
    from yakiire.supplychain.lock_context import default_deps

    deps = dataclasses.replace(
        default_deps(),
        clock=FixedClock(FIXED_MS),
        environ=session.environ,
        terminal=session.terminal,
        sink=session.sink if sink is None else sink,
        cwd=session.cwd,
        resolver=resolver,
    )
    return CliRunner().invoke(build_lock_app(deps), list(argv))


def verify(
    world: World,
    *extra: str,
    resolver: "LockResolver | None" = None,
    sink: RecordingSink | None = None,
) -> Result:
    return invoke(
        world.session,
        "verify",
        "--root",
        str(world.root),
        "--home",
        str(world.session.home),
        *extra,
        resolver=resolver,
        sink=sink,
    )


def tamper(world: World) -> str:
    """Change a file of the tree; the hash the tree has now."""
    from yakiire.core.folderhash import folder_hash

    (world.skill / "n.txt").write_text("changed\n", encoding="utf-8")
    return folder_hash(world.skill)


def revoke_hash(home: Path, value: str) -> None:
    """Put a local revocation of one skill hash into the store of `home`."""
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.baseline_event import ledger_for
    from yakiire.supplychain.revocation import add_local_revocation

    clock = SystemClock()
    handle = ledger_for(home, clock, UlidGenerator(clock), write=True)
    assert handle is not None
    try:
        add_local_revocation(
            handle.conn,
            kind="skill_sha256",
            value=value,
            asset_kind=None,
            reason="tested",
            reference=None,
            now_ms=FIXED_MS,
        )
    finally:
        handle.close()


def drift_json(
    key: str, reason: str, expected: str, observed: str | None, *, exit_code: int
) -> str:
    seen = "" if observed is None else f',"observed":"sha256:{observed}"'
    return (
        f'{{"ok":false,"entries":[{{"key":"{key}","status":"drift","reason":"{reason}",'
        f'"expected":"sha256:{expected}"{seen}}}],"exit":{exit_code}}}\n'
    )


def entry_named(root: Path, name: str, **changes: object) -> "LockEntry":
    """An entry whose tree is `root/skills/<name>`, made here and hashed."""
    from yakiire.core.folderhash import folder_hash
    from yakiire.supplychain.lockfile import LockSource

    tree = make_tree(root / "skills" / name, {"SKILL.md": f"---\nname: {name}\n---\n{name}\n"})
    source = LockSource(type="path", path=f"skills/{name}")
    return basic_entry(name=name, folder_hash=folder_hash(tree), source=source, **changes)


# --- the report ---------------------------------------------------------------------------------


def test_clean_run_is_golden_json_and_writes_nothing(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    lock_before = world.session.lock_file.read_bytes()
    result = verify(world, "--json")
    assert result.exit_code == 0, result.stderr
    assert result.stdout == f'{{"ok":true,"entries":[{{"key":"{KEY}","status":"ok"}}],"exit":0}}\n'
    assert result.stderr == ""
    assert world.session.names() == world.session.initial_names
    assert not (world.session.home / "yakiire.db").exists()
    assert world.session.sink.events == []
    assert world.session.lock_file.read_bytes() == lock_before


def test_clean_run_text_is_one_line_per_finding(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    result = verify(world)
    assert result.exit_code == 0, result.stderr
    assert result.stdout == f"{KEY}  ok\n"


def test_empty_lock_says_nothing_is_locked(tmp_path: Path) -> None:
    session = Session(tmp_path)
    result = invoke(session, "verify", "--root", str(tmp_path), "--home", str(session.home))
    assert result.exit_code == 0, result.stderr
    assert result.stdout == "nothing is locked\n"
    assert session.names() == session.initial_names


def test_missing_home_is_an_empty_store_and_creates_nothing(tmp_path: Path) -> None:
    session = Session(tmp_path)
    absent = tmp_path / "no-such-home"
    result = invoke(session, "verify", "--root", str(tmp_path), "--home", str(absent), "--json")
    assert result.exit_code == 0, result.stderr
    assert result.stdout == '{"ok":true,"entries":[],"exit":0}\n'
    assert not absent.exists()


def test_project_scope_reads_the_project_lock(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    other = dataclasses.replace(world.entry, name="projonly")
    write_lock(world.session.cwd / ".yakiire" / "skills.lock", other)
    result = verify(world, "--scope", "project", "--json")
    assert result.exit_code == 0, result.stderr
    assert json.loads(result.stdout)["entries"] == [{"key": "skill:projonly@local", "status": "ok"}]


def test_bad_scope_is_a_usage_error(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    result = verify(world, "--scope", "everywhere")
    assert result.exit_code == 2
    assert "reason: bad_usage" in reason_lines(result)
    assert result.stdout == ""


# --- drift --------------------------------------------------------------------------------------


def test_installed_modified_is_golden_json_with_the_full_hashes(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    observed = tamper(world)
    result = verify(world, "--json")
    assert result.exit_code == 0, result.stderr
    assert result.stdout == drift_json(
        KEY, "installed_modified", world.digest, observed, exit_code=0
    )
    assert observed != world.digest


def test_installed_modified_text_line(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    tamper(world)
    result = verify(world)
    assert result.exit_code == 0, result.stderr
    assert result.stdout == f"{KEY}  drift  installed_modified\n"


@pytest.mark.parametrize(("flag", "code"), [(None, 0), ("--frozen", 1)])
def test_frozen_decides_the_exit_status(tmp_path: Path, flag: str | None, code: int) -> None:
    world = make_world(tmp_path)
    observed = tamper(world)
    result = verify(world, "--json", *([] if flag is None else [flag]))
    assert result.exit_code == code, result.stderr
    assert result.stdout == drift_json(
        KEY, "installed_modified", world.digest, observed, exit_code=code
    )


def test_frozen_on_a_clean_run_is_exit_zero(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    assert verify(world, "--frozen").exit_code == 0


def test_each_drift_writes_one_row_then_one_event_with_the_bare_hashes(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    observed = tamper(world)
    sink = OrderSink(world.session.home)
    result = verify(world, sink=sink)
    assert result.exit_code == 0, result.stderr
    rows = world.session.rows()
    assert len(rows) == 1
    assert (rows[0]["event"], rows[0]["subject_key"]) == ("drift", KEY)
    assert (rows[0]["folder_hash"], rows[0]["tier"]) == (world.digest, "external")
    assert detail_of(rows[0]) == {"reason": "installed_modified", "observed": observed}
    assert [name for name, _ in sink.events] == [DRIFT_EVENT]
    payload = sink.events[0][1]
    assert list(payload) == ["key", "expected_hash", "observed_hash"]
    assert payload == {"key": KEY, "expected_hash": world.digest, "observed_hash": observed}
    assert sink.rows_seen == [1]


def test_two_drifts_interleave_row_then_event_in_the_order_of_the_keys(tmp_path: Path) -> None:
    session = Session(tmp_path)
    root = session.cwd / "trees"
    first, second = entry_named(root, "aaa"), entry_named(root, "bbb")
    write_lock(session.lock_file, first, second)
    session.initial_names = session.names()
    for name in ("aaa", "bbb"):
        (root / "skills" / name / "SKILL.md").write_text(f"{name} changed\n", encoding="utf-8")
    sink = OrderSink(session.home)
    result = invoke(session, "verify", "--root", str(root), "--home", str(session.home), sink=sink)
    assert result.exit_code == 0, result.stderr
    assert [row["subject_key"] for row in session.rows()] == [first.key, second.key]
    assert [payload["key"] for _, payload in sink.events] == [first.key, second.key]
    assert sink.rows_seen == [1, 2]


def test_source_changed_through_the_resolver_seam(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    world = make_world(tmp_path)
    tree = ResolvedTree(world.skill, None, OTHER_HASH, world.digest)
    seam = FixtureResolver({KEY: [tree]})
    result = verify(world, "--json", "--root", "/no/such/root", resolver=seam)
    assert result.exit_code == 0, result.stderr
    assert result.stdout == drift_json(KEY, "source_changed", world.digest, OTHER_HASH, exit_code=0)
    rows = world.session.rows()
    assert [detail_of(row) for row in rows] == [
        {"reason": "source_changed", "observed": OTHER_HASH}
    ]
    assert world.session.sink.events == [
        (DRIFT_EVENT, {"key": KEY, "expected_hash": world.digest, "observed_hash": OTHER_HASH})
    ]


def test_a_per_skill_drift_expects_the_hash_of_that_skill(tmp_path: Path) -> None:
    from yakiire.core.folderhash import folder_hash
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    session = Session(tmp_path)
    tree = make_tree(session.cwd / "plugin-skill", FILES)
    approved = "5" * 64
    entry = basic_entry(kind="plugin", name="pack", folder_hash="4" * 64, skills={"s": approved})
    write_lock(session.lock_file, entry)
    session.initial_names = session.names()
    seam = FixtureResolver({entry.key: [ResolvedTree(tree, "s", approved, approved)]})
    result = invoke(
        session, "verify", "--home", str(session.home), "--json", "--frozen", resolver=seam
    )
    assert result.exit_code == 1, result.stderr
    entries = json.loads(result.stdout)["entries"]
    assert entries == [
        {
            "key": entry.key,
            "status": "drift",
            "reason": "installed_modified",
            "skill": "s",
            "expected": f"sha256:{approved}",
            "observed": f"sha256:{folder_hash(tree)}",
        }
    ]
    assert detail_of(session.rows()[0])["observed"] == folder_hash(tree)
    assert session.rows()[0]["folder_hash"] == approved


def test_an_unhashable_tree_writes_the_row_without_observed_and_emits_nothing(
    tmp_path: Path,
) -> None:
    world = make_world(tmp_path)
    real = world.root / "real"
    world.skill.rename(real)
    world.skill.symlink_to(real, target_is_directory=True)
    result = verify(world, "--json")
    assert result.exit_code == 0, result.stderr
    assert result.stdout == drift_json(KEY, "installed_modified", world.digest, None, exit_code=0)
    assert [detail_of(row) for row in world.session.rows()] == [{"reason": "installed_modified"}]
    assert world.session.sink.events == []


def test_drift_on_an_unsafe_home_writes_nothing(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    tamper(world)
    world.session.home.chmod(0o777)
    result = verify(world)
    assert result.exit_code == 2
    lines = reason_lines(result)
    assert "reason: unsafe_home" in lines
    assert any(line.startswith("detail: ") for line in lines)
    assert result.stdout == ""
    assert not (world.session.home / "yakiire.db").exists()
    assert world.session.sink.events == []
    assert world.session.names() == world.session.initial_names


def test_the_lock_bytes_and_time_never_change(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    tamper(world)
    before = world.session.lock_file.stat()
    data = world.session.lock_file.read_bytes()
    assert verify(world).exit_code == 0
    after = world.session.lock_file.stat()
    assert world.session.lock_file.read_bytes() == data
    assert (after.st_mtime_ns, after.st_size) == (before.st_mtime_ns, before.st_size)


# --- revocation ---------------------------------------------------------------------------------


def test_a_store_revoked_entry_emits_one_hit_and_writes_no_row(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    revoke_hash(world.session.home, world.digest)
    result = verify(world, "--json")
    assert result.exit_code == 0, result.stderr
    assert (
        result.stdout
        == f'{{"ok":false,"entries":[{{"key":"{KEY}","status":"revoked"}}],"exit":0}}\n'
    )
    assert world.session.sink.events == [
        (HIT_EVENT, {"kind": "skill_sha256", "value": world.digest, "subject_key": KEY})
    ]
    assert list(world.session.sink.events[0][1]) == ["kind", "value", "subject_key"]
    assert world.session.rows() == []


def test_two_revoked_entries_match_their_own_hits(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver

    session = Session(tmp_path)
    first = basic_entry(name="aaa", folder_hash="a" * 64)
    second = basic_entry(name="bbb", folder_hash="b" * 64)
    write_lock(session.lock_file, first, second)
    revoke_hash(session.home, "b" * 64)
    revoke_hash(session.home, "a" * 64)
    result = invoke(session, "verify", "--home", str(session.home), resolver=FixtureResolver({}))
    assert result.exit_code == 0, result.stderr
    assert session.sink.events == [
        (HIT_EVENT, {"kind": "skill_sha256", "value": "a" * 64, "subject_key": first.key}),
        (HIT_EVENT, {"kind": "skill_sha256", "value": "b" * 64, "subject_key": second.key}),
    ]
    assert session.rows() == []


def test_two_entries_sharing_a_per_skill_digest_each_get_the_hit(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver

    session = Session(tmp_path)
    shared = "c" * 64
    first = basic_entry(kind="plugin", name="p1", folder_hash="1" * 64, skills={"s": shared})
    second = basic_entry(kind="plugin", name="p2", folder_hash="2" * 64, skills={"s": shared})
    write_lock(session.lock_file, first, second)
    revoke_hash(session.home, shared)
    result = invoke(session, "verify", "--home", str(session.home), resolver=FixtureResolver({}))
    assert result.exit_code == 0, result.stderr
    assert session.sink.events == [
        (HIT_EVENT, {"kind": "skill_sha256", "value": shared, "subject_key": first.key}),
        (HIT_EVENT, {"kind": "skill_sha256", "value": shared, "subject_key": second.key}),
    ]


def test_a_policy_forbidden_entry_shows_revoked_and_emits_nothing(tmp_path: Path) -> None:
    from yakiire.supplychain.policy import Policy, dump_policy

    world = make_world(tmp_path)
    folder = world.session.home / "security"
    folder.mkdir()
    (folder / "policy.json").write_text(dump_policy(Policy(forbidden=("basic@local",))))
    result = verify(world, "--json")
    assert result.exit_code == 0, result.stderr
    assert (
        result.stdout
        == f'{{"ok":false,"entries":[{{"key":"{KEY}","status":"revoked"}}],"exit":0}}\n'
    )
    assert world.session.sink.events == []
    assert world.session.rows() == []


# --- the attribution rule -----------------------------------------------------------------------


def _hit(value: str, kind: "RevocationKind" = "skill_sha256") -> "RevocationHit":
    from yakiire.supplychain.views import RevocationHit

    return RevocationHit(kind, value, None, "local", None, None)


def test_attribution_prefers_the_call_of_the_entry_over_a_per_skill_call() -> None:
    from yakiire.supplychain.lock_verify_cmd import HitRecord, attribute_hit
    from yakiire.supplychain.verify import VerifyFinding

    entry = basic_entry(kind="plugin", name="p1", folder_hash="1" * 64, skills={"s": "2" * 64})
    finding = VerifyFinding(
        entry.key, "revoked", detail={"kind": "skill_sha256", "source": "local"}
    )
    per_skill = HitRecord("2" * 64, None, None, None, _hit("2" * 64))
    own = HitRecord("1" * 64, "p1", "plugin", "local", _hit("1" * 64))
    assert attribute_hit(entry, finding, [per_skill, own]).value == "1" * 64
    assert attribute_hit(entry, finding, [per_skill]).value == "2" * 64


@pytest.mark.parametrize("kind", ["name", "signer"])
def test_attribution_with_no_match_or_another_kind_is_an_internal_error(kind: str) -> None:
    from yakiire.supplychain.lock_errors import describe
    from yakiire.supplychain.lock_verify_cmd import (
        HitRecord,
        VerifyAttributionError,
        attribute_hit,
    )
    from yakiire.supplychain.verify import VerifyFinding

    entry = basic_entry()
    finding = VerifyFinding(entry.key, "revoked", detail={"kind": kind, "source": "local"})
    other = HitRecord(entry.folder_hash, "basic", "skill", "local", _hit("x"))
    for records in ([], [other]):
        with pytest.raises(VerifyAttributionError) as raised:
            attribute_hit(entry, finding, records)
        report = describe(raised.value)
        assert report.exit_code == 2
        assert "VerifyAttributionError" in report.message
        assert "no recorded" not in report.message


# --- the options --------------------------------------------------------------------------------


def _stale_entry() -> "LockEntry":
    entry = basic_entry()
    return dataclasses.replace(entry, scan=dataclasses.replace(entry.scan, ruleset_version="0.9.0"))


def test_scan_stale_is_shown_and_quick_drops_it(tmp_path: Path) -> None:
    world = make_world(tmp_path, scan=_stale_entry().scan)
    full = json.loads(verify(world, "--json").stdout)
    assert full["entries"] == [{"key": KEY, "status": "scan_stale"}]
    assert full["ok"] is False
    quick = verify(world, "--json", "--quick")
    assert quick.exit_code == 0, quick.stderr
    assert quick.stdout == f'{{"ok":true,"entries":[{{"key":"{KEY}","status":"ok"}}],"exit":0}}\n'


def test_quick_keeps_the_other_findings_of_the_entry(tmp_path: Path) -> None:
    world = make_world(tmp_path, scan=_stale_entry().scan)
    observed = tamper(world)
    result = verify(world, "--json", "--quick", "--frozen")
    assert result.exit_code == 1, result.stderr
    assert result.stdout == drift_json(
        KEY, "installed_modified", world.digest, observed, exit_code=1
    )


def test_offline_is_accepted_and_changes_nothing(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    plain = verify(world, "--json")
    offline = verify(world, "--json", "--offline")
    assert offline.exit_code == 0, offline.stderr
    assert offline.stdout == plain.stdout


def test_rescan_is_unavailable_and_changes_nothing(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    tamper(world)
    result = verify(world, "--rescan")
    assert result.exit_code == 2
    assert "reason: rescan_unavailable" in reason_lines(result)
    assert result.stdout == ""
    assert world.session.rows() == []
    assert world.session.names() == world.session.initial_names


def test_no_root_and_no_seam_is_resolver_unavailable_with_empty_stdout(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    result = invoke(world.session, "verify", "--home", str(world.session.home))
    assert result.exit_code == 2
    assert result.stdout == ""
    lines = reason_lines(result)
    assert "reason: resolver_unavailable" in lines
    assert lines[0].startswith("error: ") and "--root" in lines[0]
    assert world.session.names() == world.session.initial_names


def test_the_same_failure_with_json_prints_the_error_object(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    result = invoke(world.session, "verify", "--home", str(world.session.home), "--json")
    assert result.exit_code == 2
    document = json.loads(result.stdout)
    assert (document["ok"], document["reason"]) == (False, "resolver_unavailable")
    assert "reason: resolver_unavailable" in reason_lines(result)


def test_the_installer_seam_wins_over_root(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver

    world = make_world(tmp_path)
    result = verify(world, "--json", resolver=FixtureResolver({}))
    assert result.exit_code == 0, result.stderr
    assert json.loads(result.stdout)["entries"] == [{"key": KEY, "status": "missing"}]


@pytest.mark.parametrize("option", ["--yes", "--force", "--output", "--approve"])
def test_an_unknown_option_is_exit_two_and_writes_nothing(tmp_path: Path, option: str) -> None:
    world = make_world(tmp_path)
    tamper(world)
    result = verify(world, option)
    assert result.exit_code == 2
    assert NO_SUCH_OPTION in result.output
    assert world.session.names() == world.session.initial_names
    assert world.session.sink.events == []


def test_the_command_is_listed_with_its_summary(tmp_path: Path) -> None:
    from yakiire.supplychain import lock_help

    session = Session(tmp_path)
    result = invoke(session, "--help")
    assert result.exit_code == 0
    assert "verify" in result.output
    assert lock_help.VERIFY_SUMMARY.split(".")[0][:20] in " ".join(result.output.split())

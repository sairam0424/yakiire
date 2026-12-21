"""Wave 2 S12-C, unit U12: `lock diff KEY --against PATH|HEX` through the unregistered lock app.

Each test runs the command through `build_lock_app(deps)` with a real home, a real lock file, real
trees and, for the hash form, a real store filled by `record_scan`. The command reads only: every
test that must show it wrote nothing takes a snapshot of the home and the working folder (names and
bytes) before and after. No guard module and no source module is imported at the top: the code under
test is imported inside the functions.
"""

import dataclasses
import json
import os
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import pytest
from typer.testing import CliRunner, Result

from tests.supplychain.lock_support import basic_entry, make_tree
from tests.supplychain.lock_write_support import (
    FIXED_MS,
    NO_SUCH_OPTION,
    Session,
    reason_lines,
    write_lock,
)

if TYPE_CHECKING:
    import sqlite3

    from yakiire.supplychain.lockfile import LockEntry
    from yakiire.supplychain.resolver import LockResolver

KEY: Final = "skill:basic@local"
SKILL_MD: Final = "---\nname: basic\ndescription: basic\n---\nhello\n"
MARKER: Final = "FILE-CONTENT-MARKER-4f2a"
FILES: Final = {"SKILL.md": SKILL_MD, "n.txt": "n\n", "gone.txt": f"gone {MARKER}\n"}
OTHER: Final = {"SKILL.md": SKILL_MD, "n.txt": "changed\n", "new.txt": f"new {MARKER}\n"}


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


def make_world(tmp_path: Path) -> World:
    from yakiire.core.folderhash import folder_hash

    session = Session(tmp_path)
    root = session.cwd / "trees"
    skill = make_tree(root / "skills" / "basic", FILES)
    entry = basic_entry(folder_hash=folder_hash(skill))
    write_lock(session.lock_file, entry)
    session.initial_names = session.names()
    return World(session, root, skill, entry)


def invoke(session: Session, *argv: str, resolver: "LockResolver | None" = None) -> Result:
    from yakiire.core.clock import FixedClock
    from yakiire.supplychain.cli_lock import build_lock_app
    from yakiire.supplychain.lock_context import default_deps

    deps = dataclasses.replace(
        default_deps(),
        clock=FixedClock(FIXED_MS),
        environ=session.environ,
        terminal=session.terminal,
        sink=session.sink,
        cwd=session.cwd,
        resolver=resolver,
    )
    return CliRunner().invoke(build_lock_app(deps), list(argv))


def diff(world: World, against: str, *extra: str, resolver: "LockResolver | None" = None) -> Result:
    return invoke(
        world.session,
        "diff",
        KEY,
        "--against",
        against,
        "--root",
        str(world.root),
        "--home",
        str(world.session.home),
        *extra,
        resolver=resolver,
    )


def snapshot(*roots: Path) -> dict[str, bytes | None]:
    """Every name under the roots with its bytes (a folder is None, a link its target)."""
    seen: dict[str, bytes | None] = {}
    for root in roots:
        seen[str(root)] = None
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                seen[str(path)] = os.readlink(path).encode("utf-8")
            else:
                seen[str(path)] = None if path.is_dir() else path.read_bytes()
    return seen


def expected_text(
    world: World, against: str, *, same: bool, names: Sequence[str] = (), counts: str
) -> str:
    lines = [
        f"key: {KEY}",
        f"locked: sha256:{world.digest}",
        f"against: {against}",
        f"result: {'same' if same else 'different'}",
        *names,
        counts,
    ]
    return "\n".join(lines) + "\n"


def record_tree(tmp_path: Path, tree: Path) -> str:
    """What `scan --record` stores for `tree`: its artifact and file rows. Returns its hash."""
    from tests.supplychain.store_support import make_result, open_home, record
    from yakiire.core.folderhash import tree_manifest

    manifest = tree_manifest(tree)
    conn = open_home(tmp_path)
    try:
        record(
            conn,
            [make_result(name=f"tree-{tree.name}", folder_hash=manifest.folder_hash)],
            manifests={manifest.folder_hash: manifest},
        )
    finally:
        conn.close()
    return manifest.folder_hash


def seeded_world(tmp_path: Path) -> tuple[World, str]:
    """A world whose store holds the locked tree and another tree; returns the other's hash."""
    world = make_world(tmp_path)
    other = make_tree(world.session.cwd / "other", OTHER)
    record_tree(tmp_path, world.skill)
    other_hash = record_tree(tmp_path, other)
    world.session.initial_names = world.session.names()
    return world, other_hash


def assert_wrote_nothing(world: World, before: dict[str, bytes | None]) -> None:
    assert snapshot(world.session.home, world.session.cwd) == before
    assert world.session.sink.events == []
    assert world.session.rows() == []


# --- the folder form ----------------------------------------------------------------------------


def test_identical_folders_are_the_same(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    before = snapshot(world.session.home, world.session.cwd)
    result = diff(world, "other")
    assert result.exit_code == 0, result.stderr
    assert result.stdout == expected_text(
        world, "folder other", same=True, counts="added 0, removed 0, changed 0"
    )
    assert result.stderr == ""
    assert_wrote_nothing(world, before)


def test_one_added_one_removed_one_changed_is_exit_one_with_golden_lines(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", OTHER)
    before = snapshot(world.session.home, world.session.cwd)
    result = diff(world, "other")
    assert result.exit_code == 1, result.stderr
    assert result.stdout == expected_text(
        world,
        "folder other",
        same=False,
        names=["+ new.txt", "- gone.txt", "~ n.txt"],
        counts="added 1, removed 1, changed 1",
    )
    assert result.stderr == ""
    assert_wrote_nothing(world, before)


def test_json_is_one_compact_line_with_golden_keys(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", OTHER)
    result = diff(world, "other", "--json")
    expected = {
        "ok": False,
        "key": KEY,
        "form": "folder",
        "locked": f"sha256:{world.digest}",
        "against": "other",
        "same": False,
        "added": ["new.txt"],
        "removed": ["gone.txt"],
        "changed": ["n.txt"],
        "counts": {"added": 1, "removed": 1, "changed": 1},
        "truncated": False,
    }
    assert result.exit_code == 1
    assert result.stdout == json.dumps(expected, separators=(",", ":")) + "\n"


def test_same_folders_json_is_ok_true(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    result = diff(world, "other", "--json")
    parsed = json.loads(result.stdout)
    assert result.exit_code == 0
    assert parsed["ok"] is True
    assert parsed["same"] is True
    assert (parsed["added"], parsed["removed"], parsed["changed"]) == ([], [], [])


@pytest.mark.parametrize(
    ("files", "line"),
    [
        ({**FILES, "extra.txt": "x\n"}, "+ extra.txt"),
        ({"SKILL.md": SKILL_MD, "n.txt": "n\n"}, "- gone.txt"),
        ({**FILES, "n.txt": "other\n"}, "~ n.txt"),
    ],
)
def test_each_kind_of_difference_alone_is_exit_one(
    tmp_path: Path, files: dict[str, str], line: str
) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", files)
    result = diff(world, "other")
    assert result.exit_code == 1
    assert line in result.stdout.splitlines()
    assert "result: different" in result.stdout.splitlines()


def test_an_executable_bit_alone_is_a_change(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    other = make_tree(world.session.cwd / "other", FILES)
    (other / "n.txt").chmod(0o755)
    result = diff(world, "other")
    assert result.exit_code == 1
    assert "~ n.txt" in result.stdout.splitlines()


def test_file_contents_are_never_printed(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", OTHER)
    for extra in ((), ("--json",)):
        result = diff(world, "other", *extra)
        assert MARKER not in result.stdout + result.stderr
        assert "changed\n" not in result.stdout + result.stderr


def test_hostile_file_names_are_printed_escaped(tmp_path: Path) -> None:
    from yakiire.core.terminal import printable

    world = make_world(tmp_path)
    hostile = ("evil\x1b[31mred.txt", "line\nbreak.txt")
    make_tree(world.session.cwd / "other", {**FILES, **{name: "x\n" for name in hostile}})
    result = diff(world, "other")
    assert result.exit_code == 1
    assert "\x1b" not in result.stdout
    lines = result.stdout.splitlines()
    for name in hostile:
        assert f"+ {printable(name)}" in lines
    assert lines[-1] == "added 2, removed 0, changed 0"
    parsed = json.loads(diff(world, "other", "--json").stdout)
    assert sorted(parsed["added"]) == sorted(printable(name) for name in hostile)


def test_at_most_200_names_are_shown_then_a_count_line(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    extra = {f"f{index:03d}.txt": "x\n" for index in range(205)}
    make_tree(world.session.cwd / "other", {**FILES, **extra})
    result = diff(world, "other")
    lines = result.stdout.splitlines()
    shown = [each for each in lines if each.startswith("+ ")]
    assert result.exit_code == 1
    assert len(shown) == 200
    assert shown[0] == "+ f000.txt"
    assert shown[-1] == "+ f199.txt"
    assert lines[-2:] == ["... 5 more not shown", "added 205, removed 0, changed 0"]
    parsed = json.loads(diff(world, "other", "--json").stdout)
    assert len(parsed["added"]) == 200
    assert parsed["counts"]["added"] == 205
    assert parsed["truncated"] is True


def test_a_tree_that_is_not_the_locked_tree_gets_a_note(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    (world.skill / "n.txt").write_text("tampered\n", encoding="utf-8")
    result = diff(world, "other")
    assert result.exit_code == 1
    assert "~ n.txt" in result.stdout.splitlines()
    assert result.stderr.splitlines() == ["note: tree on disk is not the locked tree"]


def test_the_locked_tree_gets_no_note(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", OTHER)
    assert "note:" not in diff(world, "other").stderr


def test_the_installer_seam_is_used_before_root(tmp_path: Path) -> None:
    from yakiire.supplychain.resolver import FixtureResolver, ResolvedTree

    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    rows = ResolvedTree(world.skill, None, world.digest, world.digest)
    result = diff(world, "other", resolver=FixtureResolver({KEY: [rows]}))
    assert result.exit_code == 0, result.stderr
    moved = invoke(
        world.session,
        "diff",
        KEY,
        "--against",
        "other",
        "--root",
        "/no/such/root",
        "--home",
        str(world.session.home),
        resolver=FixtureResolver({KEY: [rows]}),
    )
    assert moved.exit_code == 0, moved.stderr


def test_a_relative_root_is_taken_from_the_current_folder(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    result = invoke(
        world.session,
        *("diff", KEY, "--against", "other", "--root", "trees", "--home", str(world.session.home)),
    )
    assert result.exit_code == 0, result.stderr


def test_the_project_scope_reads_the_project_lock(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    shutil.move(world.session.lock_file, world.session.cwd / "moved.lock")
    write_lock(world.session.cwd / ".yakiire" / "skills.lock", world.entry)
    make_tree(world.session.cwd / "other", FILES)
    assert diff(world, "other", "--scope", "project").exit_code == 0
    assert diff(world, "other").exit_code == 2


# --- refusals: nothing is written, the reason is in the closed table ---------------------------


def reason_of(result: Result) -> str:
    lines = [each for each in reason_lines(result) if each.startswith("reason: ")]
    assert len(lines) == 1, result.stderr
    return lines[0].removeprefix("reason: ")


def assert_refused(world: World, result: Result, reason: str) -> None:
    assert result.exit_code == 2, result.stdout + result.stderr
    assert reason_of(result) == reason
    assert world.session.sink.events == []
    assert world.session.rows() == []


def test_an_unknown_key_is_exit_two(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    before = snapshot(world.session.home, world.session.cwd)
    result = invoke(
        world.session,
        *("diff", "skill:nope@local", "--against", "other", "--home", str(world.session.home)),
    )
    assert_refused(world, result, "unknown_key")
    assert snapshot(world.session.home, world.session.cwd) == before


def test_a_failure_with_json_prints_the_error_object(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    result = invoke(
        world.session,
        *("diff", KEY, "--against", "nope", "--json", "--home", str(world.session.home)),
    )
    parsed = json.loads(result.stdout)
    assert result.exit_code == 2
    assert parsed["ok"] is False
    assert parsed["reason"] == "bad_usage"
    assert "reason: bad_usage" in reason_lines(result)


def test_a_bad_key_scope_or_missing_against_is_a_usage_error(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    home = str(world.session.home)
    make_tree(world.session.cwd / "other", FILES)
    bad_key = invoke(world.session, "diff", "no key", "--against", "other", "--home", home)
    assert_refused(world, bad_key, "bad_text")
    bad_scope = diff(world, "other", "--scope", "everywhere")
    assert_refused(world, bad_scope, "bad_usage")
    missing = invoke(world.session, "diff", KEY, "--home", home)
    assert_refused(world, missing, "bad_usage")


def test_an_option_that_does_not_exist_is_refused(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    for flag in ("--force", "--yes", "--output"):
        result = diff(world, "other", flag)
        assert result.exit_code == 2
        assert NO_SUCH_OPTION in result.output


def test_no_root_and_no_seam_is_resolver_unavailable(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    result = invoke(
        world.session,
        *("diff", KEY, "--against", "other", "--home", str(world.session.home)),
    )
    assert_refused(world, result, "resolver_unavailable")


def test_an_entry_folder_that_is_missing_or_a_link_is_resolver_unavailable(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    real = world.skill.rename(world.root / "skills" / "real")
    os.symlink(real, world.skill)
    assert_refused(world, diff(world, "other"), "resolver_unavailable")
    world.skill.unlink()
    shutil.rmtree(real)
    assert_refused(world, diff(world, "other"), "resolver_unavailable")


@pytest.mark.parametrize(
    ("against", "reason"),
    [
        ("..", "source_path_unsupported"),
        ("../elsewhere", "source_path_unsupported"),
        (".", "source_path_unsupported"),
        ("link", "source_path_unsupported"),
        ("missing", "bad_usage"),
        ("a-file.txt", "bad_usage"),
    ],
)
def test_the_folder_is_held_to_the_rules_of_lock_add(
    tmp_path: Path, against: str, reason: str
) -> None:
    world = make_world(tmp_path)
    other = make_tree(world.session.cwd / "other", FILES)
    os.symlink(other, world.session.cwd / "link")
    (world.session.cwd / "a-file.txt").write_text("x\n", encoding="utf-8")
    assert_refused(world, diff(world, against), reason)


def test_a_folder_outside_the_current_folder_is_refused(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    outside = make_tree(tmp_path / "outside", FILES)
    assert_refused(world, diff(world, str(outside)), "source_path_unsupported")


@pytest.mark.parametrize("side", ["entry", "against"])
def test_a_tree_that_cannot_be_hashed_is_a_typed_refusal(tmp_path: Path, side: str) -> None:
    from yakiire.core.folderhash import MAX_FILE_BYTES

    world = make_world(tmp_path)
    other = make_tree(world.session.cwd / "other", FILES)
    victim = world.skill if side == "entry" else other
    with (victim / "huge.bin").open("wb") as handle:
        handle.truncate(MAX_FILE_BYTES + 1)
    result = diff(world, "other")
    assert_refused(world, result, "resolver_unavailable" if side == "entry" else "bad_usage")
    assert "cannot be hashed" in result.stderr
    assert "huge.bin" not in result.stderr


def test_a_missing_home_is_an_empty_store_and_creates_nothing(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    ghost = tmp_path / "ghost-home"
    result = invoke(
        world.session,
        *("diff", KEY, "--against", "other", "--home", str(ghost)),
    )
    assert result.exit_code == 2
    assert reason_of(result) == "unknown_key"
    assert not ghost.exists()


def test_an_unsafe_home_is_refused_with_its_detail(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    make_tree(world.session.cwd / "other", FILES)
    world.session.home.chmod(0o777)
    result = diff(world, "other")
    assert result.exit_code == 2
    assert reason_of(result) == "unsafe_home"
    assert any(each.startswith("detail: home_") for each in reason_lines(result))


# --- the hash form ------------------------------------------------------------------------------


def test_a_recorded_hash_gives_the_golden_lines(tmp_path: Path) -> None:
    world, other_hash = seeded_world(tmp_path)
    before = snapshot(world.session.home, world.session.cwd)
    result = diff(world, other_hash)
    assert result.exit_code == 1, result.stderr
    assert result.stdout == expected_text(
        world,
        f"hash sha256:{other_hash}",
        same=False,
        names=["+ new.txt", "- gone.txt", "~ n.txt"],
        counts="added 1, removed 1, changed 1",
    )
    assert result.stderr == ""
    assert_wrote_nothing(world, before)


def test_the_hash_form_json_golden(tmp_path: Path) -> None:
    world, other_hash = seeded_world(tmp_path)
    result = diff(world, other_hash, "--json")
    expected = {
        "ok": False,
        "key": KEY,
        "form": "hash",
        "locked": f"sha256:{world.digest}",
        "against": f"sha256:{other_hash}",
        "same": False,
        "added": ["new.txt"],
        "removed": ["gone.txt"],
        "changed": ["n.txt"],
        "counts": {"added": 1, "removed": 1, "changed": 1},
        "truncated": False,
    }
    assert result.exit_code == 1
    assert result.stdout == json.dumps(expected, separators=(",", ":")) + "\n"


def test_the_scheme_and_upper_case_are_accepted(tmp_path: Path) -> None:
    world, other_hash = seeded_world(tmp_path)
    for spelled in (f"sha256:{other_hash}", other_hash.upper()):
        result = diff(world, spelled)
        assert result.exit_code == 1, result.stderr
        assert f"against: hash sha256:{other_hash}" in result.stdout.splitlines()


def test_the_locked_hash_against_itself_is_the_same(tmp_path: Path) -> None:
    world, _ = seeded_world(tmp_path)
    result = diff(world, world.digest)
    assert result.exit_code == 0, result.stderr
    assert "result: same" in result.stdout.splitlines()


def test_the_hash_form_never_prints_file_contents(tmp_path: Path) -> None:
    world, other_hash = seeded_world(tmp_path)
    for extra in ((), ("--json",)):
        result = diff(world, other_hash, *extra)
        assert MARKER not in result.stdout + result.stderr


def test_the_query_leaves_the_database_bytes_as_they_were(tmp_path: Path) -> None:
    from tests.supplychain.store_support import db_file, stored_bytes

    world, other_hash = seeded_world(tmp_path)
    database = db_file(tmp_path)
    before_bytes = stored_bytes(database)
    before = snapshot(world.session.home, world.session.cwd)
    assert diff(world, other_hash).exit_code == 1
    assert stored_bytes(database) == before_bytes
    assert_wrote_nothing(world, before)


def test_a_missing_store_is_diff_hex_unavailable_and_creates_nothing(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    before = snapshot(world.session.home, world.session.cwd)
    result = diff(world, "ab" * 32)
    assert_refused(world, result, "diff_hex_unavailable")
    assert "scan --record" in result.stderr
    assert snapshot(world.session.home, world.session.cwd) == before
    assert not (world.session.home / "yakiire.db").exists()


def test_a_hash_that_was_never_recorded_is_diff_hex_unavailable(tmp_path: Path) -> None:
    world, _ = seeded_world(tmp_path)
    result = diff(world, "cd" * 32)
    assert_refused(world, result, "diff_hex_unavailable")
    assert "--against" in result.stderr
    assert "scan --record" in result.stderr


def test_a_locked_hash_that_was_never_recorded_is_diff_hex_unavailable(tmp_path: Path) -> None:
    world = make_world(tmp_path)
    other = make_tree(world.session.cwd / "other", OTHER)
    other_hash = record_tree(tmp_path, other)
    world.session.initial_names = world.session.names()
    result = diff(world, other_hash)
    assert_refused(world, result, "diff_hex_unavailable")
    assert "locked hash" in result.stderr


@pytest.mark.parametrize(
    "hostile",
    [
        "a" * 63 + "'",
        "a" * 64 + "' OR '1'='1",
        "a" * 64 + "; DROP TABLE sec_artifact_file",
        "x' OR 1=1 --",
        "sha256:" + "g" * 64,
    ],
)
def test_a_value_that_is_not_64_hex_never_reaches_sql(tmp_path: Path, hostile: str) -> None:
    from tests.supplychain.store_support import db_file, stored_bytes

    world, _ = seeded_world(tmp_path)
    before_bytes = stored_bytes(db_file(tmp_path))
    result = diff(world, hostile)
    assert_refused(world, result, "bad_usage")
    assert stored_bytes(db_file(tmp_path)) == before_bytes


def test_the_select_is_one_fixed_statement_with_the_hash_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain import dbguard

    world, other_hash = seeded_world(tmp_path)
    real = dbguard.read_rows
    calls: list[tuple[str, tuple[object, ...]]] = []

    def watching(
        conn: "sqlite3.Connection", where: str, sql: str, params: Sequence[object] = ()
    ) -> list[Any]:
        calls.append((sql, tuple(params)))
        return real(conn, where, sql, params)

    monkeypatch.setattr(dbguard, "read_rows", watching)
    assert diff(world, other_hash).exit_code == 1
    assert [params for _, params in calls] == [(world.digest,), (other_hash,)]
    statements = {sql for sql, _ in calls}
    assert len(statements) == 1
    (statement,) = statements
    assert statement.lstrip().upper().startswith("SELECT")
    assert statement.count("?") == 1
    assert world.digest not in statement
    assert other_hash not in statement


def test_the_store_is_opened_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from yakiire.supplychain import baseline_event

    world, other_hash = seeded_world(tmp_path)
    real = baseline_event.ledger_for
    writes: list[bool] = []

    def watching(home: Path, clock: Any, ids: Any, *, write: bool) -> Any:
        writes.append(write)
        return real(home, clock, ids, write=write)

    monkeypatch.setattr(baseline_event, "ledger_for", watching)
    assert diff(world, other_hash).exit_code == 1
    assert writes == [False]

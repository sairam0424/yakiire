"""W5-U1a: R-1 proved against the real `core.proc`, and two slow pins of the ledger (D-9, R-8).

R-1: the exclude block asks git three things (`rev-parse --show-toplevel`, `rev-parse --git-dir`
and `--git-dir=<d> rev-parse --show-toplevel`). Every other test of the block hands it a fake
runner, so a form outside `ARGUMENT_RULES` would pass there and end in `E_AGENT_CMD_FAILED` (a
`ProcRefused` wrapped by the block) in real use. These tests call the public entry with its
default runner, `proc.run`, on throwaway repositories created through `proc.run` as well.

D-9 (slow): a chain of 10,000 events is seeded in bulk, then one append, one `approvals_for` and
one `verify_chain` are timed against the documented limits. The measured numbers are printed.

R-8 (slow): while four processes append, a reader that verifies and asks for approvals must never
see `mirror_truncated` or a `LedgerTampered`: the mirror is read before the rows (rows only lead
it), which is what these loops pin.
"""

import inspect
import os
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.supplychain.ledger_support import (
    BASIC,
    COLUMNS,
    GENESIS,
    SUBJECT,
    Store,
    expected_line,
    make_store,
    mirror_lines,
    open_ledger,
    sealed,
    stored_rows,
    ulid_of_value,
)
from yakiire.core import proc
from yakiire.core.db import open_db
from yakiire.install.errors import InstallError
from yakiire.install.skillstore.exclude_block import (
    BEGIN_MARKER,
    END_MARKER,
    ExcludeResult,
    block_entries,
    write_exclude_block,
)
from yakiire.supplychain.errors import LedgerTampered
from yakiire.supplychain.ledger import MIRROR_TRUNCATED

NAMES: Final = ("slugify", "other")
GIT_TIMEOUT_S: Final = 60.0
GIT_MAX_OUTPUT: Final = 1 << 20
AGENT_CMD_FAILED: Final = "E_AGENT_CMD_FAILED"

EVENT_COUNT: Final = 10_000
APPROVE_EVERY: Final = 1_000
APPROVE_AT: Final = 500
SEED_ID_BASE: Final = 1_795_000_000_000 << 80
APPEND_LIMIT_SECONDS: Final = 2.0
APPROVALS_LIMIT_SECONDS: Final = 5.0
VERIFY_LIMIT_SECONDS: Final = 5.0

PROCESSES: Final = ("a", "b", "c", "d")
EVENTS_EACH: Final = 50
CHILD_DEADLINE_SECONDS: Final = 300.0
CHILD: Final = """
import sys
from pathlib import Path

from yakiire.core.clock import SystemClock
from yakiire.core.db import open_db
from yakiire.core.ids import UlidGenerator
from yakiire.supplychain.ledger import Ledger

db, mirror, tag, count = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
ledger = Ledger(open_db(db), Path(mirror), SystemClock(), UlidGenerator())
for index in range(count):
    ledger.append(
        "scan", f"skill:{tag}-{index}@local", folder_hash=None, tier=None, actor=tag,
        detail={"i": index},
    )
"""


# --- R-1: the block through the real proc.run -----------------------------------------------------


def git_env(home: Path) -> dict[str, str]:
    env = proc.pick_env(("PATH",))
    env.update(
        {
            "HOME": str(home),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


def run_git(cwd: Path, home: Path, *args: str) -> proc.RunResult:
    return proc.run(
        ["git", *args],
        cwd=cwd,
        env=git_env(home),
        timeout_s=GIT_TIMEOUT_S,
        max_output_bytes=GIT_MAX_OUTPUT,
    )


def init_repo(path: Path, home: Path) -> Path:
    result = run_git(path.parent, home, "init", "--quiet", "--", str(path))
    assert result.returncode == 0, result.stderr
    return path.resolve()


def new_home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    return home.resolve()


def assert_block(result: ExcludeResult, prefix: str) -> None:
    entries = block_entries(NAMES, prefix=prefix)
    assert result.action == "written"
    assert result.entries == entries
    assert result.path is not None
    lines = result.path.read_text().splitlines()
    assert lines[lines.index(BEGIN_MARKER) + 1 : lines.index(END_MARKER)] == list(entries)


def refusal_of(info: pytest.ExceptionInfo[InstallError]) -> tuple[str, object]:
    return info.value.code, info.value.details.get("reason")


def move_git_dir(repo: Path, target: Path) -> Path:
    """Turn `repo/.git` into a gitfile that points at `target`, the folder it was moved to."""
    os.rename(repo / ".git", target)
    (repo / ".git").write_text(f"gitdir: {target}\n")
    return target.resolve()


@pytest.mark.git
def test_the_default_runner_is_the_real_proc_run() -> None:
    assert inspect.signature(write_exclude_block).parameters["run"].default is proc.run


@pytest.mark.git
def test_the_block_is_written_for_a_repository_root_through_the_real_proc(
    tmp_path: Path,
) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    result = write_exclude_block(repo, NAMES, home=home)
    assert result.path == repo / ".git" / "info" / "exclude"
    assert_block(result, "")


@pytest.mark.git
def test_the_block_is_written_for_a_sub_folder_scope_root_through_the_real_proc(
    tmp_path: Path,
) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    scope = repo / "packages" / "app"
    scope.mkdir(parents=True)
    result = write_exclude_block(scope, NAMES, home=home)
    assert result.path == repo / ".git" / "info" / "exclude"
    assert_block(result, "packages/app")


@pytest.mark.git
def test_a_folder_outside_any_repository_is_skipped_through_the_real_proc(
    tmp_path: Path,
) -> None:
    home = new_home(tmp_path)
    plain = tmp_path / "plain"
    plain.mkdir()
    result = write_exclude_block(plain.resolve(), NAMES, home=home)
    assert (result.action, result.path, result.entries) == ("skipped", None, ())


@pytest.mark.git
def test_a_moved_git_dir_with_a_core_worktree_takes_the_git_dir_branch_without_a_proc_error(
    tmp_path: Path,
) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    moved = move_git_dir(repo, tmp_path / "moved-git-dir")
    with (moved / "config").open("a", encoding="utf-8") as config:
        config.write(f"[core]\n\tworktree = {repo}\n")
    result = write_exclude_block(repo, NAMES, home=home)
    assert result.path == moved / "info" / "exclude"
    assert_block(result, "")


@pytest.mark.git
def test_a_moved_git_dir_without_a_core_worktree_is_refused_as_foreign_never_as_a_failed_command(
    tmp_path: Path,
) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    moved = move_git_dir(repo, tmp_path / "moved-git-dir")
    with pytest.raises(InstallError) as info:
        write_exclude_block(repo, NAMES, home=home)
    assert info.value.code != AGENT_CMD_FAILED
    assert refusal_of(info) == ("E_PATH_ESCAPE", "foreign_git_dir")
    assert BEGIN_MARKER not in (moved / "info" / "exclude").read_text()


@pytest.mark.git
def test_the_three_forms_the_block_uses_are_accepted_by_the_real_proc(tmp_path: Path) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    toplevel = run_git(repo, home, "rev-parse", "--show-toplevel")
    git_dir = run_git(repo, home, "rev-parse", "--git-dir")
    git_dir_form = f"--git-dir={repo / '.git'}"
    from_git_dir = run_git(repo / ".git", home, git_dir_form, "rev-parse", "--show-toplevel")
    assert toplevel.returncode == 0
    assert os.path.realpath(toplevel.stdout.decode().strip()) == str(repo)
    assert (git_dir.returncode, git_dir.stdout.decode().strip()) == (0, ".git")
    assert isinstance(from_git_dir.returncode, int)


@pytest.mark.git
@pytest.mark.parametrize(
    "argv",
    [
        ["git", "rev-parse", "--git-common-dir"],
        ["git", "config", "--file", "x", "core.worktree"],
    ],
    ids=["git-common-dir", "config-file-core-worktree"],
)
def test_the_git_forms_the_old_code_used_stay_refused_by_the_real_proc(
    tmp_path: Path, argv: list[str]
) -> None:
    home = new_home(tmp_path)
    repo = init_repo(tmp_path / "repo", home)
    with pytest.raises(proc.ProcRefused):
        proc.run(
            argv,
            cwd=repo,
            env=git_env(home),
            timeout_s=GIT_TIMEOUT_S,
            max_output_bytes=GIT_MAX_OUTPUT,
        )


# --- D-9 (slow): the cost of a 10,000-event chain -------------------------------------------------


def timed[T](action: Callable[[], T]) -> tuple[float, T]:
    started = time.perf_counter()
    value = action()
    return time.perf_counter() - started, value


@dataclass(frozen=True)
class Seeded:
    store: Store
    approve_count: int
    head_hash: str


def seed_chain(tmp_path: Path) -> Seeded:
    """10,000 chained events inserted in bulk with their mirror; every 1,000th is an approve."""
    store = make_store(tmp_path)
    previous = GENESIS
    rows = []
    for index in range(EVENT_COUNT):
        is_approve = index % APPROVE_EVERY == APPROVE_AT
        row = sealed(
            {
                "id": ulid_of_value(SEED_ID_BASE + index),
                "ts": "2026-11-26T10:00:00Z",
                "event": "approve" if is_approve else "scan",
                "subject_key": f"skill:s{index}@local",
                "folder_hash": BASIC,
                "tier": "external",
                "actor": "local",
                "detail_json": f'{{"n":{index}}}',
                "prev_hash": previous,
            }
        )
        rows.append(row)
        previous = row["hash"]
    store.conn.executemany(
        f"INSERT INTO sec_ledger ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})",
        [tuple(row[column] for column in COLUMNS) for row in rows],
    )
    store.conn.commit()
    store.mirror.parent.mkdir(parents=True, exist_ok=True)
    store.mirror.write_bytes(b"".join(expected_line(row) + b"\n" for row in rows))
    os.chmod(store.mirror, 0o600)
    approves = sum(1 for row in rows if row["event"] == "approve")
    return Seeded(store, approves, previous)


@pytest.mark.slow
def test_d9_append_approvals_for_and_verify_chain_stay_within_their_limits_on_ten_thousand_events(
    tmp_path: Path,
) -> None:
    seeded = seed_chain(tmp_path)
    ledger = open_ledger(seeded.store)
    append_s, appended = timed(
        lambda: ledger.append(
            "scan", SUBJECT, folder_hash=BASIC, tier="external", actor="local", detail={"n": -1}
        )
    )
    approvals_s, approvals = timed(lambda: ledger.approvals_for(BASIC, "external"))
    verify_s, report = timed(ledger.verify_chain)
    print(
        f"D-9 measured over {EVENT_COUNT} events: append={append_s:.3f}s "
        f"approvals_for={approvals_s:.3f}s verify_chain={verify_s:.3f}s"
    )
    assert appended.prev_hash == seeded.head_hash
    assert len(approvals) == seeded.approve_count
    assert report.ok
    assert (report.rows, report.warnings) == (EVENT_COUNT + 1, ())
    assert append_s < APPEND_LIMIT_SECONDS
    assert approvals_s < APPROVALS_LIMIT_SECONDS
    assert verify_s < VERIFY_LIMIT_SECONDS


# --- R-8 (slow): the mirror is read before the rows, so a concurrent verifier never sees a cut ----


def start_children(store: Store) -> list[subprocess.Popen[str]]:
    return [
        subprocess.Popen(
            [sys.executable, "-c", CHILD, str(store.db_path), str(store.mirror), tag, "50"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for tag in PROCESSES
    ]


@pytest.mark.slow
def test_r8_a_verifier_beside_four_appending_processes_never_sees_a_truncated_mirror(
    tmp_path: Path,
) -> None:
    store = make_store(tmp_path)
    seed = open_ledger(store).append(
        "approve", SUBJECT, folder_hash=BASIC, tier="external", actor="local", detail={"n": 0}
    )
    reader = open_ledger(store, conn=open_db(store.db_path))
    children = start_children(store)
    reports = []
    raised: list[str] = []
    approvals_seen = []
    deadline = time.monotonic() + CHILD_DEADLINE_SECONDS
    while True:
        reports.append(reader.verify_chain())
        try:
            approvals_seen.append(reader.approvals_for(BASIC, "external"))
        except LedgerTampered as exc:
            raised.append(str(exc))
        if all(child.poll() is not None for child in children):
            break
        if time.monotonic() > deadline:
            for child in children:
                child.kill()
            pytest.fail("the appending children did not finish in time")
    outputs = [child.communicate(timeout=CHILD_DEADLINE_SECONDS) for child in children]
    assert [child.returncode for child in children] == [0, 0, 0, 0], outputs
    print(f"R-8 pin: {len(reports)} verify_chain and {len(approvals_seen)} approvals_for reads")
    assert raised == []
    assert [report.reason for report in reports if report.reason == MIRROR_TRUNCATED] == []
    assert [report.reason for report in reports if report.tampered] == []
    assert all(approvals == (seed,) for approvals in approvals_seen)
    final = open_ledger(store).verify_chain()
    total = 1 + len(PROCESSES) * EVENTS_EACH
    assert final.ok
    assert (final.rows, final.warnings) == (total, ())
    assert len(stored_rows(store.conn)) == total
    assert len(mirror_lines(store.mirror)) == total

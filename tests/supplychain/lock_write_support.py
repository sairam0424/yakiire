"""Shared harness of the tests of `lock approve` and `lock remove` (wave 2, S12-C, unit U7).

`Session` is one home, one scripted terminal and one recording sink behind one way to run a
command of the unregistered app of `build_lock_app(deps)`; the helpers read the ledger back
read-only and describe the refusals every write command of the wave shares. No guard module and no
source module is imported at the top: the code under test is imported inside the functions.
"""

import dataclasses
import json
import shutil
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from typer.testing import CliRunner, Result

from tests.supplychain.ledger_support import edit_column, stored_rows
from tests.supplychain.lock_cli_support import (
    Answer,
    FakeTerminal,
    RecordingSink,
    challenge_from_writes,
    make_home,
)
from tests.supplychain.lock_support import BASIC_KEY, basic_entry, lock_of

if TYPE_CHECKING:
    from yakiire.supplychain.lockfile import LockEntry

FIXTURES: Final = Path(__file__).resolve().parents[1] / "fixtures" / "security"
FIXED_MS: Final = 1_800_000_000_000
NO_SUCH_OPTION: Final = "No such option"


# A help page read by a test must not depend on the machine: CI forces colour, and Rich then splits
# an option such as --hash between escape codes. Unset the variables that force it, ask for none.
PLAIN_HELP_ENV: Final[dict[str, str | None]] = {
    "COLUMNS": "200",
    "NO_COLOR": "1",
    "TERM": "dumb",
    "CI": None,
    "GITHUB_ACTIONS": None,
    "FORCE_COLOR": None,
    "PY_COLORS": None,
    "TERMINAL_WIDTH": None,
}


class Session:
    """One home, one scripted terminal and one recording sink, behind one way to run a command."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        entries: "Sequence[LockEntry]" = (),
        stdin_tty: bool = True,
        stdout_tty: bool = True,
        answers: Sequence[Answer] | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self.home = make_home(tmp_path)
        self.cwd = tmp_path / "cwd"
        self.cwd.mkdir()
        self.terminal = FakeTerminal(
            stdin_tty=stdin_tty,
            stdout_tty=stdout_tty,
            answers=[challenge_from_writes] if answers is None else answers,
        )
        self.sink = RecordingSink()
        self.environ = {} if environ is None else environ
        if entries:
            write_lock(self.home / "skills.lock", *entries)
        self.initial_names = self.names()

    @property
    def lock_file(self) -> Path:
        return self.home / "skills.lock"

    def invoke(self, *args: str, env: Mapping[str, str | None] | None = None) -> Result:
        from yakiire.core.clock import FixedClock
        from yakiire.supplychain.cli_lock import build_lock_app
        from yakiire.supplychain.lock_context import default_deps

        deps = dataclasses.replace(
            default_deps(),
            clock=FixedClock(FIXED_MS),
            environ=self.environ,
            terminal=self.terminal,
            sink=self.sink,
            cwd=self.cwd,
        )
        return CliRunner().invoke(build_lock_app(deps), [*args, "--home", str(self.home)], env=env)

    def approve(self, *extra: str, key: str = BASIC_KEY, hash_hex: str | None = None) -> Result:
        digest = basic_entry().folder_hash if hash_hex is None else hash_hex
        return self.invoke("approve", key, "--hash", digest, *extra)

    def names(self) -> list[str]:
        return sorted(each.name for each in self.home.iterdir())

    def rows(self) -> list[dict[str, Any]]:
        return stored_rows_of(self.home)


def write_lock(path: Path, *entries: "LockEntry") -> None:
    from yakiire.supplychain.lockfile import write_lock as write

    path.parent.mkdir(parents=True, exist_ok=True)
    write(path, lock_of(*entries))


def stored_rows_of(home: Path) -> list[dict[str, Any]]:
    """The rows of the ledger of `home`, read-only; none when no store exists."""
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.baseline_event import ledger_for

    clock = SystemClock()
    handle = ledger_for(home, clock, UlidGenerator(clock), write=False)
    if handle is None:
        return []
    try:
        return stored_rows(handle.conn)
    finally:
        handle.close()


def detail_of(row: dict[str, Any]) -> dict[str, Any]:
    return dict(json.loads(str(row["detail_json"])))


def reason_lines(result: Result) -> list[str]:
    return result.stderr.splitlines()


def assert_refused_before_any_write(session: Session, result: Result, reason: str) -> None:
    assert result.exit_code == 2, result.stderr
    assert f"reason: {reason}" in reason_lines(result)
    assert session.rows() == []
    assert session.sink.events == []
    assert session.names() == session.initial_names


def seed_row(home: Path) -> None:
    """One row of another event, then a forged actor: the chain no longer verifies."""
    from yakiire.core.clock import SystemClock
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.baseline_event import ledger_for

    clock = SystemClock()
    handle = ledger_for(home, clock, UlidGenerator(clock), write=True)
    assert handle is not None
    try:
        row = handle.ledger.append(
            "scan", "skill:other@local", folder_hash=None, tier=None, actor="alice", detail={}
        )
        edit_column(handle.conn, row.id, "actor", "mallory")
    finally:
        handle.close()


def skill_entry(tmp_path: Path, tier: str) -> "tuple[Path, LockEntry]":
    from yakiire.core.folderhash import tree_manifest

    skill = tmp_path / "skills" / "f01-clean"
    shutil.copytree(FIXTURES / "f01-clean", skill)
    digest = tree_manifest(skill).folder_hash
    return skill, basic_entry(name="f01-clean", folder_hash=digest, approved_at_tier=tier)

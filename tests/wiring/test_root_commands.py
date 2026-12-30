"""The installer, sync and MCP commands of the root `yakiire` command, run over temp folders.

The process each command reads is made up: HOME and the working folder are temporary, no agent
folder variable is set, and the only agent programs on PATH are fakes that write down every
argument list they are given.
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest
from typer.testing import CliRunner, Result

from tests.wiring.test_apps import LOCAL, OPT_IN, _release, _write
from yakiire.cli import app
from yakiire.install.roots import AGENT_DIR_VARIABLES

PROGRAMS: Final = ("claude", "codex", "cursor-agent", "agent", "opencode", "gemini")
STATE: Final = ".yakiire"
DATABASE: Final = f"{STATE}/yakiire.db"
NOT_WIRED: Final = "not wired in this build"
# What a change to the installed items leaves in the state folder.
STATE_FILES: Final = (
    f"{STATE}/apply.lock",
    f"{STATE}/install.lock",
    f"{STATE}/lock.json",
    f"{STATE}/state/install-state.json",
    f"{STATE}/state/installed-skills.json",
    f"{STATE}/state/sync-status.json",
    DATABASE,
)


@dataclass(frozen=True)
class Process:
    home: Path
    log: Path

    def run(self, line: str) -> Result:
        return CliRunner().invoke(app, line.split())

    def files(self) -> list[str]:
        """Every file and link below the home, sorted."""
        return sorted(
            str(path.relative_to(self.home))
            for path in self.home.rglob("*")
            if path.is_symlink() or not path.is_dir()
        )

    def entries(self) -> list[str]:
        """Every path below the home, folders included, sorted."""
        return sorted(str(path.relative_to(self.home)) for path in self.home.rglob("*"))

    def asked(self) -> list[str]:
        """Every argument list an agent program was given, as `name arguments`."""
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []


@pytest.fixture
def process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Process:
    base = tmp_path.resolve()
    home, tools, log = base / "home", base / "bin", base / "asked.txt"
    for folder in (home, tools):
        folder.mkdir()
    for name in PROGRAMS:
        program = tools / name
        program.write_text(
            f'#!/bin/sh\necho "{name} $*" >> "{log}"\necho "2.1.0"\n', encoding="utf-8"
        )
        program.chmod(0o755)
    for name in ("YAKIIRE_HOME", "YAKIIRE_GROUP", "YAKIIRE_PERSONAS", *AGENT_DIR_VARIABLES):
        monkeypatch.delenv(name, raising=False)
    for name in [name for name in os.environ if name.startswith("OTEL_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", f"{tools}:/usr/bin:/bin")
    monkeypatch.chdir(home)
    return Process(home, log)


@pytest.fixture
def synced(process: Process) -> Process:
    """The owner's settings and a synced copy of a marketplace with the skill `greet`."""
    state = process.home / STATE
    _write(state / "local.yaml", LOCAL)
    _write(state / "security" / "policy.json", json.dumps(OPT_IN))
    for folder in (state, state / "security"):
        folder.chmod(0o700)
    _release(state)
    return process


@pytest.fixture
def connections(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[sqlite3.Connection]]:
    """Every database connection opened while the test runs, held so that none is collected."""
    opened: list[sqlite3.Connection] = []
    connect = sqlite3.connect

    def recording(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        conn: sqlite3.Connection = connect(*args, **kwargs)
        opened.append(conn)
        return conn

    monkeypatch.setattr(sqlite3, "connect", recording)
    yield opened


def _is_closed(conn: sqlite3.Connection) -> bool:
    try:
        conn.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


# --- help -----------------------------------------------------------------------------------------

HELP_LINES: Final = (
    "install",
    "plugin list",
    "skill add",
    "agent run",
    "config show",
    "persona set",
    "sync",
    "sync status",
    "mcp list",
)


@pytest.mark.parametrize("flag", ["--help", "-h"])
@pytest.mark.parametrize("line", HELP_LINES)
def test_help_does_not_depend_on_the_process(
    process: Process, monkeypatch: pytest.MonkeyPatch, line: str, flag: str
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", "relative")

    run = process.run(f"{line} {flag}")

    assert run.exit_code == 0, run.output
    assert "Usage:" in run.output
    assert process.entries() == []
    assert process.asked() == []


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_a_help_flag_after_two_dashes_belongs_to_the_agent(process: Process, flag: str) -> None:
    run = process.run(f"agent run claude --no-exec -- {flag}")

    assert run.exit_code == 2, run.output
    assert "there is no marketplace copy" in run.output
    assert NOT_WIRED not in run.output
    assert "Usage:" not in run.output


# A command line with a help flag where an option expects its value, and why it is refused.
FLAG_AS_VALUE: Final = (
    ("install --agent", "the agent is not one of"),
    ("skill add x --agent", "the agent is not one of"),
    ("plugin list --home", "cannot be the value of an option"),
    ("sync --home", "must be an absolute path"),
)


@pytest.mark.parametrize("flag", ["--help", "-h"])
@pytest.mark.parametrize(("line", "reason"), FLAG_AS_VALUE)
def test_a_help_flag_taken_as_a_value_stops_the_command(
    process: Process, line: str, reason: str, flag: str
) -> None:
    run = process.run(f"{line} {flag}")

    assert run.exit_code == 2, run.output
    assert reason in run.output
    assert NOT_WIRED not in run.output
    assert process.entries() == []
    assert process.asked() == []


# --- what each command writes ---------------------------------------------------------------------

# Exit status of each command that only reads, in an empty home.
READING: Final = (
    ("plugin list", 0),
    ("skill list", 0),
    ("agent list", 0),
    ("agent detect", 0),
    ("config show", 0),
    ("config path", 0),
    ("persona list", 0),
    ("sync status", 0),
    ("mcp list", 2),
)
REFUSED: Final = (
    ("install", "E_MARKETPLACE_INVALID"),
    ("install --dry-run", "E_MARKETPLACE_INVALID"),
    ("plugin add x", "E_MARKETPLACE_INVALID"),
    ("plugin info x", "E_MARKETPLACE_INVALID"),
    ("skill add x", "E_MARKETPLACE_INVALID"),
    ("agent run claude --no-exec", "E_MARKETPLACE_INVALID"),
    ("plugin remove x", "E_UNKNOWN_PLUGIN"),
    ("skill remove x", "E_UNKNOWN_SKILL"),
    ("persona set x", "E_UNKNOWN_PERSONA"),
)


@pytest.mark.parametrize(("line", "status"), READING)
def test_a_command_that_only_reads_writes_nothing(process: Process, line: str, status: int) -> None:
    run = process.run(line)

    assert run.exit_code == status, run.output
    assert NOT_WIRED not in run.output
    assert process.entries() == []


@pytest.mark.parametrize(("line", "code"), REFUSED)
def test_a_refused_command_writes_nothing(process: Process, line: str, code: str) -> None:
    run = process.run(line)

    assert run.exit_code == 2, run.output
    assert code in run.output
    assert process.entries() == []


def test_sync_without_a_marketplace_creates_only_the_database(process: Process) -> None:
    run = process.run("sync")

    assert (run.exit_code, run.output) == (0, "no marketplaces recorded\n")
    assert process.files() == [DATABASE]


@pytest.mark.parametrize("line", ["plugin list", "skill list", "plugin info tools"])
def test_reading_a_synced_marketplace_changes_no_file(synced: Process, line: str) -> None:
    before = synced.entries()

    run = synced.run(line)

    assert run.exit_code == 0, run.output
    assert synced.entries() == before


def test_an_install_and_a_removal_create_exactly_these_files(synced: Process) -> None:
    before = synced.files()

    added = synced.run("skill add greet --agent claude-code --yes")

    assert added.exit_code == 0, added.output
    assert sorted(set(synced.files()) - set(before)) == [
        ".agents/skills/greet/SKILL.md",
        ".claude/skills/greet",
        *STATE_FILES,
    ]
    listed = synced.run("skill list")
    assert "greet" in listed.output, listed.output

    removed = synced.run("skill remove greet")

    assert removed.exit_code == 0, removed.output
    assert sorted(set(synced.files()) - set(before)) == sorted(
        [*STATE_FILES, f"{STATE}/security/ledger.jsonl"]
    )


# --- connections and programs ---------------------------------------------------------------------


@pytest.mark.parametrize("line", ["install", "skill list", "sync", "sync status"])
def test_a_command_closes_every_connection_it_opens(
    process: Process, connections: list[sqlite3.Connection], line: str
) -> None:
    process.run("sync")
    before = len(connections)

    process.run(line)

    assert len(connections) > before
    assert [conn for conn in connections if not _is_closed(conn)] == []


def test_an_install_and_a_removal_close_every_connection(
    synced: Process, connections: list[sqlite3.Connection]
) -> None:
    for line in ("skill add greet --agent claude-code --yes", "skill list", "skill remove greet"):
        run = synced.run(line)
        assert run.exit_code == 0, run.output

    assert connections
    assert [conn for conn in connections if not _is_closed(conn)] == []


def test_agent_programs_are_only_asked_their_version(synced: Process) -> None:
    for line, _ in READING:
        synced.run(line)
    for line, _ in REFUSED:
        synced.run(line)
    synced.run("skill add greet --agent claude-code --yes")
    synced.run("skill remove greet")
    synced.run("sync --no-apply")

    asked = synced.asked()
    assert asked
    assert [call for call in asked if call.split()[1:] != ["--version"]] == []

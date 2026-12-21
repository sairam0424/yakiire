"""IC-12b, the scan options write only what they name (S12-B, wave 1, High).

IC-12 pins that `scan skill` and `scan plugin` create nothing by default and that `lint --output`
and `lint --record` write only what they name. This contract does the same for the six options the
scan commands gained (`--output`, `--record`, `--home`, `--baseline`, `--tier`, `--skillspector`),
through the real root app (`yakiire.cli.app`), with HOME, YAKIIRE_HOME, TMPDIR and the working
folder each a fresh folder below the test's `tmp_path`.

What is pinned:

- with every new option off, and with `--tier` alone, a child interpreter that records every call
  that writes (see `helpers_a_probe.run_audited`) sees none, and the five watched folders (home,
  state, working folder, TMPDIR, the folder of the targets) are the same before and after, bytes,
  modes, times and links;
- `--output FILE` creates exactly the named file, mode 0600 whatever the umask, holding exactly the
  text that standard output would have held (NDJSON with `--json`), prints nothing on standard
  output and a note on standard error, and replaces a file that is there without writing into it
  (a second hard link to the old file still holds the old text). A destination that is a link (to
  a file, to nothing, to a folder) or a folder is exit 2 and is refused BEFORE the scan: nothing is
  recorded even with `--record`. A missing folder is exit 2 with nothing left behind, and the
  report is written before the run is recorded;
- `--record` in a fresh home writes the database and nothing else, no folder `security`; a missing
  home is made (mode 0700) only after the scan, and a scan that found nothing makes none;
  `--home` wins over `$YAKIIRE_HOME`; `--record --tier` adds exactly one ledger line for each run,
  the mirror line and the `scan` row of the ledger;
- the `--baseline` read path (an approved or an unapproved file, a store that does not exist yet)
  changes no byte of `yakiire.db` and creates no file or folder, `security` and the mirror included.
"""

import hashlib
import json
import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_a import invoke, write_plugin, write_skill
from tests.contracts.helpers_a_probe import Audited, Snapshot, differences, run_audited, snapshot
from yakiire.core.clock import SystemClock
from yakiire.core.ids import UlidGenerator
from yakiire.security.models import RULESET_VERSION
from yakiire.supplychain.baseline_event import ledger_for, record_baseline_approval
from yakiire.supplychain.store import open_store

DB_NAME: Final = "yakiire.db"
SECURITY_FOLDER: Final = "security"
MIRROR_PARTS: Final = (SECURITY_FOLDER, "ledger.jsonl")
SQLITE_SIDECARS: Final = ("-wal", "-shm", "-journal")
PRIVATE_FILE_MODE: Final = 0o600
PRIVATE_HOME_MODE: Final = 0o700
EXIT_PARTIAL: Final = 3
EXIT_USAGE: Final = 2
FINGERPRINT: Final = "ab" * 32
NOTE_WRITTEN: Final = "note: report written to "
NOTE_RECORDED: Final = "note: recorded run "
UNAPPROVED: Final = "reason: baseline_unapproved"
LEDGER_QUERY: Final = (
    "SELECT event, subject_key, folder_hash, tier, detail_json FROM sec_ledger ORDER BY id"
)


@dataclass(frozen=True, slots=True, eq=False)
class Machine:
    """Fresh folders (`home`, `state` as YAKIIRE_HOME with mode 0700, `cwd`, `tmp` as TMPDIR, the
    `probe` of the audit and the `targets` folder) and the two targets, a skill and a plugin."""

    home: Path
    state: Path
    cwd: Path
    tmp: Path
    probe: Path
    targets: Path
    skill: Path
    plugin: Path

    def watched(self) -> dict[str, Path]:
        return {
            "home": self.home,
            "state": self.state,
            "cwd": self.cwd,
            "tmp": self.tmp,
            "targets": self.targets,
        }

    def target(self, kind: str) -> Path:
        return self.skill if kind == "skill" else self.plugin

    def audited(self, args: list[str]) -> Audited:
        """`yakiire ARGS...` in a child interpreter that records every call that writes."""
        return run_audited(
            args,
            cwd=self.cwd,
            home=self.home,
            state=self.state,
            tmp=self.tmp,
            probe=self.probe,
        )


@pytest.fixture
def machine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Machine:
    folders = {
        name: tmp_path / name for name in ("home", "state", "cwd", "tmp", "probe", "targets")
    }
    for folder in folders.values():
        folder.mkdir()
    folders["state"].chmod(PRIVATE_HOME_MODE)
    for name, key in (("home", "HOME"), ("state", "YAKIIRE_HOME"), ("tmp", "TMPDIR")):
        monkeypatch.setenv(key, str(folders[name]))
    monkeypatch.chdir(folders["cwd"])
    return Machine(
        home=folders["home"],
        state=folders["state"],
        cwd=folders["cwd"],
        tmp=folders["tmp"],
        probe=folders["probe"],
        targets=folders["targets"],
        skill=write_skill(folders["targets"], "demo"),
        plugin=write_plugin(folders["targets"], "plug"),
    )


def _taken(machine: Machine) -> dict[str, Snapshot]:
    return {name: snapshot(path) for name, path in machine.watched().items()}


def _changes(machine: Machine, before: dict[str, Snapshot]) -> dict[str, tuple[str, ...]]:
    """The watched folders that differ from `before`, each with its difference lines."""
    found = {
        name: differences(before[name], snapshot(path)) for name, path in machine.watched().items()
    }
    return {name: lines for name, lines in found.items() if lines}


def _listing(folder: Path) -> list[str]:
    return sorted(path.relative_to(folder).as_posix() for path in folder.rglob("*"))


@contextmanager
def _umask(value: int) -> Iterator[None]:
    previous = os.umask(value)
    try:
        yield
    finally:
        os.umask(previous)


def _is_state_file(rel: str) -> bool:
    return rel == DB_NAME or any(rel == DB_NAME + suffix for suffix in SQLITE_SIDECARS)


def _created(lines: tuple[str, ...]) -> set[str]:
    return {line.removeprefix("created ") for line in lines if line.startswith("created ")}


def _baseline_file(machine: Machine) -> Path:
    document = {
        "schema": "yakiire.security.baseline/1",
        "ruleset_version": RULESET_VERSION,
        "entries": [
            {
                "fingerprint": FINGERPRINT,
                "rule_id": "SCAN-EXEC-001",
                "file": "scripts/install.sh",
                "reason": "reviewed by hand",
                "approved_by": "alice",
            }
        ],
    }
    path = machine.targets / "baseline.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _approve(home: Path, baseline_sha256: str, tier: str) -> None:
    """The ledger event that binds a baseline file to a tier (what the later `scan baseline`
    command will write), appended to the real ledger of `home`."""
    clock = SystemClock()
    handle = ledger_for(home, clock, UlidGenerator(clock), write=True)
    assert handle is not None
    try:
        record_baseline_approval(
            handle.ledger,
            baseline_sha256=baseline_sha256,
            tier=tier,
            ruleset_version=RULESET_VERSION,
            entries=1,
            actor="alice",
            reason="reviewed",
        )
    finally:
        handle.close()


def _sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --- nothing is written unless an option asks for it --------------------------------------------


@pytest.mark.parametrize("flags", [[], ["--json"]], ids=["text", "json"])
@pytest.mark.parametrize("kind", ["skill", "plugin"])
def test_every_option_off_creates_nothing_anywhere(
    machine: Machine, kind: str, flags: list[str]
) -> None:
    before = _taken(machine)
    done = machine.audited(["scan", kind, str(machine.target(kind)), *flags])
    assert done.returncode == 0, done.stderr
    assert _changes(machine, before) == {}
    assert done.writes == ()


@pytest.mark.parametrize("tier", ["always-on", "core", "domain", "external"])
@pytest.mark.parametrize("kind", ["skill", "plugin"])
def test_a_tier_alone_creates_nothing_anywhere(machine: Machine, kind: str, tier: str) -> None:
    before = _taken(machine)
    done = machine.audited(["scan", kind, str(machine.target(kind)), "--tier", tier])
    assert done.returncode == 0, done.stderr
    assert _changes(machine, before) == {}
    assert done.writes == ()


# --- --output -----------------------------------------------------------------------------------


@pytest.mark.parametrize("umask", [0o000, 0o022, 0o277], ids=lambda value: f"{value:04o}")
@pytest.mark.parametrize("flags", [[], ["--json"]], ids=["text", "json"])
@pytest.mark.parametrize("kind", ["skill", "plugin"])
def test_output_creates_exactly_the_named_file_holding_what_stdout_would_hold(
    machine: Machine, kind: str, flags: list[str], umask: int
) -> None:
    destination = machine.cwd / "out"
    destination.mkdir()
    target = destination / "report"
    path = str(machine.target(kind))
    plain = invoke("scan", kind, path, *flags)
    before = _taken(machine)
    with _umask(umask):
        run = invoke("scan", kind, path, *flags, "--output", str(target))
    assert plain.exit_code == 0 and run.exit_code == 0, run.stderr
    assert plain.stdout.strip() != ""
    assert _listing(destination) == ["report"]
    assert stat.S_IMODE(target.stat().st_mode) == PRIVATE_FILE_MODE
    assert target.read_text(encoding="utf-8") == plain.stdout
    assert run.stdout == ""
    assert NOTE_WRITTEN in run.stderr and str(target) in run.stderr
    assert _listing(machine.cwd) == ["out", "out/report"]
    assert {name for name in _changes(machine, before)} <= {"cwd"}
    if flags:
        assert [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("umask", [0o000, 0o277], ids=lambda value: f"{value:04o}")
def test_output_replaces_a_file_without_writing_into_it(machine: Machine, umask: int) -> None:
    target = machine.cwd / "report.txt"
    target.write_text("old report\n", encoding="utf-8")
    target.chmod(0o644)
    alias = machine.cwd / "old-alias"
    os.link(target, alias)
    with _umask(umask):
        run = invoke("scan", "skill", str(machine.skill), "--output", str(target))
    assert run.exit_code == 0, run.stderr
    assert _listing(machine.cwd) == ["old-alias", "report.txt"]
    assert stat.S_IMODE(target.stat().st_mode) == PRIVATE_FILE_MODE
    assert "old report" not in target.read_text(encoding="utf-8")
    assert alias.read_text(encoding="utf-8") == "old report\n"


@pytest.mark.parametrize("kind", ["to-file", "dangling", "to-folder", "plain-folder"])
def test_output_refuses_a_link_or_a_folder_before_the_scan_and_records_nothing(
    machine: Machine, kind: str
) -> None:
    destination = machine.cwd / "report"
    victim = machine.targets / f"victim-{kind}"
    if kind == "plain-folder":
        destination.mkdir()
        destination.joinpath("keep").write_text("keep\n", encoding="utf-8")
    else:
        if kind == "to-file":
            victim.write_text("precious\n", encoding="utf-8")
        elif kind == "to-folder":
            victim.mkdir()
        os.symlink(victim, destination)
    before = _taken(machine)
    run = invoke("scan", "skill", str(machine.skill), "--output", str(destination), "--record")
    assert run.exit_code == EXIT_USAGE
    assert run.stdout == ""
    assert ("output_not_regular" if kind == "plain-folder" else "output_symlink") in run.stderr
    assert _changes(machine, before) == {}
    if kind == "plain-folder":
        assert destination.joinpath("keep").read_text(encoding="utf-8") == "keep\n"
    else:
        assert destination.is_symlink() and os.readlink(destination) == str(victim)
    if kind == "to-file":
        assert victim.read_text(encoding="utf-8") == "precious\n"
    assert not (machine.state / DB_NAME).exists()


def test_output_into_a_missing_folder_is_exit_2_and_the_run_is_not_recorded(
    machine: Machine,
) -> None:
    target = machine.cwd / "missing" / "report"
    before = _taken(machine)
    run = invoke("scan", "skill", str(machine.skill), "--output", str(target), "--record")
    assert run.exit_code == EXIT_USAGE
    assert run.stdout == ""
    assert "cannot write" in run.stderr
    assert _changes(machine, before) == {}


# --- --record -----------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["skill", "plugin"])
def test_record_in_a_fresh_home_writes_the_database_and_nothing_else(
    machine: Machine, kind: str
) -> None:
    before = _taken(machine)
    run = invoke("scan", kind, str(machine.target(kind)), "--record")
    assert run.exit_code == 0, run.stderr
    assert NOTE_RECORDED in run.stderr
    found = _changes(machine, before)
    assert set(found) == {"state"}
    created = _created(found["state"])
    others = [
        line for line in found["state"] if not line.startswith("created ") and line != "changed ."
    ]
    assert DB_NAME in created
    assert all(_is_state_file(rel) for rel in created)
    assert others == []
    assert not (machine.state / SECURITY_FOLDER).exists()


def test_record_makes_a_missing_home_private_and_leaves_yakiire_home_alone(
    machine: Machine, tmp_path: Path
) -> None:
    parent = tmp_path / "later"
    parent.mkdir()
    chosen = parent / "state"
    before = _taken(machine)
    parent_before = snapshot(parent)
    run = invoke("scan", "skill", str(machine.skill), "--record", "--home", str(chosen))
    assert run.exit_code == 0, run.stderr
    assert _changes(machine, before) == {}
    created = _created(differences(parent_before, snapshot(parent)))
    assert "state" in created and "state/" + DB_NAME in created
    assert all(rel == "state" or _is_state_file(rel.removeprefix("state/")) for rel in created)
    assert stat.S_IMODE(chosen.stat().st_mode) == PRIVATE_HOME_MODE
    assert not (chosen / SECURITY_FOLDER).exists()


def test_a_scan_that_has_nothing_to_record_makes_no_home(machine: Machine, tmp_path: Path) -> None:
    not_a_skill = machine.targets / "not-a-skill.txt"
    not_a_skill.write_text("a file, not a folder\n", encoding="utf-8")
    parent = tmp_path / "later"
    parent.mkdir()
    chosen = parent / "state"
    before = _taken(machine)
    run = invoke("scan", "skill", str(not_a_skill), "--record", "--home", str(chosen))
    assert run.exit_code == EXIT_USAGE, run.stderr
    assert not chosen.exists()
    assert _listing(parent) == []
    assert _changes(machine, before) == {}


def _ledger_rows(
    database: Path,
) -> list[tuple[str, str, str | None, str | None, dict[str, object]]]:
    with closing(sqlite3.connect(f"file:{database}?mode=ro", uri=True)) as connection:
        rows = connection.execute(LEDGER_QUERY).fetchall()
    return [(r[0], r[1], r[2], r[3], json.loads(r[4])) for r in rows]


def _mirror_lines(state: Path) -> list[str]:
    mirror = state.joinpath(*MIRROR_PARTS)
    return mirror.read_text(encoding="utf-8").splitlines() if mirror.exists() else []


def test_record_with_a_tier_adds_exactly_one_ledger_line_for_each_run(machine: Machine) -> None:
    first = invoke("scan", "skill", str(machine.skill), "--record", "--tier", "domain")
    assert first.exit_code == 0, first.stderr
    assert len(_mirror_lines(machine.state)) == 1
    second = invoke("scan", "skill", str(machine.skill), "--record", "--tier", "domain")
    assert second.exit_code == 0, second.stderr
    assert len(_mirror_lines(machine.state)) == 2
    rows = _ledger_rows(machine.state / DB_NAME)
    assert [row[0] for row in rows] == ["scan", "scan"]
    for (event, subject, folder_hash, tier_column, detail), run in zip(
        rows, (first, second), strict=True
    ):
        run_id = str(detail["run_id"])
        assert event == "scan" and subject == f"scan:{run_id}"
        assert folder_hash is None and tier_column is None
        assert set(detail) == {"run_id", "tier", "baseline_sha256", "ruleset_version"}
        assert detail["tier"] == "domain" and detail["baseline_sha256"] is None
        assert detail["ruleset_version"] == RULESET_VERSION
        assert f"{NOTE_RECORDED}{run_id}" in run.stderr


def test_a_tier_with_a_baseline_and_no_record_never_opens_the_store_for_writing(
    machine: Machine,
) -> None:
    baseline = _baseline_file(machine)
    before = _taken(machine)
    run = invoke(
        "scan", "skill", str(machine.skill), "--tier", "domain", "--baseline", str(baseline)
    )
    assert run.exit_code == EXIT_PARTIAL, run.stderr
    assert UNAPPROVED in run.stderr
    assert _changes(machine, before) == {}


# --- the baseline read path ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("approved_tier", "run_tier", "exit_code"),
    [
        ("domain", "domain", 0),
        ("external", "external", 0),
        ("external", "domain", EXIT_PARTIAL),
        ("domain", "external", EXIT_PARTIAL),
        (None, "domain", EXIT_PARTIAL),
    ],
)
def test_a_baseline_read_changes_no_byte_of_the_store_and_creates_nothing(
    machine: Machine, approved_tier: str | None, run_tier: str, exit_code: int
) -> None:
    baseline = _baseline_file(machine)
    if approved_tier is None:
        open_store(machine.state).close()  # a store with no event: no folder `security` yet
    else:
        _approve(machine.state, _sha256_of(baseline), approved_tier)
    database = machine.state / DB_NAME
    digest = _sha256_of(database)
    mirror = _mirror_lines(machine.state)
    before = _taken(machine)
    run = invoke(
        "scan", "skill", str(machine.skill), "--tier", run_tier, "--baseline", str(baseline)
    )
    assert run.exit_code == exit_code, run.stderr
    assert (UNAPPROVED in run.stderr) is (exit_code == EXIT_PARTIAL)
    assert _sha256_of(database) == digest
    assert _mirror_lines(machine.state) == mirror
    assert _changes(machine, before) == {}

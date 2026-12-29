"""CT-14, `yakiire doctor`: the modules it lists as built and not built, and what a run of the
checks of `install` and `telemetry` does to the machine.

The run is the real command in a child interpreter under the audit hook, over a state folder that
`apply_plan` and the real adapters wrote. A planted value stands where a check looks or looks
near: an installed file, the pseudonym key, the value of an `OTEL_LOG_*` variable, a field of a
state file and the text of a damaged one. The lines of `install` and `telemetry` hold no path
while the recorded installs match their folders. The lists that the doctor tests pin are read
from their source and compared with `REGISTRY` and `UNBUILT_MODULES`.
"""

import ast
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import pytest

from tests.contracts import w2_ct_world as world
from tests.contracts.helpers_a_probe import Audited, differences, run_audited_code, snapshot
from tests.support.paths import REPO_ROOT
from tests.support.trees import write_tree
from yakiire.core.doctor import REGISTRY, UNBUILT_MODULES
from yakiire.telemetry.pseudonym import key_path

PLANTED: Final = "planted-7c1e40d9-stays-unprinted"
NOT_BUILT: Final = "not built in this version"
NOT_BUILT_MODULES: Final = ("gateway", "papercut", "scan")
BUILT_CHECKS: Final = {
    "core": ["config", "db", "home"],
    "install": [
        "agents-detected",
        "drift",
        "duplicates",
        "listing-budget",
        "lock-consistent",
        "marketplace-fresh",
    ],
    "telemetry": ["db-modes", "otel-log-env", "pseudonym-key"],
}
FILE_ONLY: Final = ("install", "telemetry")
MODULES: Final = frozenset(BUILT_CHECKS) | frozenset(NOT_BUILT_MODULES)
PINNING_TESTS: Final = (
    "tests/core/test_doctor.py",
    "tests/test_doctor_cli.py",
    "tests/install/test_cli_registration_install.py",
)
REGISTRY_PIN: Final = "tests/core/test_doctor.py"
SKILL_MD: Final = (
    f"---\nname: {world.SKILL}\ndescription: d\ndisable-model-invocation: true\n---\n{PLANTED}\n"
).encode()
RUN_DOCTOR: Final = """
import os
import sys

os.environ["OTEL_LOG_USER_PROMPTS"] = {value!r}
from yakiire.cli import main

sys.argv = ["yakiire", "doctor", *{args!r}]
main()
"""


@dataclass(frozen=True, slots=True)
class Machine:
    """Every folder the child is given is below `root`; the audit record is in `probe`, outside."""

    root: Path
    probe: Path

    @property
    def state(self) -> Path:
        return self.root / "yakiire-home"

    def doctor(self, *args: str) -> Audited:
        return run_audited_code(
            RUN_DOCTOR.format(value=PLANTED, args=list(args)),
            cwd=self.root / "cwd",
            home=self.root / "home",
            state=self.state,
            tmp=self.root / "tmp",
            probe=self.probe,
        )


def _probe_folder(tmp_path: Path) -> Path:
    probe = tmp_path / "probe"
    probe.mkdir()
    return probe


def _installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Machine, Path]:
    """One skill applied for two agents, a pseudonym key and a sync status; the skill's folder."""
    machine = Machine(tmp_path.resolve() / "s03" / "world", _probe_folder(tmp_path))
    tree = write_tree(tmp_path / "source" / world.SKILL, {"SKILL.md": SKILL_MD})
    _, folder = world.install_healme(
        tmp_path, monkeypatch, machine.state / "yakiire.db", tree, agents=("codex", "cursor")
    )
    (machine.state / "yakiire.db").chmod(0o644)  # a warning that names the file
    key = key_path(machine.state / "telemetry")
    key.parent.mkdir(mode=0o700, exist_ok=True)
    key.write_text(PLANTED, encoding="utf-8")
    key.chmod(0o600)
    synced = {"last_ok_at": "2026-01-01T00:00:00.000Z", "interval": 60, "detail": PLANTED}
    (machine.state / "state" / "sync-status.json").write_text(
        json.dumps({"schema": 1, "marketplaces": {"market": synced}}), encoding="utf-8"
    )
    return machine, folder


def _results(run: Audited) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = json.loads(run.stdout)["results"]
    return results


def _file_only(run: Audited) -> dict[str, dict[str, Any]]:
    return {
        f"{item['module']}.{item['id']}": item
        for item in _results(run)
        if item["module"] in FILE_ONLY
    }


def _assert_only_read(machine: Machine, *args: str) -> Audited:
    """A run that opens no database, changes nothing and prints no planted value."""
    before = snapshot(machine.root)
    run = machine.doctor(*args)
    assert [write for write in run.writes if write.event == "sqlite3.connect"] == []
    assert run.writes == ()
    assert differences(before, snapshot(machine.root)) == ()
    assert PLANTED not in run.stdout + run.stderr
    return run


def test_a_plain_run_lists_three_built_modules_and_skips_the_other_three(tmp_path: Path) -> None:
    machine = Machine(tmp_path.resolve() / "bare", _probe_folder(tmp_path))
    for name in ("home", "cwd", "tmp"):
        (machine.root / name).mkdir(parents=True)

    run = _assert_only_read(machine, "--json")

    assert run.returncode == 0, run.stderr
    assert not machine.state.exists()
    built: dict[str, list[str]] = {}
    for item in _results(run):
        if item["id"] is not None:
            built.setdefault(item["module"], []).append(item["id"])
    assert built == BUILT_CHECKS
    whole = [
        (item["module"], item["status"], item["message"])
        for item in _results(run)
        if item["id"] is None
    ]
    assert whole == [(name, "skip", NOT_BUILT) for name in NOT_BUILT_MODULES]
    assert sorted(REGISTRY) == sorted(BUILT_CHECKS)
    assert UNBUILT_MODULES == NOT_BUILT_MODULES


def test_install_and_telemetry_check_the_files_and_print_no_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    machine, _ = _installed(tmp_path, monkeypatch)

    run = _assert_only_read(machine, "--json")

    assert run.returncode == 0, run.stderr
    checks = _file_only(run)
    assert {name: item["status"] for name, item in checks.items()} == {
        "install.agents-detected": "pass",
        "install.drift": "pass",
        "install.duplicates": "pass",
        "install.listing-budget": "skip",
        "install.lock-consistent": "pass",
        "install.marketplace-fresh": "warn",
        "telemetry.db-modes": "warn",
        "telemetry.otel-log-env": "warn",
        "telemetry.pseudonym-key": "pass",
    }
    said = [text for item in checks.values() for text in (item["message"], item["hint"]) if text]
    assert [text for text in said if "/" in text or str(tmp_path) in text] == []
    text_run = _assert_only_read(machine)
    assert "skip scan: not built in this version" in text_run.stdout
    assert str(machine.state) not in run.stderr
    assert str(machine.state) not in text_run.stderr
    lines = text_run.stdout.splitlines()
    assert [line for line in lines if str(machine.state) in line and " core." not in line] == []


def _change_the_skill(machine: Machine, folder: Path) -> None:
    (folder / "SKILL.md").write_bytes(SKILL_MD + b"changed\n")


def _damage_the_record(machine: Machine, folder: Path) -> None:
    (machine.state / "state" / "install-state.json").write_text(PLANTED, encoding="utf-8")


@pytest.mark.parametrize("change", [_change_the_skill, _damage_the_record])
def test_a_changed_or_damaged_state_is_read_and_left_as_it_is(
    change: Callable[[Machine, Path], None], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    machine, folder = _installed(tmp_path, monkeypatch)
    change(machine, folder)

    run = _assert_only_read(machine, "--json")

    assert run.returncode == 0, run.stderr
    assert _file_only(run)["install.drift"]["status"] == "warn"


def _literals(relative: str) -> list[object]:
    """Every tuple and dictionary of the source of a test file that is written out in full."""
    tree = ast.parse((REPO_ROOT / relative).read_text(encoding="utf-8"))
    found: list[object] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Tuple | ast.Dict):
            try:
                found.append(ast.literal_eval(node))
            except (TypeError, ValueError):
                continue
    return found


@pytest.mark.parametrize("relative", PINNING_TESTS)
def test_the_unbuilt_list_a_doctor_test_pins_is_the_one_of_the_code(relative: str) -> None:
    pinned = [
        value
        for value in _literals(relative)
        if isinstance(value, tuple)
        and all(isinstance(word, str) and word in MODULES for word in value)
        and {"gateway", "papercut"} <= set(value)
    ]
    assert pinned, f"{relative} pins no list of unbuilt modules"
    assert set(pinned) == {UNBUILT_MODULES}


def test_the_registry_a_doctor_test_pins_is_the_one_of_the_code() -> None:
    pinned = [
        value for value in _literals(REGISTRY_PIN) if isinstance(value, dict) and "core" in value
    ]
    assert pinned, f"{REGISTRY_PIN} pins no registry"
    assert all(value == dict(REGISTRY) for value in pinned)

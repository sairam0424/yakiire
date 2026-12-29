"""The eight installer commands on the root `yakiire` command, and the two new doctor modules.

The six installer apps are mounted over `yakiire.wiring`, so these tests pin the answer each
command gives in an empty home, that it writes nothing there, and that the agent programs it
finds are only asked their version. Every run is inside `tmp_path`.
"""

import os
import stat
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner

from tests.install.skillstore.ambient_guard import ambient_allowed
from tests.install.support import doctor_drift as dd
from tests.install.support import doctor_state as ds
from tests.install.support import fixtures
from tests.install.support.cli_env import invoke
from yakiire.cli import app

# every module the commands import lazily that holds a guarded function is imported here: one
# that is first imported under the ambient guard would keep the guard after the test
from yakiire.core import config, doctor_core
from yakiire.core.doctor import REGISTRY, UNBUILT_MODULES, DoctorContext, Status, run_doctor
from yakiire.install import cli_doctor, cli_sync, roots
from yakiire.install.mcp import cli_mcp
from yakiire.install.roots import AGENT_DIR_VARIABLES
from yakiire.telemetry import doctor_checks as telemetry_checks

COMMANDS: Final = ("install", "plugin", "skill", "agent", "config", "persona", "sync", "mcp")
world = fixtures.world
LAZY: Final = (cli_doctor, cli_mcp, cli_sync, doctor_core, telemetry_checks)
pytestmark = pytest.mark.usefixtures("world", "write_audit")

write_audit = fixtures.write_audit
NOT_WIRED: Final = "not wired in this build"
PROGRAMS: Final = ("claude", "codex", "cursor-agent", "agent", "opencode", "gemini")
# Each installer command in an empty home: its exit status and something its answer says.
ANSWERS: Final = (
    (("install",), 2, "E_MARKETPLACE_INVALID"),
    (("plugin", "list"), 0, "nothing is installed"),
    (("plugin", "add", "x"), 2, "E_MARKETPLACE_INVALID"),
    (("skill", "list"), 0, "nothing is installed"),
    (("skill", "add", "x"), 2, "E_MARKETPLACE_INVALID"),
    (("agent", "list"), 0, "cursor-agent, agent"),
    (("agent", "detect"), 0, "found"),
    (("agent", "run", "claude", "--no-exec"), 2, "E_MARKETPLACE_INVALID"),
    (("config", "show"), 0, "interval_minutes: 360"),
    (("config", "path"), 0, "company:defaults.yaml"),
    (("persona", "list"), 0, "engineer"),
    (("persona", "set", "x"), 2, "E_UNKNOWN_PERSONA"),
)
ENGINE: Final = (
    "yakiire.install.apply",
    "yakiire.install.gate",
    "yakiire.install.store",
    "yakiire.install.layers",
    "yakiire.install.catalog",
    "yakiire.install.adapters",
    "yakiire.install.sync",
    "yakiire.install.mcp",
    "yakiire.install.cli_sync",
    "yakiire.install.cli_items",
    "yakiire.install.doctor_checks",
)


@pytest.fixture(scope="module", autouse=True)
def no_guard_is_left_behind() -> Iterator[None]:
    """A module first imported under the ambient guard would keep the guard for later tests."""
    yield
    originals = {"home_dir": config.home_dir, "default_roots": roots.default_roots}
    kept = [
        f"{module_name}.{name}"
        for module_name, module in list(sys.modules.items())
        for name, original in originals.items()
        if module_name.startswith("yakiire") and getattr(module, name, original) is not original
    ]
    assert kept == []


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    for name in [name for name in os.environ if name.startswith("OTEL_LOG_")]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(folder)
    return folder


def _written(folder: Path) -> list[str]:
    return sorted(str(path.relative_to(folder)) for path in folder.rglob("*"))


@pytest.fixture
def asked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """PATH holds fake agent programs, which write down their arguments; the path of that log."""
    tools, log = tmp_path / "fake-agents", tmp_path / "asked.txt"
    tools.mkdir()
    for name in PROGRAMS:
        program = tools / name
        program.write_text(
            f'#!/bin/sh\necho "{name} $*" >> "{log}"\necho "2.1.0"\n', encoding="utf-8"
        )
        program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}:/usr/bin:/bin")
    for name in ("YAKIIRE_GROUP", "YAKIIRE_PERSONAS", *AGENT_DIR_VARIABLES):
        monkeypatch.delenv(name, raising=False)
    return log


@pytest.mark.parametrize("name", COMMANDS)
def test_the_command_is_on_the_root_and_has_help(name: str) -> None:
    listing = invoke(app, ["--help"])
    assert f" {name} " in listing.output
    run = invoke(app, [name, "--help"])
    assert run.exit_code == 0


@pytest.mark.parametrize(
    ("args", "status", "says"), ANSWERS, ids=[" ".join(args) for args, _, _ in ANSWERS]
)
def test_an_installer_command_answers_and_writes_nothing(
    home: Path, asked: Path, args: tuple[str, ...], status: int, says: str
) -> None:
    with ambient_allowed():
        run = CliRunner().invoke(app, list(args))
    assert run.exit_code == status, run.output
    assert says in run.output
    assert NOT_WIRED not in run.output
    assert _written(home) == []
    calls = asked.read_text(encoding="utf-8").splitlines() if asked.exists() else []
    assert [call for call in calls if call.split()[1:] != ["--version"]] == []


def test_sync_status_reads_only_and_sync_creates_only_the_state_folder(home: Path) -> None:
    with ambient_allowed():
        _sync_in_an_empty_home(home)


def _sync_in_an_empty_home(home: Path) -> None:
    status = CliRunner().invoke(app, ["sync", "status"])
    assert (status.exit_code, status.output) == (0, "no marketplaces recorded\n")
    assert _written(home) == []
    run = CliRunner().invoke(app, ["sync"])
    assert (run.exit_code, run.output) == (0, "no marketplaces recorded\n")
    assert all(name.startswith(".yakiire") for name in _written(home))


def test_mcp_without_a_gateway_is_a_usage_error_and_writes_nothing(home: Path) -> None:
    for args in (["mcp", "list"], ["mcp", "register", "--agent", "cursor", "--dry-run"]):
        with ambient_allowed():
            run = CliRunner().invoke(app, args)
        assert run.exit_code == 2
        assert "no gateway URL is configured" in run.output
        assert "it is read from the company settings of the marketplace" in run.stderr
        assert "mcp.gateway_url" not in run.stderr
    assert _written(home) == []


def test_the_one_line_help_of_each_command_is_the_one_of_the_real_command() -> None:
    from yakiire.cli import _GROUP_SUMMARIES, _INSTALL_SUMMARY, _MCP_SUMMARY, _SYNC_SUMMARY
    from yakiire.install.cli_help import APP_HELP, COMMAND_HELP
    from yakiire.install.cli_sync import sync_app
    from yakiire.install.mcp.cli_mcp import mcp_app

    assert (sync_app.info.help, mcp_app.info.help) == (_SYNC_SUMMARY, _MCP_SUMMARY)
    assert COMMAND_HELP["install"] == _INSTALL_SUMMARY
    assert all(APP_HELP[name] == summary for name, summary in _GROUP_SUMMARIES)


def test_importing_the_root_command_loads_no_install_engine_module() -> None:
    script = "import sys, yakiire.cli; print('\\n'.join(sys.modules))"
    loaded = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    ).stdout.split()
    assert "yakiire.cli" in loaded
    assert [name for name in loaded if name.startswith(ENGINE)] == []


def test_install_and_telemetry_have_doctor_checks_and_three_modules_do_not() -> None:
    assert sorted(REGISTRY) == ["core", "install", "telemetry"]
    assert UNBUILT_MODULES == ("gateway", "papercut", "scan")


def test_the_install_checks_look_at_the_default_state_folder(home: Path) -> None:
    with ambient_allowed():
        report = run_doctor(("install",), context=DoctorContext())
    assert len(report.results) == 6
    assert {item.status for item in report.results} == {Status.SKIP}
    assert all("state folder" not in item.message for item in report.results)
    assert all(item.hint != "run yakiire install" for item in report.results)
    assert _written(home) == []


def test_a_relative_state_folder_skips_the_stored_checks(home: Path) -> None:
    context = DoctorContext(environ={"YAKIIRE_HOME": "relative"})
    with ambient_allowed():
        report = run_doctor(("install", "telemetry"), context=context)
    statuses = {(item.module, item.check): item.status for item in report.results}
    assert statuses.pop(("telemetry", "otel-log-env")) is Status.PASS
    assert set(statuses.values()) == {Status.SKIP}


def _telemetry(state: Path, environ: dict[str, str] | None = None) -> dict[str, tuple[str, str]]:
    context = DoctorContext(home=state, environ=environ or {})
    report = run_doctor(("telemetry",), context=context)
    return {str(item.check): (item.status.value, item.message) for item in report.results}


def test_the_telemetry_checks_skip_without_a_database(tmp_path: Path) -> None:
    state = tmp_path / "empty-state"
    state.mkdir()
    found = _telemetry(state)
    assert found["db-modes"] == ("skip", "no database yet")
    assert found["pseudonym-key"] == ("skip", "no database yet")
    assert found["otel-log-env"][0] == "pass"
    assert _written(state) == []


def test_loose_database_bits_fail_a_missing_key_skips_and_no_path_is_named(tmp_path: Path) -> None:
    tmp_path.chmod(0o755)
    database = tmp_path / "yakiire.db"
    database.write_bytes(b"")
    database.chmod(0o644)
    found = _telemetry(tmp_path)
    assert found["db-modes"][0] == "fail"
    assert found["pseudonym-key"][0] == "skip"
    assert not any(str(tmp_path) in message for _, message in found.values())
    assert stat.S_IMODE(database.stat().st_mode) == 0o644


def test_an_owner_only_database_and_key_pass_and_a_linked_key_fails(tmp_path: Path) -> None:
    from yakiire.telemetry.pseudonym import key_path

    database = tmp_path / "yakiire.db"
    database.write_bytes(b"")
    database.chmod(0o600)
    key = key_path(tmp_path / "telemetry")
    key.parent.mkdir()
    key.write_bytes(b"k")
    key.chmod(0o600)
    found = _telemetry(tmp_path)
    assert (found["db-modes"][0], found["pseudonym-key"][0]) == ("pass", "pass")
    key.chmod(0o640)
    assert _telemetry(tmp_path)["pseudonym-key"][0] == "fail"
    target = key.with_name("elsewhere")
    key.rename(target)
    key.symlink_to(target)
    assert _telemetry(tmp_path)["pseudonym-key"][0] == "fail"


def test_a_log_variable_is_named_and_its_value_is_not_shown(tmp_path: Path) -> None:
    found = _telemetry(tmp_path, {"OTEL_LOG_USER_PROMPTS": "leak7d41"})
    status, message = found["otel-log-env"]
    assert status == "warn"
    assert "OTEL_LOG_USER_PROMPTS" in message
    assert "leak7d41" not in message


@pytest.mark.parametrize(
    ("folder_mode", "status"), [(0o700, "warn"), (0o750, "fail"), (0o701, "fail")]
)
def test_loose_database_bits_fail_only_when_the_folder_lets_others_in(
    tmp_path: Path, folder_mode: int, status: str
) -> None:
    state = tmp_path / "state"
    state.mkdir()
    database = state / "yakiire.db"
    database.write_bytes(b"")
    database.chmod(0o644)
    state.chmod(folder_mode)
    found = _telemetry(state)["db-modes"]
    assert found[0] == status
    assert "yakiire.db 0o644" in found[1]


def test_a_loose_database_behind_a_link_fails_in_a_closed_folder(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    target = tmp_path / "elsewhere.db"
    target.write_bytes(b"")
    target.chmod(0o644)
    (state / "yakiire.db").symlink_to(target)
    assert _telemetry(state)["db-modes"][0] == "fail"


def test_doctor_does_not_fail_after_an_ordinary_sync(home: Path) -> None:
    previous = os.umask(0o022)
    try:
        with ambient_allowed():
            assert CliRunner().invoke(app, ["sync"]).exit_code == 0
            report = CliRunner().invoke(app, ["doctor"])
    finally:
        os.umask(previous)
    assert report.exit_code == 0, report.output
    assert "db-modes" in report.output


@pytest.mark.parametrize("case", ["edited", "retargeted"])
def test_no_hint_of_a_drifted_record_sends_the_reader_to_install(tmp_path: Path, case: str) -> None:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    skill = dd.make_linked_skill(tmp_path / "scope", "demo")
    if case == "edited":
        (skill.canonical / "SKILL.md").write_text("# edited\n", encoding="utf-8")
    else:
        elsewhere, _ = ds.make_target(tmp_path / "elsewhere", skill.name)
        dd.retarget(skill.link, os.path.relpath(elsewhere, skill.link.parent))
    ds.write_install_state(state, [skill.row()])
    report = run_doctor(("install",), context=DoctorContext(home=state))
    drift = {str(item.check): item for item in report.results}["drift"]
    assert drift.status is (Status.WARN if case == "edited" else Status.FAIL)
    assert all("yakiire install" not in (item.hint or "") for item in report.results)


def test_doctor_refuses_a_gateway_url_in_config_yaml_as_an_unknown_key(home: Path) -> None:
    state = home / ".yakiire"
    state.mkdir(mode=0o700)
    (state / "config.yaml").write_text("mcp:\n  gateway_url: https://gateway.invalid\n")
    with ambient_allowed():
        report = run_doctor(("core",), context=DoctorContext())
    config_check = {str(item.check): item for item in report.results}["config"]
    assert config_check.status is Status.FAIL
    assert "mcp: unknown key" in config_check.message

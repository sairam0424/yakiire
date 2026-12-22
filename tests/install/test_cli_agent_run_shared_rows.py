"""The revocation check of `agent run` follows the folders the agent READS and the recorded hashes
(W9-G8, the second fix of the finding on W9-G4).

* SHARED FOLDERS: a skill folder under `<scope>/.agents/skills` is read by several agents, so a
  live row of ANOTHER agent whose target lies under a folder that this agent reads is checked too
  (a revoked codex copy stops `agent run opencode`). A row of an agent whose private folder this
  agent does not read is not asked.
* RECORDED HASHES: the revocation feed may list the hash a row RECORDED (`source_sha256`,
  `installed_sha256`) and not the bytes now on disk, so a copy whose bytes were edited after the
  install is still refused when one of its recorded hashes is revoked. The recorded hashes reach
  the gate as member hashes, the way the revocation wrapper of the library reads them.

The gate double decides by HASH, as the real revocation hook does, so a name table could not stand
in for it. No test can replace the test run: the same autouse fixture as `test_cli_agent_run`
turns every real exec path into the sentinel.
"""

import hashlib
import os
import shutil
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any, Final, NoReturn

import pytest

from tests.install.support import cli_world as cw
from tests.install.support import fixtures
from tests.install.support import flow_world as flow
from tests.install.support.agent_cli import AgentRig, make_rig, run_agent_app
from tests.install.support.audit import WriteAudit
from tests.install.support.cli_install_rig import live
from tests.install.support.cli_world import ExecSentinel
from tests.install.support.env import TempWorld
from yakiire.core import proc
from yakiire.install import cli_agent
from yakiire.install.cli_deps import EngineParts
from yakiire.install.errors import InstallError
from yakiire.install.gate import CandidateLike, GateOutcome, InstallGate, installer_source_hash
from yakiire.install.member_gate import MemberRevocationGate
from yakiire.install.plan_model import InstallPlan
from yakiire.install.seam import AgentId, InstalledRow, InstalledState
from yakiire.install.skillstore.hashroles import strict_folder_hash

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PLUGIN: Final = "tracing"
REAL_EXEC_NAMES: Final = (
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "execl",
    "execle",
    "execlp",
    "execlpe",
)
SHARED_READERS: Final = ("opencode", "cursor", "gemini")


def _refuse_real_exec(*args: Any, **kwargs: Any) -> NoReturn:
    raise ExecSentinel("a real exec function was reached")


@pytest.fixture(autouse=True)
def no_real_exec(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Every real exec path of this process stops with the sentinel instead of replacing the run."""
    for name in REAL_EXEC_NAMES:
        monkeypatch.setattr(os, name, _refuse_real_exec)
    defaults = proc.exec_replace.__kwdefaults__
    assert defaults is not None
    monkeypatch.setitem(defaults, "execvpe", _refuse_real_exec)
    yield


class HashRevokingGate(cw.RecordingGate):
    """Allows everything, except a candidate whose tree hash or member hash is in `revoked`."""

    def __init__(self) -> None:
        super().__init__()
        self.revoked: set[str] = set()

    def decide(self, candidate: CandidateLike) -> GateOutcome:
        allowed = super().decide(candidate)
        seen = {installer_source_hash(candidate), *getattr(candidate, "member_hashes", ())}
        hit = sorted(seen & self.revoked)
        if hit:
            return GateOutcome("deny", "revoked", observed={"revoked": hit[0]})
        return allowed


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _gate_of(rig: AgentRig) -> HashRevokingGate:
    assert isinstance(rig.gate, HashRevokingGate)
    return rig.gate


def _roots_of(rig: AgentRig) -> Any:
    return rig.deps.roots_for(None, None)


def _installed_copy(world: TempWorld, audit: WriteAudit) -> tuple[AgentRig, InstalledRow]:
    """A codex run that installed the skill folders of the plugin; the first row of them."""
    rig = make_rig(world, audit, ("codex",), plugins=(PLUGIN,), gate=HashRevokingGate())
    with pytest.raises(ExecSentinel):
        run_agent_app(rig.deps, "run", "codex")
    rows = [row for row in live(rig.chain) if row.mode == "skills-dir" and row.skill is not None]
    assert rows, "the codex run installs the skill folders of the plugin as copies"
    return rig, rows[0]


def _check(
    rig: AgentRig,
    rows: tuple[InstalledRow, ...],
    agent: AgentId,
    gate: InstallGate | None = None,
) -> None:
    """`_require_installed_not_revoked` over an empty plan and exactly these state rows."""
    deps = replace(
        flow.deps_of(rig.chain),
        gate=rig.gate if gate is None else gate,
        state_for=lambda: InstalledState(rows),
    )
    cli_agent._require_installed_not_revoked(InstallPlan((), ()), deps, agent, _roots_of(rig))


def _refused(
    rig: AgentRig,
    rows: tuple[InstalledRow, ...],
    agent: AgentId,
    gate: InstallGate | None = None,
) -> InstallError:
    with pytest.raises(InstallError) as caught:
        _check(rig, rows, agent, gate)
    assert str(caught.value).startswith("E_SECURITY_GATE:")
    return caught.value


def _with_recorded(row: InstalledRow, field: str, digest: str) -> InstalledRow:
    """The row with one of its two recorded hashes set to `digest`."""
    if field == "source_sha256":
        return replace(row, source_sha256=digest)
    return replace(row, installed_sha256=digest)


def _copy_under(first: InstalledRow, folder: Path) -> Path:
    target = folder / first.target_path.name
    shutil.copytree(first.target_path, target)
    return target


# --- 1. rows are chosen by the folders the agent reads -----------------------------------------


@pytest.mark.parametrize("reader", SHARED_READERS)
def test_a_revoked_row_of_another_agent_in_the_shared_folder_stops_the_start(
    world: TempWorld, write_audit: WriteAudit, reader: AgentId
) -> None:
    rig, first = _installed_copy(world, write_audit)
    assert first.agent == "codex"
    _gate_of(rig).revoked = {strict_folder_hash(first.target_path)}
    error = _refused(rig, (first,), reader)
    assert "revoked" in str(error)


def test_the_shared_folder_row_stops_the_start_through_the_command(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig = make_rig(world, write_audit, ("opencode",), gate=HashRevokingGate())
    catalog = rig.chain.catalog
    plugin = catalog.plugin(PLUGIN)
    assert plugin is not None
    skill = plugin.skills[0]
    home = _roots_of(rig).home
    target = home / ".agents" / "skills" / skill.name
    shutil.copytree(skill.path, target)
    row = InstalledRow(
        id="row-codex",
        scope="user",
        scope_root=home,
        agent="codex",
        kind="skill",
        marketplace=catalog.name,
        version="1",
        source_sha256=strict_folder_hash(target),
        installed_sha256=strict_folder_hash(target),
        mode="skills-dir",
        target_path=target,
        status="installed",
        plugin=PLUGIN,
        skill=skill.name,
    )
    _gate_of(rig).revoked = {strict_folder_hash(target)}

    def engine_for(roots: Any, choice: Any) -> EngineParts:
        parts = rig.deps.engine_for(roots, choice)
        deps = replace(parts.install_deps, state_for=lambda: InstalledState((row,)))
        return replace(parts, install_deps=deps)

    result = run_agent_app(replace(rig.deps, engine_for=engine_for), "run", "opencode")
    assert result.exit_code == 3, result.output
    assert "error: E_SECURITY_GATE:" in result.stderr
    assert rig.exec_double.calls == []


def test_a_row_under_a_private_folder_this_agent_does_not_read_is_not_asked(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig, first = _installed_copy(world, write_audit)
    home = _roots_of(rig).home
    _gate_of(rig).revoked = {strict_folder_hash(first.target_path)}
    claude_copy = _copy_under(first, home / ".claude" / "skills")
    private_copy = _copy_under(first, home / ".gemini" / "private")
    claude_row = replace(first, agent="claude-code", mode="symlink", target_path=claude_copy)
    private_row = replace(first, agent="gemini", target_path=private_copy)
    # codex reads `.agents/skills` only: neither folder is one it reads.
    _check(rig, (claude_row, private_row), "codex")
    # opencode reads `.claude/skills` too, so the claude copy is its business, the private one not.
    _refused(rig, (claude_row,), "opencode")
    _check(rig, (private_row,), "opencode")


def test_the_rows_of_the_agent_itself_are_still_checked_wherever_they_are(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig, first = _installed_copy(world, write_audit)
    home = _roots_of(rig).home
    _gate_of(rig).revoked = {strict_folder_hash(first.target_path)}
    own = replace(first, target_path=_copy_under(first, home / "somewhere" / "else"))
    _refused(rig, (own,), "codex")


# --- 2. the recorded hashes are asked of the revocation source too -----------------------------


@pytest.mark.parametrize("field", ["source_sha256", "installed_sha256"])
def test_a_revoked_recorded_hash_stops_the_start_whatever_the_disk_holds(
    world: TempWorld, write_audit: WriteAudit, field: str
) -> None:
    rig, first = _installed_copy(world, write_audit)
    recorded = _digest(f"recorded and revoked: {field}")
    assert recorded != strict_folder_hash(first.target_path)
    _gate_of(rig).revoked = {recorded}
    error = _refused(rig, (_with_recorded(first, field, recorded),), "codex")
    assert "revoked" in str(error)


def test_recorded_hashes_that_are_not_revoked_do_not_stop_the_start(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig, first = _installed_copy(world, write_audit)
    _gate_of(rig).revoked = {_digest("another digest")}
    _check(rig, (first,), "codex")
    # a recorded value that is no digest cannot be on a feed: it is left out, it never crashes.
    odd = replace(first, source_sha256="not-a-digest", installed_sha256="")
    _check(rig, (odd,), "codex")


@pytest.mark.parametrize("field", ["source_sha256", "installed_sha256"])
def test_a_revoked_recorded_hash_of_a_native_plugin_row_stops_the_start(
    world: TempWorld, write_audit: WriteAudit, field: str
) -> None:
    rig = make_rig(world, write_audit, ("claude-code",), plugins=(PLUGIN,), gate=HashRevokingGate())
    roots = _roots_of(rig)
    recorded = _digest(f"native plugin recorded: {field}")
    native = InstalledRow(
        id="row-native",
        scope="user",
        scope_root=roots.home,
        agent="claude-code",
        kind="plugin",
        marketplace=rig.chain.catalog.name,
        version="1",
        source_sha256="a" * 64,
        installed_sha256="b" * 64,
        mode="native",
        target_path=roots.home / "native-plugin",
        status="installed",
        plugin=PLUGIN,
    )
    _check(rig, (native,), "claude-code")
    _gate_of(rig).revoked = {recorded}
    _refused(rig, (_with_recorded(native, field, recorded),), "claude-code")


def test_the_recorded_hash_reaches_the_member_revocation_wrapper_of_the_library(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig, first = _installed_copy(world, write_audit)
    recorded = _digest("listed by the feed")
    asked: list[str] = []

    def listed(candidate: CandidateLike, digest: str) -> str | None:
        asked.append(digest)
        return digest if digest == recorded else None

    gate = MemberRevocationGate(cw.RecordingGate(), listed)
    _check(rig, (first,), "codex", gate)
    assert recorded not in asked
    error = _refused(rig, (replace(first, installed_sha256=recorded),), "codex", gate)
    assert "revoked" in str(error)
    assert recorded in asked


def test_a_revoked_recorded_hash_stops_the_run_although_the_disk_bytes_were_edited(
    world: TempWorld, write_audit: WriteAudit
) -> None:
    rig, first = _installed_copy(world, write_audit)
    (first.target_path / "tampered.txt").write_text("changed after the install\n", encoding="utf-8")
    on_disk = strict_folder_hash(first.target_path)
    assert on_disk not in {first.source_sha256, first.installed_sha256}
    _gate_of(rig).revoked = {first.installed_sha256}
    result = run_agent_app(rig.deps, "run", "codex")
    assert result.exit_code == 3, result.output
    assert "error: E_SECURITY_GATE:" in result.stderr
    assert len(rig.exec_double.calls) == 1

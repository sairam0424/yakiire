"""One state folder written by each lane of wave 2, for the cross-lane contracts.

Every step goes through the lane's own entry point: `market release publish` and `market sync`
(S02), the gate and `apply_plan` over the real adapters and recorder (S03), `lock add` (S12) and the
hook entry plus `telemetry rollup` (S05). Everything is under the temp tree. The Claude validator is
replaced, so no program named `claude` is started, and the release remote is a fake.
"""

import json
import os
import shutil
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import pytest
from typer.testing import CliRunner, Result

from tests.install.skillstore.persist_helpers import make_db
from tests.install.support import apply_world as aw
from tests.install.support.apply_scenarios import require_applied, run_plan, tokens_of
from tests.install.support.audit import WriteAudit
from tests.install.support.env import apply_world, build_world
from tests.market.support import gitrepo, prworld
from tests.market.support.fakeremote import FakeRemote
from tests.supplychain.lock_write_support import Session
from tests.support.trees import write_tree
from tests.telemetry.pipeline.support import set_user
from yakiire.cli import app
from yakiire.core.ids import UlidGenerator
from yakiire.core.lint import claude_validate
from yakiire.install.gate import GateCandidate, ScanGate
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.seam import AgentId
from yakiire.market.remote_port import RELEASE_REF
from yakiire.marketcli import cmd_release
from yakiire.marketcli import ports as market_ports
from yakiire.telemetry import hook

SKILL: Final = "healme"
SKILL_MD: Final = b"---\nname: healme\ndescription: d\ndisable-model-invocation: true\n---\nhello\n"
HEALME_FILES: Final = {"SKILL.md": SKILL_MD, "yakiire-evals/c1/case.yaml": b"x\n"}
USER_REF: Final = "person-one"
_WHEN: Final = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
NEXT_VERSION: Final = "9.0.0"
_CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_CONFIG_GLOBAL",
)


def cli(*args: str) -> Result:
    return CliRunner().invoke(app, list(args))


def ok(*args: str) -> str:
    """The standard output of a command that has to succeed."""
    result = cli(*args)
    assert result.exit_code == 0, (args, result.output, result.exception)
    return result.stdout


def publish_and_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, home: Path, *, next_version_of: str = ""
) -> Path:
    """S02: publish the `market-min` fixture and sync it into `home`; the checkout is returned.

    With `next_version_of`, a plugin name, that plugin is then released and synced a second time,
    a day later, as version `NEXT_VERSION`.
    """
    prworld.clean_ambient(monkeypatch)
    monkeypatch.delenv("DO_NOT_TRACK", raising=False)
    monkeypatch.delenv("YAKIIRE_TELEMETRY", raising=False)
    for name in _CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(
        claude_validate,
        "run_validate",
        lambda *args, **kwargs: claude_validate.ValidateOutcome("ok"),
    )
    root = prworld.copy_fixture(tmp_path / "market", "market-min")
    bare = gitrepo.make_repo(tmp_path)
    shutil.copytree(bare.git_dir, root / ".git")
    repo = replace(bare, git_dir=root / ".git")
    monkeypatch.setenv("HOME", repo.env["HOME"])
    files = {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and ".git" not in path.relative_to(root).parts
    }
    executable = tuple(name for name in files if os.access(root / name, os.X_OK))
    head = gitrepo.commit_files(repo, files, "market", _WHEN, (), executable=executable)
    tags = {}
    for path in root.glob("plugins/**/.claude-plugin/plugin.json"):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        tags[f"refs/tags/{manifest['name']}--v{manifest['version']}"] = head

    def release(refs: dict[str, str]) -> dict[str, str]:
        remote = FakeRemote(refs, local_tags=tags, is_ancestor=lambda *_: True)
        monkeypatch.setattr(cmd_release, "_remote", lambda run: remote)
        ok("market", "release", "publish", "--root", str(root))
        gitrepo.write_ref(repo, RELEASE_REF, remote.refs[RELEASE_REF])
        ok("market", "sync", "--path", str(root), "--home", str(home))
        return remote.refs

    refs = release({})
    if next_version_of:
        (path,) = [
            found
            for found in root.glob("plugins/**/.claude-plugin/plugin.json")
            if json.loads(found.read_text(encoding="utf-8"))["name"] == next_version_of
        ]
        manifest = {**json.loads(path.read_text(encoding="utf-8")), "version": NEXT_VERSION}
        path.write_text(json.dumps(manifest), encoding="utf-8")
        files[path.relative_to(root).as_posix()] = path.read_bytes()
        later = _WHEN + timedelta(days=1)
        head = gitrepo.commit_files(
            repo, files, "next version", later, (head,), executable=executable
        )
        tags[f"refs/tags/{next_version_of}--v{NEXT_VERSION}"] = head
        # a release is stamped with the clock, to the second: a day later is never the same stamp
        monkeypatch.setattr(market_ports, "_now", lambda: datetime.now(UTC) + timedelta(days=1))
        release(refs)
    return root


def healme_token(tree: Path) -> GateToken:
    """S03: the token the installer's gate, with the real scanner, issues for `tree`."""
    candidate = GateCandidate(
        kind="skill", name=SKILL, origin="market", tier="domain", tree=tree, version=None
    )
    (token,) = gate_to_tokens(ScanGate(), [candidate])
    return token


def install_healme(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    database: Path,
    tree: Path,
    agents: Sequence[AgentId] = ("codex",),
    plugin: str | None = None,
) -> tuple[GateToken, Path]:
    """S03: apply `tree` as `healme` into `database`; the token and the installed folder."""
    base = tmp_path / "s03"
    base.mkdir(exist_ok=True)
    built = build_world(base)
    apply_world(monkeypatch, built)
    world = aw.build_apply_world(built, WriteAudit(root=tmp_path.resolve()))
    db = make_db(database)
    world = replace(world, db=db, ids=UlidGenerator(db.clock))
    token = healme_token(tree)
    for agent in agents:
        planned = aw.skill_op(world, agent, SKILL, scope="user", plugin=plugin)
        op = replace(planned, source_sha256=token.source_sha256)
        require_applied(run_plan(world, [op], tokens_of(op, token), db=db))
    db.conn.close()
    return token, world.roots.scope_root("user") / ".agents" / "skills" / SKILL


def prepared_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, database: Path, tree: Path
) -> Callable[[], Any]:
    """S03: one install of `tree` made ready; calling it applies it and returns the report."""
    base = tmp_path / "s03-ready"
    base.mkdir()
    built = build_world(base)
    apply_world(monkeypatch, built)
    world = aw.build_apply_world(built, WriteAudit(root=tmp_path.resolve()))
    db = make_db(database)
    world = replace(world, db=db, ids=UlidGenerator(db.clock))
    token = healme_token(tree)
    planned = aw.skill_op(world, "codex", SKILL, scope="user")
    op = replace(planned, source_sha256=token.source_sha256)
    return lambda: run_plan(world, [op], tokens_of(op, token), db=db)


def healme_tree(folder: Path) -> Path:
    return write_tree(folder / SKILL, HEALME_FILES)


def lock_session(tmp_path: Path, cwd: Path, home: Path) -> Session:
    """S12: the `lock` group over `home`, with a scripted terminal and a recording sink."""
    base = tmp_path / "s12"
    base.mkdir(exist_ok=True)
    session = Session(base)
    session.home = home
    session.cwd = cwd
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    return session


def lock_add(session: Session, monkeypatch: pytest.MonkeyPatch, rel: str) -> Result:
    """S12: `lock add` of the folder `rel` below the session folder, approved by the person."""
    monkeypatch.chdir(session.cwd)
    return session.invoke("add", rel, "--origin", "acme", "--approve")


def telemetry_on(home: Path) -> None:
    """S05: `telemetry init` with an enabled identity, so install events are drained."""
    ok("telemetry", "init", "--home", str(home))
    set_user(home, USER_REF)


def activate(home: Path, skill: str, session: str) -> None:
    """The agent loads `skill` through its Skill tool and the hook of that name records it."""
    for event in ("PreToolUse", "PostToolUse"):
        payload = {
            "hook_event_name": event,
            "session_id": session,
            "tool_name": "Skill",
            "tool_use_id": f"toolu_{session}",
            "tool_input": {"skill": skill},
        }
        hook.run(json.dumps(payload).encode(), str(home), "claude-code", environ={})


def rollup(home: Path) -> None:
    """S05: drain the spool into the database (when there is one), then roll up."""
    if (home / "telemetry" / "spool").is_dir():
        ok("telemetry", "ingest", "--spool", "--home", str(home))
    ok("telemetry", "rollup", "--home", str(home))

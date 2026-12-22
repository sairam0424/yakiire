"""Scenario runners of the crash, heal and race cases of `apply_plan` (W8-U7).

Every runner builds its own `healme` trees under the temp world, drives the real `apply_plan` (real
roots, real schema, real recorder, real directory adapter) and returns what it observed (reports,
hashes, inodes, rows, event counts, folder listings) as plain data. The neutral tests of
`test_apply_heal.py` and the AT-named flows of U10 assert on those facts, so nothing is written
twice. The only doubles are the seams the code under test offers: the apply hooks, the device probe
of the jail, a recorder that raises, and the exclude recorder.

The hashes the tests compare with are restated here from the definition of the folder hash (sorted
relative names, an executable flag, the bytes) and never read back from the code under test.
"""

import errno
import hashlib
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

import pytest

from tests.install.skillstore.persist_helpers import Db, make_db
from tests.install.support import apply_world as aw
from tests.install.support.runner import FakeRunner
from tests.install.support.skills import write_tree
from yakiire.core.ids import UlidGenerator
from yakiire.install.adapters.base import AgentAdapter, DirectoryApplier
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.apply import ApplyContext, apply_plan
from yakiire.install.apply_report import ApplyReport
from yakiire.install.dir_applier import NO_HOOKS, ApplyHooks, JailFor
from yakiire.install.gate import GateCandidate
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.plan_model import InstallPlan
from yakiire.install.roots import Scope
from yakiire.install.seam import AGENT_IDS, AgentId, InstalledRow, InstallMode, OpKind, PlannedOp
from yakiire.install.state_file import StateFiles
from yakiire.install.store import InstallRecorder, RecordOutcome

SKILL: Final = "healme"
SKILL_MD: Final = "---\nname: healme\ndescription: d\ndisable-model-invocation: true\n---\nhello\n"
CASE_PATH: Final = "yakiire-evals/c1/case.yaml"
OVERLAY_PATH: Final = "agents/openai.yaml"
OVERLAY_TEXT: Final = "policy:\n  allow_implicit_invocation: false\n"
PHASES: Final = ("checked", "dest-moved", "dest-replaced", "old-removed")
OLD_SUFFIX: Final = ".old"
EXTRA_FILES: Final = {"notes.txt": "v2\n"}
THREAD_WAIT_S: Final = 30.0
BLOCK_PROBE_S: Final = 0.4
POLL_S: Final = 0.01
OLD_LEFTOVER_AGE_S: Final = 7200.0


# --- the folder hash, restated ----------------------------------------------------------------


def restated_hash(files: Mapping[str, bytes], executable: frozenset[str] = frozenset()) -> str:
    """sha256 over, for each file in byte order of its name: name, LF, flag 0 or 1, LF, content."""
    digest = hashlib.sha256()
    for rel in sorted(files, key=os.fsencode):
        flag = b"1" if rel in executable else b"0"
        digest.update(rel.encode("utf-8") + b"\n" + flag + b"\n" + files[rel])
    return digest.hexdigest()


def read_files(root: Path) -> tuple[dict[str, bytes], frozenset[str]]:
    """The regular files of `root` (relative name to bytes) and the names with an exec bit."""
    files: dict[str, bytes] = {}
    executable: set[str] = set()
    for folder, _, names in os.walk(root):
        for name in names:
            path = Path(folder) / name
            rel = path.relative_to(root).as_posix()
            files[rel] = path.read_bytes()
            if path.stat().st_mode & 0o111:
                executable.add(rel)
    return files, frozenset(executable)


def hash_of_dir(root: Path) -> str:
    files, executable = read_files(root)
    return restated_hash(files, executable)


@dataclass(frozen=True, slots=True)
class Oracle:
    """The two hashes the healme skill must bind, computed from its parts."""

    source: str
    installed: str


def oracle_of(extra: Mapping[str, str] | None = None, case: str = "x\n") -> Oracle:
    """Source: SKILL.md + the eval case; installed: SKILL.md + the overlay (extras in both)."""
    more = {name: text.encode() for name, text in (extra or {}).items()}
    source = {"SKILL.md": SKILL_MD.encode(), CASE_PATH: case.encode(), **more}
    installed = {"SKILL.md": SKILL_MD.encode(), OVERLAY_PATH: OVERLAY_TEXT.encode(), **more}
    return Oracle(restated_hash(source), restated_hash(installed))


# --- builders ---------------------------------------------------------------------------------


def healme_tree(work: Path, label: str, extra: Mapping[str, str] | None = None) -> Path:
    """The healme skill folder (every file 0644) under `work/label/healme`."""
    files = {"SKILL.md": SKILL_MD, CASE_PATH: "x\n", **(extra or {})}
    return write_tree(work / label / SKILL, files)


def healme_token(tree: Path) -> GateToken:
    candidate = GateCandidate(
        kind="skill", name=SKILL, origin="market", tier="domain", tree=tree, version=None
    )
    (token,) = gate_to_tokens(aw.AllowGate(), [candidate])
    return token


def healme_op(
    apply_world: aw.ApplyWorld,
    agent: AgentId,
    token: GateToken,
    *,
    scope: Scope = "user",
    op: OpKind = "install",
    mode: InstallMode = "skills-dir",
) -> PlannedOp:
    planned = aw.skill_op(apply_world, agent, SKILL, scope=scope, op=op, mode=mode)
    return replace(planned, source_sha256=token.source_sha256)


def tokens_of(op: PlannedOp, token: GateToken) -> dict[GateKey, GateToken]:
    return {key_of(op): token}


class FlakyRecorder(InstallRecorder):
    """The real recorder; its first `fail_times` record calls raise a database error."""

    def __init__(self, db: Db, state: StateFiles, fail_times: int = 0) -> None:
        super().__init__(db.store, db.events, state)
        self._fail_times = fail_times

    def record(
        self,
        op: PlannedOp,
        result: Any,
        rows: Sequence[InstalledRow],
        *,
        actor: str,
        dry_run: bool = False,
        native_skills: Mapping[str, str] | None = None,
    ) -> RecordOutcome:
        if self._fail_times > 0:
            self._fail_times -= 1
            raise sqlite3.OperationalError("disk I/O error")
        return super().record(
            op, result, rows, actor=actor, dry_run=dry_run, native_skills=native_skills
        )


def make_recorder(
    apply_world: aw.ApplyWorld, db: Db | None = None, *, fail_times: int = 0
) -> FlakyRecorder:
    chosen = db if db is not None else apply_world.db
    return FlakyRecorder(chosen, StateFiles(apply_world.world.yakiire_home), fail_times)


def adapters_for(applier: DirectoryApplier) -> Mapping[AgentId, AgentAdapter]:
    return {agent: SkillsDirAdapter(agent, FakeRunner(), applier=applier) for agent in AGENT_IDS}


def run_plan(
    apply_world: aw.ApplyWorld,
    ops: Sequence[PlannedOp],
    tokens: Mapping[GateKey, GateToken],
    *,
    recorder: InstallRecorder | None = None,
    hooks: ApplyHooks = NO_HOOKS,
    jail_for: JailFor | None = None,
    db: Db | None = None,
    ids: UlidGenerator | None = None,
) -> ApplyReport:
    """`apply_plan` over the real adapters and the real recorder of the world (or of `db`)."""
    chosen = db if db is not None else apply_world.db
    ctx = ApplyContext(
        roots=apply_world.roots,
        tokens=tokens,
        store=chosen.store,
        recorder=recorder if recorder is not None else make_recorder(apply_world, chosen),
        ids=ids if ids is not None else apply_world.ids,
        jail_for=jail_for if jail_for is not None else aw.jail_factory(apply_world.audit),
        exclude_writer=aw.new_recorder(),
        hooks=hooks,
    )
    return apply_plan(InstallPlan(tuple(ops)), adapters_for, chosen.conn, ctx=ctx)


# --- facts ------------------------------------------------------------------------------------


def statuses(report: ApplyReport) -> tuple[str, ...]:
    return tuple(outcome.status for outcome in report.outcomes)


def notes_of(report: ApplyReport, index: int) -> tuple[str, ...]:
    result = report.outcomes[index].result
    return result.notes if result is not None else ()


def action_of(report: ApplyReport, index: int) -> str | None:
    """The `action:<x>` note of an applied op (created, replaced, noop, adopted)."""
    return next((n for n in notes_of(report, index) if n.startswith("action:")), None)


def require_applied(report: ApplyReport) -> None:
    if report.exit_status != 0 or any(s != "applied" for s in statuses(report)):
        raise AssertionError(f"a setup install did not apply: {report}")


def dest_of(apply_world: aw.ApplyWorld, scope: Scope = "user") -> Path:
    return apply_world.roots.scope_root(scope) / ".agents" / "skills" / SKILL


def stage_entries(scope_root: Path) -> tuple[str, ...]:
    tmp = scope_root / ".yakiire" / "tmp"
    return tuple(sorted(entry.name for entry in tmp.iterdir())) if tmp.is_dir() else ()


def count_rows(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def snapshot_of(root: Path) -> tuple[tuple[str, int, bytes], ...]:
    """Every folder and file under `root`: name, permission bits, bytes (b'' for a folder)."""
    entries: list[tuple[str, int, bytes]] = []
    for folder, names, files in os.walk(root):
        for name in (*names, *files):
            path = Path(folder) / name
            data = path.read_bytes() if path.is_file() else b""
            entries.append((path.relative_to(root).as_posix(), path.stat().st_mode & 0o7777, data))
    return tuple(sorted(entries))


@dataclass(frozen=True, slots=True)
class Disk:
    """What one scope holds for the healme skill: folder, stage area, rows and events."""

    files: tuple[str, ...]
    inode: int | None
    tree_hash: str | None
    snapshot: tuple[tuple[str, int, bytes], ...]
    stage: tuple[str, ...]
    rows: tuple[InstalledRow, ...]
    events: int


def observe(apply_world: aw.ApplyWorld, scope: Scope = "user", db: Db | None = None) -> Disk:
    chosen = db if db is not None else apply_world.db
    dest = dest_of(apply_world, scope)
    present = dest.is_dir()
    return Disk(
        files=tuple(sorted(read_files(dest)[0])) if present else (),
        inode=dest.stat().st_ino if present else None,
        tree_hash=hash_of_dir(dest) if present else None,
        snapshot=snapshot_of(dest) if present else (),
        stage=stage_entries(apply_world.roots.scope_root(scope)),
        rows=tuple(sorted(chosen.store.installs(), key=lambda row: row.agent)),
        events=count_rows(chosen.conn, "ins_event"),
    )


# --- 1 and 2: heal by adoption, then the shared directory --------------------------------------


@dataclass(frozen=True, slots=True)
class HealFacts:
    tree: Path
    oracle: Oracle
    first: ApplyReport
    after_first: Disk
    second: ApplyReport
    after_second: Disk


def heal_by_adoption(apply_world: aw.ApplyWorld) -> HealFacts:
    """Install healme for codex with the first record raising, then run the same plan again."""
    tree = healme_tree(apply_world.work, "heal")
    token = healme_token(tree)
    op = healme_op(apply_world, "codex", token)
    tokens = tokens_of(op, token)
    flaky = make_recorder(apply_world, fail_times=1)
    first = run_plan(apply_world, [op], tokens, recorder=flaky)
    after_first = observe(apply_world)
    second = run_plan(apply_world, [op], tokens)
    return HealFacts(tree, oracle_of(), first, after_first, second, observe(apply_world))


@dataclass(frozen=True, slots=True)
class ShareFacts:
    oracle: Oracle
    before: Disk
    report: ApplyReport
    after: Disk
    link: Path
    link_target: str | None
    link_resolves_to_dest: bool


def share_directory(apply_world: aw.ApplyWorld) -> ShareFacts:
    """Install for codex, then for opencode (skills-dir) and claude-code (symlink)."""
    token = healme_token(healme_tree(apply_world.work, "share"))
    codex = healme_op(apply_world, "codex", token)
    tokens = tokens_of(codex, token)
    require_applied(run_plan(apply_world, [codex], tokens))
    before = observe(apply_world)
    ops = [
        healme_op(apply_world, "opencode", token),
        healme_op(apply_world, "claude-code", token, mode="symlink"),
    ]
    report = run_plan(apply_world, ops, tokens)
    link = apply_world.roots.scope_root("user") / ".claude" / "skills" / SKILL
    target = os.readlink(link) if link.is_symlink() else None
    resolves = os.path.realpath(link) == os.path.realpath(dest_of(apply_world))
    return ShareFacts(oracle_of(), before, report, observe(apply_world), link, target, resolves)


# --- 3: the scan-to-copy race -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CopyRaceFacts:
    scanned: str
    observed: str
    report: ApplyReport
    disk: Disk


def scan_to_copy_race(apply_world: aw.ApplyWorld, *, tamper: bool) -> CopyRaceFacts:
    """Install healme; with `tamper` a hook rewrites the eval case between the gate and the copy."""
    tree = healme_tree(apply_world.work, "race")
    token = healme_token(tree)
    op = healme_op(apply_world, "codex", token)

    def rewrite() -> None:
        (tree / CASE_PATH).write_text("y\n")

    hooks = ApplyHooks(after_gate=rewrite) if tamper else NO_HOOKS
    report = run_plan(apply_world, [op], tokens_of(op, token), hooks=hooks)
    return CopyRaceFacts(
        oracle_of().source, oracle_of(case="y\n").source, report, observe(apply_world)
    )


# --- 4: an interrupt at each swap phase ---------------------------------------------------------


@dataclass(frozen=True, slots=True)
class InterruptFacts:
    old: Oracle
    new: Oracle
    interrupted: bool
    after_interrupt: Disk
    rerun: ApplyReport
    final: Disk


def interrupt_at(apply_world: aw.ApplyWorld, phase: str) -> InterruptFacts:
    """Install v1, then update to v2 with a Ctrl-C at `phase` of the swap, then rerun the update."""
    first = healme_token(healme_tree(apply_world.work, "v1"))
    codex = healme_op(apply_world, "codex", first)
    require_applied(run_plan(apply_world, [codex], tokens_of(codex, first)))
    second = healme_token(healme_tree(apply_world.work, "v2", EXTRA_FILES))
    update = healme_op(apply_world, "codex", second, op="update")
    tokens = tokens_of(update, second)

    def stop(seen: str) -> None:
        if seen == phase:
            raise KeyboardInterrupt

    interrupted = False
    try:
        run_plan(apply_world, [update], tokens, hooks=ApplyHooks(on_phase=stop))
    except KeyboardInterrupt:
        interrupted = True
    after = observe(apply_world)
    rerun = run_plan(apply_world, [update], tokens)
    return InterruptFacts(
        oracle_of(), oracle_of(EXTRA_FILES), interrupted, after, rerun, observe(apply_world)
    )


# --- 5: the second os.replace fails -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReplaceFailureFacts:
    report: ApplyReport
    replace_calls: int
    before: Disk
    after: Disk


def second_replace_fails(
    apply_world: aw.ApplyWorld, monkeypatch: pytest.MonkeyPatch
) -> ReplaceFailureFacts:
    """Install v1, then update to v2 while the second `os.replace` of the swap raises EIO."""
    first = healme_token(healme_tree(apply_world.work, "v1"))
    codex = healme_op(apply_world, "codex", first)
    require_applied(run_plan(apply_world, [codex], tokens_of(codex, first)))
    second = healme_token(healme_tree(apply_world.work, "v2", EXTRA_FILES))
    update = healme_op(apply_world, "codex", second, op="update")
    before = observe(apply_world)
    real = os.replace
    calls: list[int] = []

    def flaky(*args: Any, **kwargs: Any) -> None:
        calls.append(len(calls) + 1)
        if len(calls) == 2:
            raise OSError(errno.EIO, "injected failure of the second replace")
        real(*args, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr(os, "replace", flaky)
        report = run_plan(apply_world, [update], tokens_of(update, second))
    return ReplaceFailureFacts(report, len(calls), before, observe(apply_world))


# --- 6: EXDEV for one op only -------------------------------------------------------------------


class SplitDevice:
    """A device probe that puts the stage area and the skills folder on two devices."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, fd: int) -> int:
        self.calls += 1
        device = os.fstat(fd).st_dev
        return device if self.calls % 2 == 1 else device + 1


@dataclass(frozen=True, slots=True)
class CrossDeviceFacts:
    report: ApplyReport
    failing_index: int
    user: Disk
    project: Disk


def cross_device(apply_world: aw.ApplyWorld, failing_scope: Scope) -> CrossDeviceFacts:
    """Install for codex (user scope) and opencode (project scope); one scope is split in two."""
    token = healme_token(healme_tree(apply_world.work, "exdev"))
    ops = [
        healme_op(apply_world, "codex", token, scope="user"),
        healme_op(apply_world, "opencode", token, scope="project"),
    ]
    probes: dict[Scope, Callable[[int], int]] = {failing_scope: SplitDevice()}
    report = run_plan(
        apply_world,
        ops,
        tokens_of(ops[0], token),
        jail_for=aw.jail_factory(apply_world.audit, probes),
    )
    failing = 0 if failing_scope == "user" else 1
    return CrossDeviceFacts(
        report, failing, observe(apply_world, "user"), observe(apply_world, "project")
    )


# --- 7: an undeletable leftover -----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LeftoverFacts:
    report: ApplyReport
    leftover: Path
    leftover_survived: bool
    disk: Disk


def undeletable_leftover(apply_world: aw.ApplyWorld) -> LeftoverFacts:
    """Plant an old ULID-named folder with no permissions in the stage area, then install."""
    scope_root = apply_world.roots.scope_root("user")
    area = scope_root / ".yakiire" / "tmp"
    area.mkdir(mode=0o700, parents=True)
    scope_root.joinpath(".yakiire").chmod(0o700)
    leftover = area / apply_world.ids.new()
    leftover.mkdir(mode=0o700)
    (leftover / "data.txt").write_text("stuck\n")
    long_ago = time.time() - OLD_LEFTOVER_AGE_S
    os.utime(leftover, (long_ago, long_ago))
    leftover.chmod(0)
    token = healme_token(healme_tree(apply_world.work, "stuck"))
    op = healme_op(apply_world, "codex", token)
    try:
        report = run_plan(apply_world, [op], tokens_of(op, token))
        survived = os.path.lexists(leftover)
    finally:
        leftover.chmod(0o700)
    return LeftoverFacts(report, leftover, survived, observe(apply_world))


# --- 8: two threads on the scope lock -----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ThreadRaceFacts:
    oracle: Oracle
    holder_in_lock: bool
    waiter_blocked: bool
    still_running: bool
    reports: Mapping[str, ApplyReport]
    errors: tuple[BaseException, ...]
    disk: Disk


def two_threads_race(apply_world: aw.ApplyWorld) -> ThreadRaceFacts:
    """Two threads install healme for two agents; the first holds the lock inside the swap."""
    token = healme_token(healme_tree(apply_world.work, "threads"))
    ops: dict[AgentId, PlannedOp] = {
        agent: healme_op(apply_world, agent, token) for agent in ("codex", "opencode")
    }
    tokens = tokens_of(ops["codex"], token)
    db_file = apply_world.world.root / "threads" / "race.db"
    make_db(db_file).conn.close()  # the schema first; each thread opens its own connection
    holding, release = threading.Event(), threading.Event()
    reports: dict[str, ApplyReport] = {}
    errors: list[BaseException] = []

    def hold(phase: str) -> None:
        if phase == "checked":
            holding.set()
            if not release.wait(timeout=THREAD_WAIT_S):
                raise TimeoutError("the race test never released the first install")

    def install(agent: AgentId, hooks: ApplyHooks) -> None:
        try:
            db = make_db(db_file)
            try:
                reports[agent] = run_plan(
                    apply_world,
                    [ops[agent]],
                    tokens,
                    hooks=hooks,
                    db=db,
                    ids=UlidGenerator(db.clock),
                )
            finally:
                db.conn.close()
        except BaseException as error:
            errors.append(error)

    first = threading.Thread(target=install, args=("codex", ApplyHooks(on_phase=hold)), daemon=True)
    second = threading.Thread(target=install, args=("opencode", NO_HOOKS), daemon=True)
    first.start()
    started = holding.wait(timeout=THREAD_WAIT_S)
    second.start()
    deadline = time.monotonic() + BLOCK_PROBE_S
    while second.is_alive() and time.monotonic() < deadline:
        time.sleep(POLL_S)
    blocked = started and second.is_alive()
    release.set()
    first.join(timeout=THREAD_WAIT_S)
    second.join(timeout=THREAD_WAIT_S)
    reader = make_db(db_file)
    try:
        disk = observe(apply_world, "user", reader)
    finally:
        reader.conn.close()
    return ThreadRaceFacts(
        oracle_of(),
        started,
        blocked,
        first.is_alive() or second.is_alive(),
        dict(reports),
        tuple(errors),
        disk,
    )

"""The gated directory applier: skills-dir and symlink ops through the one gated entry (W8).

`GatedDirectoryApplier` is the `adapters.base.DirectoryApplier` that `SkillsDirAdapter.apply`
hands an op to, so no adapter file is edited. For an `install`, `update` or `repair` op in mode
`skills-dir` it does, in this order:

1. looks the op's gate key up in the tokens `gate_plan` issued; a missing token is E_SECURITY_GATE
   (`no_gate_evidence`), never a skip, and nothing is written;
2. re-derives the skills root and the folder from the `Roots`, the scope and the skill name
   (`canonical_dir_of`); `op.targets` is never read, so a poisoned target is ignored, and an
   `op.scope_root` that is not the root of that scope is E_PATH_ESCAPE;
3. takes the scope lock around the sweep, the stage and the swap; a busy lock is a failed result,
   not an exception;
4. sweeps the stage leftovers of a crash once per scope and applier (a failed sweep is a note);
5. reads `recorded_sha256` from the store AT CALL TIME (the live rows of that folder), so a second
   agent on the shared folder finds the first agent's row and gets `noop` or `adopted`; the hash
   the folder holds now wins when a row of it recorded it, so a stale link row refuses nothing;
6. for mode `symlink`, looks at `.claude/skills/<name>` first (`links.check_link`, reads only):
   a foreign entry there is a failed result `E_TARGET_NOT_MANAGED` and no folder is placed, since
   no row would record it;
7. calls `gated_stage.install_gated`, the only caller of `stage_skill` and `install_staged`;
8. for mode `symlink`, links `.claude/skills/<name>` to the shared folder (`dir_links.link_claude`).
   A link that fails in any way, Ctrl-C included, takes back the folder step 7 created, never
   one that was there before (`dir_links.drop_created_folder`). The per-op install errors of
   steps 6 to 8 become a failed `OpResult`, as does a link folder that cannot be written, while
   E_SECURITY_GATE, every other E_PATH_ESCAPE and every `BaseException` (Ctrl-C after the swap
   unwound) pass to `apply_plan`;
9. for a project scope, rewrites the managed exclude block with the full sorted union of the live
   project skills plus this one (the writer is injected; the default is `write_exclude_block`). A
   writer that refuses or meets an OSError is a note: the folder is placed and its row recorded.

A `remove` op (W8-U5b) needs no token. It re-derives the scope root and the folder, requires the
op's stored target to be that path (E_PATH_ESCAPE `poisoned_target` before any write), removes the
Claude link of a `symlink` row, deletes the shared folder only when no other live row shares it
(`dir_links.rows_sharing_folder`, read from the store at that moment, so an earlier remove of the
batch counts once it is recorded) and rewrites the exclude block without the skills that no live
row owns any more. The last row deletes the folder only while it holds a tree some row of it
recorded; else, or when it cannot be hashed, the folder is moved to `.yakiire/removed` of the
scope root and the row is removed all the same (`force` deletes instead). An undeletable folder, a
move that fails or a foreign link is a failed result, not an exception.

Native and skip ops are refused with E_MODE_UNSUPPORTED (this applier writes folders). Recording
the row is the caller's job. Library code: no process start of its own and no environment read.
"""

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.errors import ConfigError
from yakiire.core.ids import UlidGenerator
from yakiire.install.adapters.base import AGENTS_SKILLS, CLAUDE_SKILLS, require_skill_name
from yakiire.install.apply_report import UNDELETABLE_REASONS, detail_notes, is_security_failure
from yakiire.install.dir_links import (
    DIR_MODES,
    apply_exclude,
    drop_created_folder,
    exclude_names,
    exclude_notes,
    installed_hashes,
    link_claude,
    remove_dir,
    rows_sharing_folder,
)
from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import FsJail
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken
from yakiire.install.gated_stage import GatedPlacement, install_gated
from yakiire.install.plan_model import op_key
from yakiire.install.reconcile import STORE_DIR
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import InstalledRow, OpResult, PlannedOp
from yakiire.install.skillstore.exclude_block import ExcludeResult
from yakiire.install.skillstore.links import check_link
from yakiire.install.skillstore.locks import acquire_lock
from yakiire.install.skillstore.stage import BeforeOpen
from yakiire.install.skillstore.swap import (
    KEEP_FAILED,
    KeepEdits,
    PhaseHook,
    current_hash,
    sweep_leftovers,
)
from yakiire.install.store import InstallStore

type ExcludeWriter = Callable[[Path, Sequence[str]], ExcludeResult]
type JailFor = Callable[[Scope, Path], FsJail]

LOCK_TIMEOUT_S: Final = 30.0
_WRITE_OPS: Final = frozenset({"install", "update", "repair"})
# The per-op failures an install answers with a failed result; every other error is the plan's.
_PER_OP_CODES: Final = frozenset(
    {
        "E_LOCAL_MODIFICATION",
        "E_TARGET_NOT_MANAGED",
        "E_CROSS_DEVICE",
        "E_SKILL_INVALID",
        "E_SYMLINK_IN_SKILL",
        "E_SKILL_TOO_LARGE",
        "E_NAME_COLLISION",
    }
)
# A removal that meets these is that op's failure; a poisoned target is never one of them.
_REMOVE_PER_OP_CODES: Final = frozenset({"E_TARGET_NOT_MANAGED", "E_CROSS_DEVICE"})
REASON_LOCK_BUSY: Final = "lock_busy"
REASON_NO_EVIDENCE: Final = "no_gate_evidence"
REASON_MISMATCH: Final = "target_mismatch"
REASON_NO_SCOPE: Final = "scope_unavailable"
REASON_BAD_NAME: Final = "bad_name"
REASON_PLAN_GATE_MISMATCH: Final = "plan_gate_mismatch"
NAME_SHOWN_CHARS: Final = 40


@dataclass(frozen=True, slots=True)
class ApplyHooks:
    """The test seams of one install: the swap phases and the two stage races (production: none)."""

    on_phase: PhaseHook | None = None
    after_gate: Callable[[], None] | None = None
    before_open: BeforeOpen | None = None


NO_HOOKS: Final = ApplyHooks()


def canonical_dir_of(op: PlannedOp, roots: Roots) -> Path:
    """The shared skill folder `<scope_root>/.agents/skills/<name>`, derived from `roots` only.

    `op.targets` is never read. Raises E_PATH_ESCAPE with `reason` `scope_unavailable` (a project
    op on a run without a project root), `target_mismatch` (the op's scope root is not the root
    of its scope) or `bad_name` (the skill is not a valid directory name).
    """
    scope_root = _scope_root_of(op, roots)
    return scope_root.joinpath(*STORE_DIR, _skill_name_of(op))


class GatedDirectoryApplier:
    """Writes the `skills-dir` ops of a plan, each only with its gate token (see the module)."""

    def __init__(
        self,
        roots: Roots,
        tokens: Mapping[GateKey, GateToken],
        jail_for: JailFor,
        ids: UlidGenerator,
        store: InstallStore,
        *,
        hooks: ApplyHooks = NO_HOOKS,
        force: bool = False,
        clock: Callable[[], float] = time.time,
        exclude_writer: ExcludeWriter | None = None,
        lock_timeout_s: float = LOCK_TIMEOUT_S,
    ) -> None:
        self._roots = roots
        self._tokens = tokens
        self._jail_for = jail_for
        self._ids = ids
        self._store = store
        self._hooks = hooks
        self._force = force
        self._clock = clock
        self._exclude_writer = exclude_writer
        self._lock_timeout_s = lock_timeout_s
        self._swept: set[tuple[Scope, Path]] = set()

    def apply(self, op: PlannedOp) -> OpResult:
        """Place the op's gated skill or remove its row's part; see the module text."""
        _require_supported(op)
        if op.op == "remove":
            return self._remove(op)
        token = self._tokens.get(key_of(op))
        if token is None:
            raise install_error(
                "E_SECURITY_GATE",
                f"{op.name} has no gate evidence: nothing was written",
                {"reason": REASON_NO_EVIDENCE, "item": op.skill or op.name},
            )
        scope_root = _scope_root_of(op, self._roots)
        name = _skill_name_of(op)
        _require_gated_tree(op, token, name)
        folder = scope_root.joinpath(*STORE_DIR, name)
        jail = self._jail_for(op.scope, scope_root)
        return self._run_locked(
            op, jail, lambda: self._apply_locked(op, token, jail, scope_root, folder)
        )

    def _run_locked(self, op: PlannedOp, jail: FsJail, action: Callable[[], OpResult]) -> OpResult:
        try:
            lock = acquire_lock(jail, timeout_s=self._lock_timeout_s)
        except InstallError as error:
            if error.details.get("reason") == REASON_LOCK_BUSY:
                return OpResult(op, False, error_code=error.code, notes=(REASON_LOCK_BUSY,))
            raise
        with lock:
            return action()

    def _apply_locked(
        self,
        op: PlannedOp,
        token: GateToken,
        jail: FsJail,
        scope_root: Path,
        folder: Path,
    ) -> OpResult:
        notes = self._sweep_once(jail, op.scope, scope_root)
        try:
            if op.mode == "symlink":
                _require_free_link(jail, folder.name)
            placement = install_gated(
                jail,
                token,
                token.source_sha256,
                skills_root=AGENTS_SKILLS,
                stage_id=self._ids.new(),
                recorded_sha256=self._recorded_sha256(scope_root, folder.name),
                force=self._force,
                on_phase=self._hooks.on_phase,
                after_gate=self._hooks.after_gate,
                before_open=self._hooks.before_open,
            )
        except InstallError as error:
            if error.code in _PER_OP_CODES:
                return OpResult(op, False, error_code=error.code, notes=(*notes, error.message))
            raise
        if op.mode != "symlink":
            return self._placed(op, placement, scope_root, notes)
        return self._linked(op, jail, placement, scope_root, folder.name, notes)

    def _linked(
        self,
        op: PlannedOp,
        jail: FsJail,
        placement: GatedPlacement,
        scope_root: Path,
        name: str,
        notes: tuple[str, ...],
    ) -> OpResult:
        """Link the placed folder for Claude; a failed link takes a folder it created back.

        Every failure of the link step does, Ctrl-C included. An error that passes on carries the
        name of a folder that could not be deleted as its own note, since it has no result.
        """
        try:
            link = link_claude(jail, name)
        except BaseException as error:
            left = drop_created_folder(jail, scope_root, name, placement.outcome.action)
            if not isinstance(error, InstallError) or is_security_failure(error):
                for note in left:
                    error.add_note(note)
                raise
            notes = (*notes, *left, *detail_notes(error.details), error.message)
            return OpResult(op, False, error_code=error.code, notes=notes)
        return self._placed(op, placement, scope_root, (*notes, f"link:{link}"))

    def _placed(
        self, op: PlannedOp, placement: GatedPlacement, scope_root: Path, notes: tuple[str, ...]
    ) -> OpResult:
        action = f"action:{placement.outcome.action}"
        extra = (op.skill,) if op.skill else ()
        exclude = self._write_exclude(op, scope_root, self._live_rows(), extra=extra)
        return OpResult(
            op,
            True,
            installed_sha256=placement.installed_sha256,
            notes=(*notes, action, *exclude),
        )

    def _sweep_once(self, jail: FsJail, scope: Scope, scope_root: Path) -> tuple[str, ...]:
        key = (scope, scope_root)
        if key in self._swept:
            return ()
        self._swept.add(key)
        try:
            sweep_leftovers(jail, now=self._clock())
        except InstallError as error:
            return (f"sweep-incomplete:{error.code}",)
        return ()

    def _remove(self, op: PlannedOp) -> OpResult:
        scope_root = _scope_root_of(op, self._roots)
        name = _skill_name_of(op)
        jail = self._jail_for(op.scope, scope_root)
        return self._run_locked(op, jail, lambda: self._remove_locked(op, jail, scope_root, name))

    def _remove_locked(self, op: PlannedOp, jail: FsJail, scope_root: Path, name: str) -> OpResult:
        here = op_key(op)
        live = self._live_rows()
        others = [row for row in rows_sharing_folder(scope_root, name, live) if row.key != here]
        keep = None
        if not self._force:
            keep = KeepEdits(installed_hashes(scope_root, name, self._all_rows()), self._ids.new())
        try:
            notes = remove_dir(
                jail,
                scope_root=scope_root,
                name=name,
                mode=op.mode,
                stored=op.targets,
                is_last_row=not others,
                keep=keep,
            )
        except InstallError as error:
            if _is_per_op_remove_failure(error):
                # No details field on a result: the reason and path travel as notes.
                notes = (*detail_notes(error.details), error.message)
                return OpResult(op, False, error_code=error.code, notes=notes)
            raise
        remaining = tuple(row for row in live if row.key != here)
        return OpResult(op, True, notes=(*notes, *self._write_exclude(op, scope_root, remaining)))

    def _live_rows(self) -> tuple[InstalledRow, ...]:
        return self._store.installs(include_removed=False)

    def _all_rows(self) -> tuple[InstalledRow, ...]:
        return self._store.installs(include_removed=True)

    def _recorded_sha256(self, scope_root: Path, name: str) -> str | None:
        """The installed hash an install may replace in this folder, read from the store now.

        None without a live row. A `symlink` row counts: its `target_path` is the link, but the
        folder it shares is the one. Such a row goes stale when another agent updates the folder,
        so the hash the folder holds wins when a row of it recorded that hash.
        """
        rows = self._all_rows()
        shared = rows_sharing_folder(scope_root, name, rows)
        if not shared:
            return None
        current = current_hash(scope_root.joinpath(*STORE_DIR, name))
        if current is not None and current in installed_hashes(scope_root, name, rows):
            return current
        return shared[0].installed_sha256

    def _write_exclude(
        self,
        op: PlannedOp,
        scope_root: Path,
        rows: Sequence[InstalledRow],
        *,
        extra: Sequence[str] = (),
    ) -> tuple[str, ...]:
        if op.scope != "project":
            return ()
        names = exclude_names(rows, scope_root, extra=extra)
        try:
            result, warning = apply_exclude(
                self._exclude_writer, scope_root, names, self._roots.home
            )
        except InstallError as error:
            return (f"exclude-block-failed:{error.code}",)
        except OSError as error:
            # The folder is already placed or removed: a raise here would lose its row.
            return (f"exclude-block-failed:{type(error).__name__}",)
        return exclude_notes(result, warning)


def _is_per_op_remove_failure(error: InstallError) -> bool:
    if error.code in _REMOVE_PER_OP_CODES or error.details.get(KEEP_FAILED):
        return True
    return error.code == "E_PATH_ESCAPE" and error.details.get("reason") in UNDELETABLE_REASONS


def _require_supported(op: PlannedOp) -> None:
    if op.mode in DIR_MODES and (op.op in _WRITE_OPS or op.op == "remove"):
        return
    raise install_error(
        "E_MODE_UNSUPPORTED",
        f"the directory applier does not write a {op.op} op in mode {op.mode}",
        {"op": op.op, "mode": op.mode},
    )


def _require_free_link(jail: FsJail, name: str) -> None:
    """Raise before anything is placed when the Claude link path holds an entry that is not ours."""
    check_link(jail, link_root=CLAUDE_SKILLS, canonical_root=AGENTS_SKILLS, name=name)


def _require_gated_tree(op: PlannedOp, token: GateToken, skill: str) -> None:
    """Refuse a token that is not the gated tree of this op's skill (hash or folder name)."""
    hash_differs = op.source_sha256 is not None and op.source_sha256 != token.source_sha256
    if hash_differs or Path(token.candidate.tree).name != skill:
        raise install_error(
            "E_SECURITY_GATE",
            f"{op.name} was gated at another tree than the plan names: nothing was written",
            {"reason": REASON_PLAN_GATE_MISMATCH, "item": skill},
        )


def _scope_root_of(op: PlannedOp, roots: Roots) -> Path:
    try:
        root = roots.scope_root(op.scope)
    except ConfigError as error:
        raise _escape(REASON_NO_SCOPE, f"this run has no {op.scope} scope root", op) from error
    if op.scope_root != root:
        raise _escape(REASON_MISMATCH, "the op's scope root is not the root of that scope", op)
    return root


def _skill_name_of(op: PlannedOp) -> str:
    shown = (op.skill or "")[:NAME_SHOWN_CHARS]
    if op.skill is None:
        raise _escape(REASON_BAD_NAME, f"{op.name!r} names no skill folder", op)
    try:
        return require_skill_name(op.skill)
    except InstallError as error:
        raise _escape(REASON_BAD_NAME, f"{shown!r} is not a valid skill name", op) from error


def _escape(reason: str, message: str, op: PlannedOp) -> InstallError:
    return install_error("E_PATH_ESCAPE", message, {"reason": reason, "scope": op.scope})

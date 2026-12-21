"""The gated directory applier: skills-dir installs through the one gated entry (S03 W8-U5a).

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
5. reads `recorded_sha256` from the store AT CALL TIME (the live row of that folder), so a second
   agent on the shared folder finds the first agent's row and gets `noop` or `adopted`;
6. calls `gated_stage.install_gated`, the only caller of `stage_skill` and `install_staged`;
7. maps the per-op install errors to a failed `OpResult`, and lets E_SECURITY_GATE, E_PATH_ESCAPE
   and every `BaseException` (Ctrl-C after the swap unwound) pass to `apply_plan`;
8. for a project scope, rewrites the managed exclude block with the full sorted union of the live
   project skills plus this one (the writer is injected; the default is `write_exclude_block`).

Mode `symlink` and `remove` ops are refused with E_MODE_UNSUPPORTED until W8-U5b replaces the
refusal; so are native and skip ops (this applier writes folders). Recording the row is the
caller's job. Library code: no process start of its own and no environment read.
"""

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core.errors import ConfigError
from yakiire.core.ids import UlidGenerator
from yakiire.install.adapters.base import AGENTS_SKILLS, require_skill_name
from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import FsJail
from yakiire.install.gate_plan import GateKey, key_of
from yakiire.install.gate_token import GateToken
from yakiire.install.gated_stage import GatedPlacement, install_gated
from yakiire.install.reconcile import STORE_DIR
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import OpResult, PlannedOp
from yakiire.install.skillstore.exclude_block import ExcludeResult, write_exclude_block
from yakiire.install.skillstore.locks import acquire_lock
from yakiire.install.skillstore.stage import BeforeOpen
from yakiire.install.skillstore.swap import PhaseHook, sweep_leftovers
from yakiire.install.store import InstallStore

type ExcludeWriter = Callable[[Path, Sequence[str]], ExcludeResult]
type JailFor = Callable[[Scope, Path], FsJail]

LOCK_TIMEOUT_S: Final = 30.0
_WRITE_OPS: Final = frozenset({"install", "update", "repair"})
_SKILLS_DIR_MODE: Final = "skills-dir"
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
        """Place the op's gated skill; see the module text for the order and the error rules."""
        _require_supported(op)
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
        try:
            lock = acquire_lock(jail, timeout_s=self._lock_timeout_s)
        except InstallError as error:
            if error.details.get("reason") == REASON_LOCK_BUSY:
                return OpResult(op, False, error_code=error.code, notes=(REASON_LOCK_BUSY,))
            raise
        with lock:
            return self._apply_locked(op, token, jail, scope_root, folder)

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
            placement = install_gated(
                jail,
                token,
                token.source_sha256,
                skills_root=AGENTS_SKILLS,
                stage_id=self._ids.new(),
                recorded_sha256=self._recorded_sha256(folder),
                force=self._force,
                on_phase=self._hooks.on_phase,
                after_gate=self._hooks.after_gate,
                before_open=self._hooks.before_open,
            )
        except InstallError as error:
            if error.code in _PER_OP_CODES:
                return OpResult(op, False, error_code=error.code, notes=(*notes, error.message))
            raise
        return self._placed(op, placement, scope_root, notes)

    def _placed(
        self, op: PlannedOp, placement: GatedPlacement, scope_root: Path, notes: tuple[str, ...]
    ) -> OpResult:
        action = f"action:{placement.outcome.action}"
        exclude = self._write_exclude(op, scope_root)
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

    def _recorded_sha256(self, folder: Path) -> str | None:
        """The installed hash of the live row of this folder, read from the store now."""
        live = [row for row in self._store.rows_for_target(folder) if row.status != "removed"]
        return live[0].installed_sha256 if live else None

    def _write_exclude(self, op: PlannedOp, scope_root: Path) -> tuple[str, ...]:
        if op.scope != "project" or op.skill is None:
            return ()
        names = sorted(
            {op.skill}
            | {
                row.skill
                for row in self._store.installs(include_removed=False)
                if row.scope == "project" and row.scope_root == scope_root and row.skill
            }
        )
        writer = self._exclude_writer or self._default_exclude
        try:
            result = writer(scope_root, names)
        except InstallError as error:
            return (f"exclude-block-failed:{error.code}",)
        return (f"exclude-block:{result.action}",)

    def _default_exclude(self, scope_root: Path, names: Sequence[str]) -> ExcludeResult:
        return write_exclude_block(scope_root, names, home=self._roots.home)


def _require_supported(op: PlannedOp) -> None:
    if op.op in _WRITE_OPS and op.mode == _SKILLS_DIR_MODE:
        return
    raise install_error(
        "E_MODE_UNSUPPORTED",
        f"the directory applier does not write a {op.op} op in mode {op.mode} yet",
        {"op": op.op, "mode": op.mode},
    )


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

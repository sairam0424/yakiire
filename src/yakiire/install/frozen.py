"""`--frozen` (spec 5.4, AT-S03-23 and AT-S03-28): the plan must change nothing and agree with
`lock.json`, and every planned item must verify against `skills.lock` by its SOURCE hash.

Both checks fail closed with `E_FROZEN_MISMATCH` (exit 5) and name the file in `details.file`. The
inputs are values: the parsed `lock.json` (`lock_from_document`) and a `LockVerifier` for
`skills.lock` (None when the file does not exist, which skips that check). A skipped item is not a
change and is not compared. `lock.json` carries one source hash per plugin entry, so the members
of a flattened plugin are checked for presence only; their per-skill hash is bound by `skills.lock`.
In a run inside a project a user-scope item is looked up in the state folder's `lock.json` first
(`LockSnapshot.user_lock`) and then in the project's.
"""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final

from yakiire.install.errors import InstallError, install_error
from yakiire.install.plan_model import CHANGE_OPS, DRIFTED_NOTE, InstallPlan
from yakiire.install.roots import Scope
from yakiire.install.seam import LockVerifier, PlannedOp

LOCK_JSON: Final = "lock.json"
SKILLS_LOCK: Final = "skills.lock"
LOCK_VERSION: Final = 1
_HEX_RE: Final = re.compile(r"[0-9a-f]{64}")
_KINDS: Final = ("plugin", "skill")


def _mismatch(file: str, reason: str, **details: object) -> InstallError:
    return install_error(
        "E_FROZEN_MISMATCH",
        f"{file} does not match the plan ({reason})",
        {"file": file, "reason": reason, **details},
    )


def _no_installed() -> Mapping[str, str]:
    return MappingProxyType({})


@dataclass(frozen=True, slots=True)
class LockEntry:
    """One entry of `lock.json`: the source hash and the installed hash of each agent."""

    kind: str
    name: str
    marketplace: str
    source_sha256: str
    installed: Mapping[str, str] = field(default_factory=_no_installed)


@dataclass(frozen=True, slots=True)
class LockSnapshot:
    entries: tuple[LockEntry, ...] = ()
    # read when a user-scope item is looked up; only a run inside a project has one
    user_lock: Callable[[], "LockSnapshot | None"] | None = field(default=None, compare=False)

    def find(
        self, kind: str, name: str, marketplace: str, scope: Scope | None = None
    ) -> LockEntry | None:
        if scope == "user" and self.user_lock is not None:
            state = self.user_lock()
            found = None if state is None else state.find(kind, name, marketplace)
            if found is not None:
                return found
        return next(
            (
                entry
                for entry in self.entries
                if (entry.kind, entry.name, entry.marketplace) == (kind, name, marketplace)
            ),
            None,
        )


def _text(value: object, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise _mismatch(LOCK_JSON, f"malformed:{what}")
    return value


def _hash(value: object, what: str) -> str:
    if not isinstance(value, str) or _HEX_RE.fullmatch(value) is None:
        raise _mismatch(LOCK_JSON, f"malformed:{what}")
    return value


def _installed(agents: object) -> Mapping[str, str]:
    if not isinstance(agents, Mapping):
        raise _mismatch(LOCK_JSON, "malformed:agents")
    found: dict[str, str] = {}
    for agent, row in agents.items():
        if not isinstance(agent, str) or not isinstance(row, Mapping):
            raise _mismatch(LOCK_JSON, "malformed:agents")
        if "installedSha256" in row:
            found[agent] = _hash(row["installedSha256"], "installedSha256")
    return MappingProxyType(found)


def _entry(item: object) -> LockEntry:
    if not isinstance(item, Mapping):
        raise _mismatch(LOCK_JSON, "malformed:entry")
    kind = _text(item.get("kind"), "kind")
    if kind not in _KINDS:
        raise _mismatch(LOCK_JSON, "malformed:kind")
    return LockEntry(
        kind,
        _text(item.get("name"), "name"),
        _text(item.get("marketplace"), "marketplace"),
        _hash(item.get("sourceSha256"), "sourceSha256"),
        _installed(item.get("agents", {})),
    )


def lock_from_document(document: object) -> LockSnapshot:
    """The entries of a parsed `lock.json`; anything malformed is a frozen mismatch."""
    if not isinstance(document, Mapping):
        raise _mismatch(LOCK_JSON, "malformed:document")
    version = document.get("lockVersion")
    if isinstance(version, bool) or version != LOCK_VERSION:
        raise _mismatch(LOCK_JSON, "malformed:lockVersion")
    entries = document.get("entries")
    if not isinstance(entries, list):
        raise _mismatch(LOCK_JSON, "malformed:entries")
    return LockSnapshot(tuple(_entry(item) for item in entries))


def lock_key(op: PlannedOp) -> str:
    """The `skills.lock` key of a planned op: `skill:<name>@<mk>`, else `<kind>:<name>@<mk>`."""
    if op.skill is not None:
        return f"skill:{op.skill}@{op.marketplace}"
    return f"{op.kind}:{op.name}@{op.marketplace}"


def _is_flattened_member(op: PlannedOp) -> bool:
    return op.plugin is not None and op.skill is not None


def _check_changes(ops: tuple[PlannedOp, ...]) -> None:
    for op in ops:
        if op.op in CHANGE_OPS:
            raise _mismatch(LOCK_JSON, f"planned_{op.op}", item=lock_key(op))
        if DRIFTED_NOTE in op.notes:
            raise _mismatch(LOCK_JSON, "drifted", item=lock_key(op))


def _check_entry(op: PlannedOp, entry: LockEntry | None) -> None:
    if entry is None:
        raise _mismatch(LOCK_JSON, "not_in_lock", item=lock_key(op))
    if _is_flattened_member(op):
        return
    if op.source_sha256 != entry.source_sha256:
        raise _mismatch(LOCK_JSON, "source_sha256_differs", item=lock_key(op))
    recorded = entry.installed.get(op.agent)
    if recorded is not None and op.installed_sha256 not in (None, recorded):
        raise _mismatch(LOCK_JSON, "installed_sha256_differs", item=lock_key(op))


def _check_lock_json(ops: tuple[PlannedOp, ...], lock: LockSnapshot | None) -> None:
    _check_changes(ops)
    if not ops:
        return
    if lock is None:
        raise _mismatch(LOCK_JSON, "absent")
    for op in ops:
        _check_entry(op, lock.find(op.kind, op.name, op.marketplace, op.scope))


def _check_skills_lock(ops: tuple[PlannedOp, ...], verifier: LockVerifier) -> None:
    """Every item with a source hash is asked in plan order. `absent` means the lock records
    nothing for this key, so the next item is still compared; any other status that is not
    `match` fails closed at once. Each item is asked under its own key and never under another
    (a member under `skill:`, never under its plugin's `plugin:` key)."""
    for op in ops:
        if op.source_sha256 is None:
            continue
        status = verifier.check(lock_key(op), op.source_sha256)
        if status == "absent":
            continue
        if status != "match":
            raise _mismatch(SKILLS_LOCK, status, item=lock_key(op))


def verify_frozen(
    plan: InstallPlan, lock: LockSnapshot | None, verifier: LockVerifier | None
) -> None:
    """Raise `E_FROZEN_MISMATCH` unless `plan` is all noops that both lock files confirm."""
    ops = tuple(op for op in plan.ops if op.op != "skip")
    _check_lock_json(ops, lock)
    if verifier is not None:
        _check_skills_lock(ops, verifier)

"""Gate a whole plan before any write: one candidate per distinct item, one token per candidate.

`gate_plan` is the first step of the apply path (S03 invariants I1, I4 and I5). It turns the
change ops of a plan (install, update, repair) into gate candidates, runs them through
`gate_token.gate_to_tokens` (which decides every candidate before it asks one question and
raises E_SECURITY_GATE, exit 3, for a deny or an unanswered ask), and checks that the hash each
token proves is the hash the planner put on every op of that item. Nothing is written here.

* Skills are gated one by one (D-3 option 3). A skills-dir or symlink op gates ITS skill folder,
  built as `gate.candidate_of(catalog.skill_item(skill))` from the catalog that is passed in. That
  catalog must be the capped one (`layers.merge_layers_capped`): the tier the gate judges is the
  tier of the plugin in it. The tree is the skill folder of that catalog, never anything from
  `op.targets`, so a poisoned target row cannot choose what is scanned.
* A native Claude op gates the plugin tree as a `MemberCandidate`: the strict hash of every skill
  folder rides along, so the revocation gate sees the members too (D-5, install side).
* One token per `GateKey`, whatever the agent: the same skill for Claude and Codex is gated once.
  The key never reads `op.kind`: a flattened plugin skill op has kind `plugin`.
* A token whose hash is not the planned hash is E_SECURITY_GATE `plan_gate_mismatch`; an op whose
  hash came from an experiment arm trips it on purpose (out of scope for this wave).

Pure: the only reads are the hashes of the catalog's folders, through the catalog and the gate.
"""

from typing import Final, NamedTuple

import yakiire.install.gate as install_gate
from yakiire.core.folderhash import HashRefused
from yakiire.install.catalog_model import Catalog, CatalogSkill
from yakiire.install.errors import InstallError, install_error
from yakiire.install.gate import Asker, CandidateLike, InstallGate
from yakiire.install.gate_token import GateToken, gate_to_tokens
from yakiire.install.member_gate import MemberCandidate, members_of
from yakiire.install.plan_model import InstallPlan
from yakiire.install.seam import PlannedOp
from yakiire.install.skillstore.hashroles import refusal_of

GATED_OPS: Final = frozenset({"install", "update", "repair"})
NATIVE_MODE: Final = "native"
PLAN_GATE_MISMATCH: Final = "plan_gate_mismatch"


class GateKey(NamedTuple):
    """What one gate decision is about: a skill folder (with its plugin) or a native plugin."""

    kind: str
    marketplace: str
    name: str
    plugin: str | None


def key_of(op: PlannedOp) -> GateKey:
    """The gate key of an op; it branches on the mode and never on `op.kind` (I5).

    A native op is the whole plugin; every other mode is one skill folder, and the plugin it came
    from stays in the key, so two plugins that ship a skill of one name are two keys.
    """
    if op.mode == NATIVE_MODE:
        return GateKey("plugin", op.marketplace, op.plugin or op.name, None)
    if op.skill is None:
        raise ValueError(f"a {op.mode} op of {op.name!r} names no skill folder to gate")
    return GateKey("skill", op.marketplace, op.skill, op.plugin)


def gate_plan(
    plan: InstallPlan,
    catalog: Catalog,
    gate: InstallGate,
    asker: Asker | None = None,
    *,
    override: Asker | None = None,
) -> dict[GateKey, GateToken]:
    """One token per distinct key of the change ops, or E_SECURITY_GATE before any write.

    Ops of kind noop, skip and remove need no gate. The candidates are built in plan order, one
    per key, and gated together: a deny on any key stops the run before a question is put. Every
    op of a key must carry the hash its token proves.
    """
    changes = tuple(op for op in plan.ops if op.op in GATED_OPS)
    firsts: dict[GateKey, PlannedOp] = {}
    for op in changes:
        firsts.setdefault(key_of(op), op)
    candidates = [_candidate_of(catalog, key, op) for key, op in firsts.items()]
    tokens = gate_to_tokens(gate, candidates, asker, override=override)
    issued = dict(zip(firsts, tokens, strict=True))
    for op in changes:
        _require_planned_hash(op, issued[key_of(op)])
    return issued


def _candidate_of(catalog: Catalog, key: GateKey, op: PlannedOp) -> CandidateLike:
    if key.kind == "plugin":
        return _plugin_candidate(catalog, key, op)
    return _skill_candidate(catalog, _skill_of(catalog, key, op))


def _skill_candidate(catalog: Catalog, skill: CatalogSkill) -> CandidateLike:
    """The gate candidate of one skill folder of the catalog that was passed in."""
    return install_gate.candidate_of(catalog.skill_item(skill))


def _plugin_candidate(catalog: Catalog, key: GateKey, op: PlannedOp) -> MemberCandidate:
    plugin = catalog.plugin(key.name)
    if plugin is None:
        raise _mismatch(op, "not_in_catalog")
    return MemberCandidate(
        kind="plugin",
        name=plugin.name,
        origin=catalog.name,
        tier=plugin.tier,
        tree=plugin.path,
        version=plugin.version,
        member_hashes=members_of(plugin),
    )


def _skill_of(catalog: Catalog, key: GateKey, op: PlannedOp) -> CatalogSkill:
    """The one skill folder the op is about; anything else is a plan that is not this catalog's."""
    if key.plugin is not None:
        owner = catalog.plugin(key.plugin)
        found = () if owner is None else tuple(s for s in owner.skills if s.name == key.name)
    else:
        named = catalog.skills_named(key.name)
        planned = tuple(s for s in named if _catalog_hash(catalog, s) == op.source_sha256)
        # a lone skill of that name is gated even when the planned hash is not its hash: the
        # hash check after the gate then refuses the op (an experiment-arm hash trips here)
        found = planned or (named if len(named) == 1 else ())
    if len(found) != 1:
        raise _mismatch(op, "not_in_catalog" if not found else "ambiguous_skill")
    return found[0]


def _catalog_hash(catalog: Catalog, skill: CatalogSkill) -> str:
    try:
        return catalog.source_sha256(skill)
    except HashRefused as exc:
        raise refusal_of(exc) from exc


def _require_planned_hash(op: PlannedOp, token: GateToken) -> None:
    if op.source_sha256 != token.source_sha256:
        raise _mismatch(op, "hash_differs", planned=op.source_sha256, scanned=token.source_sha256)


def _mismatch(op: PlannedOp, cause: str, **extra: object) -> InstallError:
    item = op.skill if op.skill is not None and op.mode != NATIVE_MODE else op.plugin or op.name
    details: dict[str, object] = {
        "reason": PLAN_GATE_MISMATCH,
        "cause": cause,
        "item": item,
        "marketplace": op.marketplace,
        "agent": op.agent,
        "op": op.op,
        **extra,
    }
    return install_error(
        "E_SECURITY_GATE",
        f"{item} was planned for a different tree than the one the gate saw ({cause})",
        details,
    )

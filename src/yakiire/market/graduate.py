"""Graduation of one plugin: a pure directory move plus one evidence file, as a commit object.

`core.proc` has no row for `git mv`, `add`, `commit` or `branch` (blocker B2), so a tier move is
built in the object database with the tree editor of `gittree` and committed with
`GitRunner.commit_tree`. No ref is written, nothing is pushed and no working tree is touched: the
caller publishes the returned commit by id and opens the pull request from `MoveCommit.branch`.

- `plan_tier_move(record, to_tier, *, area=None)` is pure. It names the two folders of the move
  (`plugins/<tier>/<name>`, or `plugins/domain/<area>/<name>`) and refuses the same tier, a domain
  target without an area, an area for any other target and a record whose path does not match its
  tier. The plugin name must be the folder name (the manifest of a plugin that has none is a
  `MoveError`).
- `commit_tier_move(...)` is shared with demotion. Everything that needs no process is checked
  first (the result against the kind and the direction, the evidence against the record, the
  stamp, the evidence file itself). Then one commit is built on `base_commit`: the `ls_tree` of
  the base with every entry of the plugin folder re-pathed (modes and object ids are untouched, so
  the folder hash does not change and the move is pure) plus the evidence file of `evidence_write`.
  Its payload is `gate_evidence.build_graduation_payload` with the digest of the BASE
  configuration the caller gives, `evaluated_at` is `now` as `YYYY-MM-DDTHH:MM:SSZ`, and the
  message is `<kind>: move <plugin> from <from> to <to>`.
- `graduate_plugin(...)` evaluates the gates of the target tier and refuses a plugin that does not
  pass unless a reason is given.

Refusals are `MoveError` (the move does not fit the tree) or `EvidenceError` (the evidence does
not fit the record, or its file already exists), both exit code 2, with a text that names a rule
and never a value. The preconditions at the base are: the source folder holds at least one file,
neither the destination folder nor the evidence path exists, and a domain target has its
`AREA.yaml`.

PROPOSALS (the spec is silent, recorded for the PR body):
- A graduation that passes only with a reason records `passed: false` in the file; the reason is
  checked but NOT written, because the strict reader of M2 holds a `reason` for a demotion only
  and `render_evidence_file` refuses it for a graduation. CI V9 still refuses an upward move whose
  file says `passed: false`, so the override produces a pull request the CI will not accept.
- `graduate_plugin` takes an optional `budget` (the always-on listing, A4) that the spec
  signature does not carry; it is read for the always-on target only.
- `MoveCommit.evidence_sha256` is the BARE 64-hex digest (the form of every database hash); the
  file itself holds `sha256:` plus that digest.
- A domain target needs `plugins/domain/<area>/AREA.yaml` at the base, so a move never creates
  the `area-missing` issue of discovery.
"""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Final, Literal

from yakiire.market.config_model import MarketConfig
from yakiire.market.errors import EvidenceError
from yakiire.market.evidence_write import REASON_MAX_CHARS, evidence_path, render_evidence_file
from yakiire.market.gate_evidence import build_graduation_payload
from yakiire.market.gate_models import AlwaysOnBudget, GateEvidence, GateResult
from yakiire.market.gates import evaluate_gates
from yakiire.market.git_port import GitRunner, Identity, TreeEntry
from yakiire.market.gittree import MoveError, MoveKind, TreeEditor, move_branch_name
from yakiire.market.layout import (
    AREA_FILE_NAME,
    AREA_NAME_MAX,
    MK_KEBAB,
    PLUGIN_NAME_MAX,
    PLUGINS_DIR,
)
from yakiire.market.models import TIER_RANK, PluginRecord, Tier

__all__ = [
    "MoveCommit",
    "TierMovePlan",
    "commit_tier_move",
    "graduate_plugin",
    "plan_tier_move",
]

type MoveWord = Literal["graduation", "demotion"]

STAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
HASH_PREFIX: Final = "sha256:"
_BRANCH_KIND: Final[dict[MoveWord, MoveKind]] = {"graduation": "graduate", "demotion": "demote"}


@dataclass(frozen=True, slots=True)
class TierMovePlan:
    """The two folders of a tier move; `area` is set for a domain target only."""

    plugin: str
    from_tier: Tier
    to_tier: Tier
    src_path: str
    dst_path: str
    area: str | None


@dataclass(frozen=True, slots=True)
class MoveCommit:
    """The commit object of a tier move; nothing is published and no ref is written.

    `evidence_sha256` is the bare digest; the file holds `sha256:` plus it.
    """

    plan: TierMovePlan
    base_commit: str
    commit: str
    tree: str
    branch: str
    evidence_path: str
    evidence_sha256: str
    message: str


def _is_kebab(text: str, limit: int) -> bool:
    return len(text) <= limit and MK_KEBAB.fullmatch(text) is not None


def _folder(tier: Tier, area: str | None, name: str) -> str:
    if tier is not Tier.DOMAIN:
        return f"{PLUGINS_DIR}/{tier.value}/{name}"
    if area is None or not _is_kebab(area, AREA_NAME_MAX):
        raise MoveError("a domain folder needs a kebab-case area")
    return f"{PLUGINS_DIR}/{tier.value}/{area}/{name}"


def _target_area(to_tier: Tier, area: str | None) -> str | None:
    if to_tier is Tier.DOMAIN:
        if area is None:
            raise MoveError("a move into the domain tier needs an area")
        return area
    if area is not None:
        raise MoveError("only a move into the domain tier takes an area")
    return None


def plan_tier_move(record: PluginRecord, to_tier: Tier, *, area: str | None = None) -> TierMovePlan:
    """The folders of moving `record` to `to_tier`: pure, nothing is read or written.

    Raises `MoveError` for a record without a manifest name equal to its folder name, a move that
    keeps the tier, a domain target without an area, an area for another target, a hostile area
    or plugin name, and a record whose path is not the folder of its own tier.
    """
    name = record.name
    if name is None or name != record.dir_name or not _is_kebab(name, PLUGIN_NAME_MAX):
        raise MoveError("a move needs a plugin whose manifest name is its folder name")
    if record.tier is to_tier:
        raise MoveError("a move needs two different tiers")
    target_area = _target_area(to_tier, area)
    source = _folder(record.tier, record.area, name)
    if record.path != source:
        raise MoveError("plugin path does not match its tier")
    return TierMovePlan(
        plugin=name,
        from_tier=record.tier,
        to_tier=to_tier,
        src_path=source,
        dst_path=_folder(to_tier, target_area, name),
        area=target_area,
    )


def _stamp(now: datetime) -> str:
    if now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    return now.astimezone(UTC).strftime(STAMP_FORMAT)


def _bare(text: str) -> str:
    return text.removeprefix(HASH_PREFIX)


def _check_graduation_path(from_tier: Tier, to_tier: Tier) -> None:
    """A graduation moves up, and a plugin enters always-on from core only.

    The always-on gates take the plugin to be core already: C1 (age) is not asked again and A1
    (tenure) reads the time the plugin entered its CURRENT tier, so a domain plugin would pass
    with its domain time counted as core tenure (a security review). The rule is structural, not
    a gate, so a reason that overrides failed gates does not lift it.
    """
    if TIER_RANK[to_tier] <= TIER_RANK[from_tier]:
        raise MoveError("a graduation moves a plugin up")
    if to_tier is Tier.ALWAYS_ON and from_tier is not Tier.CORE:
        raise MoveError("a plugin enters always-on from core only")


def _check_direction(kind: MoveWord, plan: TierMovePlan) -> None:
    if kind == "graduation":
        _check_graduation_path(plan.from_tier, plan.to_tier)
    elif TIER_RANK[plan.to_tier] > TIER_RANK[plan.from_tier]:
        raise MoveError("a demotion moves a plugin down")


def _check_subject(
    kind: MoveWord, result: GateResult, record: PluginRecord, ev: GateEvidence, plan: TierMovePlan
) -> None:
    """The result fits the kind and the target, and the evidence is about this very plugin."""
    if result.kind != kind:
        raise MoveError(f"the gate result is not a {kind}")
    if result.target is not plan.to_tier:
        raise MoveError("the gate result targets another tier")
    _check_direction(kind, plan)
    if ev.plugin != plan.plugin:
        raise EvidenceError("evidence plugin is not the plugin to move")
    if ev.version != record.version:
        raise EvidenceError("evidence version is not the version of the plugin")
    if record.content_hash is None or _bare(ev.content_hash) != _bare(record.content_hash):
        raise EvidenceError("evidence content_hash differs from the plugin content")
    if ev.current_tier is not record.tier:
        raise EvidenceError("evidence current_tier differs from the tier of the plugin")


def _is_inside(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder + "/")


def _check_base(entries: Sequence[TreeEntry], plan: TierMovePlan, evidence: str) -> None:
    """The preconditions at the base commit; the first process has already answered."""
    paths = [entry.path for entry in entries]
    if not any(path.startswith(plan.src_path + "/") for path in paths):
        raise MoveError("source folder is empty at the base commit")
    if any(_is_inside(path, plan.dst_path) for path in paths):
        raise MoveError("destination folder exists at the base commit")
    if any(_is_inside(path, evidence) for path in paths):
        raise EvidenceError("evidence file already exists at the base commit")
    area_file = f"{PLUGINS_DIR}/{Tier.DOMAIN.value}/{plan.area}/{AREA_FILE_NAME}"
    if plan.to_tier is Tier.DOMAIN and area_file not in paths:
        raise MoveError("area does not exist at the base commit")


def _repath(entries: Sequence[TreeEntry], plan: TierMovePlan) -> tuple[TreeEntry, ...]:
    """The entries with the plugin folder moved: only the path changes, never a mode or an id."""
    prefix = plan.src_path + "/"
    return tuple(
        replace(entry, path=plan.dst_path + entry.path[len(plan.src_path) :])
        if entry.path.startswith(prefix)
        else entry
        for entry in entries
    )


def commit_tier_move(
    *,
    kind: MoveWord,
    result: GateResult,
    git: GitRunner,
    editor: TreeEditor,
    base_commit: str,
    record: PluginRecord,
    ev: GateEvidence,
    to_tier: Tier,
    area: str | None,
    config_sha256: str,
    now: datetime,
    identity: Identity,
    reason: str | None,
) -> MoveCommit:
    """One commit on `base_commit` that moves the plugin folder and adds its evidence file.

    The parent is the commit `base_commit` resolves to. `config_sha256` is the digest of the BASE
    configuration. `reason` is written for a demotion only (see the module text). No ref is
    written and nothing is pushed.
    """
    stamp = _stamp(now)
    plan = plan_tier_move(record, to_tier, area=area)
    _check_subject(kind, result, record, ev, plan)
    payload = build_graduation_payload(result, ev, config_sha256=config_sha256, evaluated_at=stamp)
    rendered = render_evidence_file(payload, reason=reason if kind == "demotion" else None)
    evidence = evidence_path(plan.plugin, plan.from_tier, plan.to_tier, stamp)
    branch = move_branch_name(
        _BRANCH_KIND[kind], plan.plugin, plan.from_tier.value, plan.to_tier.value
    )
    base = git.rev_parse(base_commit)
    entries = git.ls_tree(base)
    _check_base(entries, plan, evidence)
    tree = editor.rebuild(_repath(entries, plan), {evidence: rendered.data})
    message = f"{kind}: move {plan.plugin} from {plan.from_tier.value} to {plan.to_tier.value}"
    commit = git.commit_tree(tree, [base], message, identity=identity, when=now)
    return MoveCommit(
        plan=plan,
        base_commit=base,
        commit=commit,
        tree=tree,
        branch=branch,
        evidence_path=evidence,
        evidence_sha256=rendered.sha256,
        message=message,
    )


def _override_reason(reason: str | None) -> str | None:
    """The reason of an override when it is printable text of 1 to 280 characters; else refused."""
    if reason is None:
        return None
    if not reason.strip() or len(reason) > REASON_MAX_CHARS or not reason.isprintable():
        raise MoveError(f"reason must be printable text of 1 to {REASON_MAX_CHARS} characters")
    return reason


def graduate_plugin(
    *,
    git: GitRunner,
    editor: TreeEditor,
    base_commit: str,
    record: PluginRecord,
    ev: GateEvidence,
    cfg: MarketConfig,
    to_tier: Tier,
    area: str | None = None,
    config_sha256: str,
    now: datetime,
    identity: Identity,
    reason: str | None = None,
    budget: AlwaysOnBudget | None = None,
) -> MoveCommit:
    """The graduation commit of `record` to `to_tier`; the gates must pass unless a reason is given.

    A graduation moves a plugin up, and into always-on from core only (`MoveError` otherwise).
    `config_sha256` is the digest of the base configuration (`cfg` is that configuration; the
    gates are read from it).
    """
    _check_graduation_path(record.tier, to_tier)
    chosen = _override_reason(reason)
    result = evaluate_gates(to_tier, ev, cfg, now=now, budget=budget)
    if not result.passed and chosen is None:
        raise MoveError("the graduation gates did not pass; a reason is needed to override them")
    return commit_tier_move(
        kind="graduation",
        result=result,
        git=git,
        editor=editor,
        base_commit=base_commit,
        record=record,
        ev=ev,
        to_tier=to_tier,
        area=area,
        config_sha256=config_sha256,
        now=now,
        identity=identity,
        reason=chosen,
    )

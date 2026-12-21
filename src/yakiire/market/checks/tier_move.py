"""MK-019 tier move (S02 section 5.8): a plugin changes tier only with evidence.

What the check reads is `ctx.changes` (the plugins a pull request adds or moves), `ctx.diff_paths`
(which files are new), the head checkout (the evidence file) and the base view (the plugin as it
was). With no base nothing is a move and nothing is reported, and no skipped entry is added.

A MOVE is a `moved` change whose tier at head differs from its tier at the base. For each one:

- V1: exactly one NEW file (status `A`, not an edited one) must sit under `graduations/<plugin>/`;
  none or several is an error. The file is read from the head checkout with `safe_io`, through no
  link, and parsed; a file that cannot be read or parsed is a finding, never a crash.
- V2..V9: `evidence.verify_evidence`, judged with `ctx.cfg`, which is the BASE configuration, so a
  `yakiire.market.yaml` weakened in the same pull request cannot loosen its own gates (V5; MK-024
  adds the info that the file changed). `now` is the clock of the ports and the author is the one
  of `ctx.pr`. For an always-on target the always-on budget is the base always-on listing plus the
  candidate. An extra edit changes the content hash and fails V3, so it is not a pure move.

A plugin first appearing in `core` or `always-on` (an `added` change) is allowed only when its name
is in `tiers.<tier>.direct_add_allowlist` of the base configuration.

PROPOSAL (the critic's note on U17/U18; labelled for the PR body): a move that keeps the tier and
changes only the area (lateral) needs no evidence file, so this check says nothing about it. MK-010
purity, MK-016 CODEOWNERS and MK-005 still apply to it. A destination with an invalid layout never
becomes a `moved` change (MK-001 reports it).

This module is pure: it reads one file below the head checkout, through `safe_io`.
"""

from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Final

from yakiire.market.ci_model import BaseView, CheckContext
from yakiire.market.config_model import tier_settings
from yakiire.market.errors import EvidenceError
from yakiire.market.evidence import MAX_EVIDENCE_BYTES, TierMove, parse_evidence, verify_evidence
from yakiire.market.gate_models import AlwaysOnBudget
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.report import ChangedPlugin, CheckFinding, Severity, finding
from yakiire.market.safe_io import (
    REASON_MISSING,
    REASON_NOT_REGULAR,
    REASON_TOO_LARGE,
    UnsafeFile,
    read_regular_file,
)

__all__ = ["CHECK_ID", "GRADUATIONS_DIR", "TierMoveCheck"]

CHECK_ID: Final = "MK-019"
GRADUATIONS_DIR: Final = "graduations"

_REFUSALS: Final[Mapping[str, str]] = {
    REASON_MISSING: "it is missing",
    REASON_TOO_LARGE: "it is larger than the allowed size",
}
_NOT_PLAIN: Final = "it is not a plain readable file"
_FIX_EVIDENCE: Final = (
    "Generate the evidence for the move and add it as one new file under graduations/<plugin>/ "
    "in the same pull request, without any other change to the plugin."
)
_FIX_ALLOWLIST: Final = (
    "Add the plugin to a domain area and graduate it with evidence, or ask the platform owners "
    "to list it in tiers.<tier>.direct_add_allowlist on the base branch first."
)


def _error(
    message: str, *, plugin: str, path: str | None = None, fix: str = _FIX_EVIDENCE
) -> CheckFinding:
    return finding(CHECK_ID, Severity.ERROR, message, plugin=plugin, path=path, fix=fix)


def _new_files(ctx: CheckContext, name: str) -> tuple[str, ...]:
    """The files the diff ADDS below `graduations/<name>/`, sorted; an edited file is not new."""
    prefix = f"{GRADUATIONS_DIR}/{name}/"
    return tuple(
        sorted(
            entry.path
            for entry in ctx.diff_paths
            if entry.status == "A" and entry.path.startswith(prefix)
        )
    )


def _edited_files(ctx: CheckContext, name: str) -> int:
    prefix = f"{GRADUATIONS_DIR}/{name}/"
    return sum(
        1 for entry in ctx.diff_paths if entry.status != "A" and entry.path.startswith(prefix)
    )


def _wrong_file_count(ctx: CheckContext, name: str, found: int) -> CheckFinding:
    count = "none" if found == 0 else str(found)
    text = (
        f"a tier move needs exactly one new evidence file under graduations/{name}/, found {count}"
    )
    if _edited_files(ctx, name):
        text += "; an existing file that is edited does not count"
    return _error(f"{text} (V1)", plugin=name)


def _read_evidence(ctx: CheckContext, rel: str) -> bytes:
    """The bytes of the evidence file at head; refuses a link on the way and a non-plain file."""
    parts = rel.split("/")
    walk = ctx.root
    for part in parts[:-1]:
        walk = walk / part
        if walk.is_symlink():
            raise UnsafeFile(REASON_NOT_REGULAR, "a folder on the path is a link")
    return read_regular_file(ctx.root.joinpath(*parts), max_bytes=MAX_EVIDENCE_BYTES)


def _budget(view: BaseView, head: PluginRecord) -> AlwaysOnBudget:
    """The always-on listing at the base plus the candidate."""
    return AlwaysOnBudget(
        existing_skills=view.always_on_skill_count,
        existing_listing_chars=view.always_on_listing_chars,
        candidate_skills=len(head.skills),
        candidate_listing_chars=head.listing_chars,
    )


def _judge(
    ctx: CheckContext,
    view: BaseView,
    move: TierMove,
    head: PluginRecord,
    base: PluginRecord,
    path: str,
) -> tuple[CheckFinding, ...]:
    if head.content_hash is None or base.content_hash is None:
        text = "the plugin content hash is missing at head or base (V3)"
        return (_error(text, plugin=move.plugin),)
    try:
        raw = _read_evidence(ctx, path)
    except UnsafeFile as refusal:
        why = _REFUSALS.get(refusal.reason, _NOT_PLAIN)
        return (_error(f"the evidence file cannot be read: {why} (V1)", plugin=move.plugin),)
    try:
        evidence = parse_evidence(raw)
    except EvidenceError as refusal:
        return (_error(f"the evidence file is not valid: {refusal} (V1)", plugin=move.plugin),)
    budget = _budget(view, head) if move.to_tier is Tier.ALWAYS_ON else None
    return verify_evidence(
        evidence,
        move=move,
        base_cfg=ctx.cfg,
        head_hash=head.content_hash,
        base_hash=base.content_hash,
        head_version=head.version or "",
        now=ctx.ports.clock(),
        pr_author=None if ctx.pr is None else ctx.pr.author,
        budget=budget,
    )


def _check_move(
    ctx: CheckContext, view: BaseView, head: PluginRecord | None, change: ChangedPlugin
) -> tuple[CheckFinding, ...]:
    base = view.plugins.get(change.name)
    if head is None or base is None or base.tier is change.tier:
        return ()
    move = TierMove(change.name, base.tier, change.tier)
    files = _new_files(ctx, change.name)
    if len(files) != 1:
        return (_wrong_file_count(ctx, change.name, len(files)),)
    path = files[0]
    return tuple(replace(item, path=path) for item in _judge(ctx, view, move, head, base, path))


def _direct_add(ctx: CheckContext, change: ChangedPlugin) -> tuple[CheckFinding, ...]:
    if change.tier is Tier.DOMAIN:
        return ()
    if change.name in tier_settings(ctx.cfg, change.tier).direct_add_allowlist:
        return ()
    tier = change.tier.value
    text = (
        f"{change.name} is new in the {tier} tier and tiers.{tier}.direct_add_allowlist "
        "of the base config does not list it"
    )
    return (_error(text, plugin=change.name, path=change.path, fix=_FIX_ALLOWLIST),)


class TierMoveCheck:
    """MK-019: a tier move carries valid evidence and a direct add is on the allowlist."""

    @property
    def id(self) -> str:
        """The rule id, MK-019."""
        return CHECK_ID

    @property
    def name(self) -> str:
        """A short name for the rule."""
        return "tier-move"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        """The findings of every move and every direct add of the pull request."""
        view = ctx.base_view
        if view is None:
            return ()
        heads = {record.path: record for record in ctx.plugins}
        found: list[CheckFinding] = []
        for change in ctx.changes:
            if change.change == "added":
                found.extend(_direct_add(ctx, change))
            elif change.change == "moved":
                found.extend(_check_move(ctx, view, heads.get(change.path), change))
        return tuple(found)

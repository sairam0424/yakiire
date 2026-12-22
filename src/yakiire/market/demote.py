"""Demotion of one plugin: the pure move of `graduate`, one tier down, as a commit object.

A demotion is the same commit as a graduation seen from above: the plugin folder is re-pathed in
the tree of the base commit (modes and object ids untouched, so the folder hash does not change)
and one evidence file of kind `demotion` is added. `demote_plugin` builds nothing itself: it checks
what is particular to a demotion and hands the rest to `graduate.commit_tier_move`, so the
preconditions at the base, the pure-move guarantee, the branch name
(`yakiire/demote-<plugin>-<from>-to-<to>`) and the no-push rule are the ones of graduation. No ref
is written, nothing is pushed and no working tree is touched (blocker B2 of the contract).

- The target must be below the tier of the plugin (`MoveError` for the same tier or a higher one,
  before any git call). A move into the domain tier needs an area and a move into any other tier
  takes none, as for a graduation.
- The triggers are `demotion.evaluate_demotion(ev, cfg, now=now)`, and its target is the tier ONE
  below the tier of the evidence, so a move that skips a tier is refused by the shared check
  (the CI check V6 would refuse such a file as well).
- `auto=True` is the demotion of a fired trigger: it needs `evaluate_demotion(...).passed`, else
  `MoveError("no trigger fired")`, and the file carries the trigger rows with `passed` true.
- `auto=False` is the manual demotion: it needs a `reason` of 1 to 280 printable characters and
  the file carries it under the key `reason` (V9 of M2 accepts a demotion that has a reason and
  no fired trigger; the rows then say `passed` false, exactly as the evaluation found them).

Refusals are `MoveError` or `EvidenceError`, both exit code 2, with a text that names a rule and
never a value.

PROPOSALS (the spec is silent, recorded for the PR body):
- An automatic demotion that is also given a reason validates it and records it in the file; it
  does not need one.
- A reason that is not printable text of 1 to 280 characters is a `MoveError` here (the writer
  of `evidence_write` would refuse it as an `EvidenceError` later), so the refusal comes before
  any git call.
"""

from datetime import datetime

from yakiire.market.config_model import MarketConfig
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.evidence_write import REASON_MAX_CHARS
from yakiire.market.gate_models import GateEvidence
from yakiire.market.git_port import GitRunner, Identity
from yakiire.market.gittree import MoveError, TreeEditor
from yakiire.market.graduate import MoveCommit, commit_tier_move
from yakiire.market.models import TIER_RANK, PluginRecord, Tier

__all__ = ["demote_plugin"]


def _reason_of(reason: str | None, *, auto: bool) -> str | None:
    """The reason to record: printable text of 1 to 280 characters; required for a manual move."""
    if reason is None:
        if auto:
            return None
        raise MoveError("a manual demotion needs a reason")
    if not reason.strip() or len(reason) > REASON_MAX_CHARS or not reason.isprintable():
        raise MoveError(f"reason must be printable text of 1 to {REASON_MAX_CHARS} characters")
    return reason


def demote_plugin(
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
    auto: bool = False,
) -> MoveCommit:
    """The demotion commit of `record` to `to_tier`; see the module text for both modes.

    `config_sha256` is the digest of the base configuration (`cfg` is that configuration; the
    triggers are read from it). Raises `ValueError` for a naive `now`, as every evaluation does.
    """
    if TIER_RANK[to_tier] >= TIER_RANK[record.tier]:
        raise MoveError("a demotion moves a plugin down")
    chosen = _reason_of(reason, auto=auto)
    result = evaluate_demotion(ev, cfg, now=now)
    if auto and not result.passed:
        raise MoveError("no trigger fired")
    return commit_tier_move(
        kind="demotion",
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

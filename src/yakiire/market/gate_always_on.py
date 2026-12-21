"""The five always-on gate rows A1..A5 of S02 5.7, one pure function each.

An always-on plugin is held to the core rows C2..C12 with the always-on overrides (see
`yakiire.market.gate_rows`) and, on top of those, to the five rows built here: its tenure in the
core tier (A1), a streak of high quality weeks (A2), its reach among active users (A3), the
always-on listing budget with the candidate added (A4) and, when the tier asks for it, a passed
canary (A5). The gates come from `effective_gates(cfg, Tier.ALWAYS_ON)`; a core view of the gates
has no value for A1..A3, and a row asked for one raises `ValueError`, as `c1_age` does.

The rows read no file, no clock and no configuration. A row records what it saw under `observed`
and what it was held to under `threshold`, with the keys of the contract, and `passed` is a pure
function of those two mappings, so the V6 check of S02 5.8 recomputes it from a stored row alone.
The week of A2 is stored as its ISO date text, so the row is plain data and goes to canonical JSON
as it is.

PROPOSAL (the spec has no number or wording for these, they are DERIVED and tested as such):
- A2 `weeks` is the length of the run of good weeks that ends at the newest week; the gate holds
  when it reaches `consecutive_weeks`, which is the same as the newest `consecutive_weeks` weeks
  all being good and exactly seven days apart. A week is good when its composite is known, at or
  above `quality_min_composite`, and not provisional. The signals reader refuses a week listed
  twice, so every `week_start` is unique here.
- A3 with no active user has no share (`share` None) and fails.
- A4 with no budget input fails with the observed reason `no budget input`: the evidence of 4.2
  carries no budget, so the caller must supply one.
"""

from datetime import date, datetime, timedelta
from typing import Final

from yakiire.market.config_model import EffectiveGates
from yakiire.market.gate_models import AlwaysOnBudget, GateEvidence, GateRow, WeeklyQuality
from yakiire.market.gate_rows import _whole_days

__all__ = [
    "ALWAYS_ON_ROW_IDS",
    "NO_BUDGET_REASON",
    "a1_tenure",
    "a2_quality_streak",
    "a3_reach",
    "a4_budget",
    "a5_canary",
]

ALWAYS_ON_ROW_IDS: Final = ("A1", "A2", "A3", "A4", "A5")
NO_BUDGET_REASON: Final = "no budget input"  # A4 observed when the caller has no budget to give
ONE_WEEK: Final = timedelta(days=7)


def a1_tenure(ev: GateEvidence, gates: EffectiveGates, now: datetime) -> GateRow:
    """A1 tenure: at least `min_core_tenure_days` since the plugin entered the core tier."""
    minimum = gates.min_core_tenure_days
    if minimum is None:
        raise ValueError("A1 is not evaluated for a tier without min_core_tenure_days")
    tenure_days = _whole_days(now, ev.tier_entered_at)
    return GateRow(
        "A1",
        "tenure",
        tenure_days >= minimum,
        {"tenure_days": tenure_days},
        {"min_core_tenure_days": minimum},
    )


def _is_good(week: WeeklyQuality, floor: float) -> bool:
    return week.composite is not None and not week.provisional and week.composite >= floor


def _streak(ordered_newest_first: list[WeeklyQuality], floor: float) -> int:
    """How many good weeks, each exactly seven days after the one before, end at the newest."""
    streak = 0
    later: date | None = None
    for week in ordered_newest_first:
        if not _is_good(week, floor):
            break
        if later is not None and later - week.week_start != ONE_WEEK:
            break
        streak += 1
        later = week.week_start
    return streak


def a2_quality_streak(ev: GateEvidence, gates: EffectiveGates) -> GateRow:
    """A2 quality streak: the newest `consecutive_weeks` weekly scores are all good and adjacent.

    The stored weeks may come in any order; they are sorted by `week_start` here. Fewer weeks than
    asked for, a gap of more than seven days, a provisional week and a composite below the floor
    all end the streak.
    """
    needed = gates.quality_consecutive_weeks
    if needed is None:
        raise ValueError("A2 is not evaluated for a tier without quality_consecutive_weeks")
    floor = gates.quality_min_composite
    newest_first = sorted(ev.weekly_quality, key=lambda week: week.week_start, reverse=True)
    weeks = _streak(newest_first, floor)
    newest_week = newest_first[0].week_start.isoformat() if newest_first else None
    return GateRow(
        "A2",
        "quality streak",
        weeks >= needed,
        {"weeks": weeks, "newest_week": newest_week},
        {"consecutive_weeks": needed, "min_composite": floor},
    )


def a3_reach(ev: GateEvidence, gates: EffectiveGates) -> GateRow:
    """A3 reach: the users of the plugin are at least `reach_min_share_28d` of the active users.

    With no active user the share is undefined (None) and the row fails.
    """
    minimum = gates.reach_min_share_28d
    if minimum is None:
        raise ValueError("A3 is not evaluated for a tier without reach_min_share_28d")
    users = ev.usage.users_28d
    active = ev.usage.active_users_28d
    share = users / active if active > 0 else None
    return GateRow(
        "A3",
        "reach",
        share is not None and share >= minimum,
        {"users_28d": users, "active_users_28d": active, "share": share},
        {"min_share_28d": minimum},
    )


def a4_budget(
    gates: EffectiveGates,
    budget: AlwaysOnBudget | None,
    *,
    max_skills: int,
    max_chars: int,
) -> GateRow:
    """A4 budget: MK-020 still holds once the candidate is added to the always-on listing.

    `max_skills` and `max_chars` are the `max_skills` and `listing_budget_chars` of the always-on
    `TierSettings`; they are not part of `EffectiveGates`. `gates` is taken for the uniform
    signature of the rows. Without a budget the row fails and says why instead of guessing.
    """
    threshold = {"max_skills": max_skills, "listing_budget_chars": max_chars}
    if budget is None:
        return GateRow("A4", "budget", False, {"reason": NO_BUDGET_REASON}, threshold)
    skills_total = budget.existing_skills + budget.candidate_skills
    chars_total = budget.existing_listing_chars + budget.candidate_listing_chars
    return GateRow(
        "A4",
        "budget",
        skills_total <= max_skills and chars_total <= max_chars,
        {"skills_total": skills_total, "chars_total": chars_total},
        threshold,
    )


def a5_canary(ev: GateEvidence, gates: EffectiveGates) -> GateRow:
    """A5 canary: a passed canary when `require_canary` is on; with it off the row always passes."""
    required = gates.require_canary
    canary_passed = ev.canary_passed
    return GateRow(
        "A5",
        "canary",
        not required or canary_passed is True,
        {"canary_passed": canary_passed},
        {"require_canary": required},
    )

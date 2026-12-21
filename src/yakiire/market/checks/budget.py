"""MK-020 always-on-budget (S02 section 5.5): the always-on listing stays inside its budget.

The check is evaluated when a selected plugin is always-on, or when `--all` was given. It then
counts ALL always-on plugins at head (`ctx.plugins`, not only the selected ones: a plugin the pull
request leaves alone still takes room in the listing):

- `skills_total` is the number of skills they hold and `chars_total` the sum of their
  `listing_chars`;
- ERROR: the verdict of the gate row A4 of M1 (`gate_always_on.a4_budget`) says the budget does not
  hold, that is `skills_total > max_skills` or `chars_total > listing_budget_chars`. The check does
  not repeat that comparison; it asks the row, so MK-020 and the gate A4 cannot drift apart. One
  finding is written for each limit the totals break;
- WARN: `chars_total > listing_warn_chars` while the characters are inside the budget. PROPOSAL
  where the spec is silent: an error on the characters replaces the warn, so one measurement gives
  one finding.

The limits are read from the JUDGING configuration (`ctx.cfg`, the base configuration when there is
a base), so a pull request cannot raise its own budget and pass in the same change.

This module is pure: it reads the records and the configuration and nothing else.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.core.errors import ConfigError
from yakiire.market.ci_model import CheckContext
from yakiire.market.config_model import effective_gates, tier_settings
from yakiire.market.gate_always_on import a4_budget
from yakiire.market.gate_models import AlwaysOnBudget
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = ["CHECK_ID", "AlwaysOnTotals", "BudgetCheck", "always_on_totals"]

CHECK_ID: Final = "MK-020"
LISTING_PATH: Final = "plugins/always-on"
_FIX: Final = (
    "Shorten the skill descriptions of the always-on plugins, drop skills, or move a plugin to "
    "the core tier."
)
_FIX_WARN: Final = (
    "Shorten the skill descriptions of the always-on plugins before the budget is hit."
)


@dataclass(frozen=True, slots=True)
class AlwaysOnTotals:
    """What the always-on plugins take in the listing: skills and characters."""

    skills: int
    chars: int


@dataclass(frozen=True, slots=True)
class _Limits:
    max_skills: int
    max_chars: int
    warn_chars: int


def always_on_totals(plugins: Iterable[PluginRecord]) -> AlwaysOnTotals:
    """The skills and listing characters of the always-on plugins among `plugins`."""
    chosen = [record for record in plugins if record.tier is Tier.ALWAYS_ON]
    return AlwaysOnTotals(
        skills=sum(len(record.skills) for record in chosen),
        chars=sum(record.listing_chars for record in chosen),
    )


def _limits(ctx: CheckContext) -> _Limits:
    settings = tier_settings(ctx.cfg, Tier.ALWAYS_ON)
    if (
        settings.max_skills is None
        or settings.listing_budget_chars is None
        or settings.listing_warn_chars is None
    ):
        raise ConfigError(
            "tiers.always-on needs max_skills, listing_budget_chars and listing_warn_chars"
        )
    return _Limits(settings.max_skills, settings.listing_budget_chars, settings.listing_warn_chars)


def _is_evaluated(ctx: CheckContext) -> bool:
    return ctx.options.all_plugins or any(record.tier is Tier.ALWAYS_ON for record in ctx.selected)


def _error(message: str) -> CheckFinding:
    return finding(CHECK_ID, Severity.ERROR, message, path=LISTING_PATH, fix=_FIX)


def _budget_errors(
    ctx: CheckContext, totals: AlwaysOnTotals, limits: _Limits
) -> list[CheckFinding]:
    row = a4_budget(
        effective_gates(ctx.cfg, Tier.ALWAYS_ON),
        AlwaysOnBudget(
            existing_skills=totals.skills,
            existing_listing_chars=totals.chars,
            candidate_skills=0,
            candidate_listing_chars=0,
        ),
        max_skills=limits.max_skills,
        max_chars=limits.max_chars,
    )
    if row.passed:
        return []
    found: list[CheckFinding] = []
    if totals.skills > limits.max_skills:
        found.append(
            _error(
                f"the always-on listing holds {totals.skills} skills; "
                f"the limit is {limits.max_skills}"
            )
        )
    if totals.chars > limits.max_chars:
        found.append(
            _error(
                f"the always-on listing takes {totals.chars} characters; "
                f"the budget is {limits.max_chars}"
            )
        )
    return found or [_error("the always-on listing is over its budget")]


def _chars_warning(totals: AlwaysOnTotals, limits: _Limits) -> list[CheckFinding]:
    if totals.chars <= limits.warn_chars or totals.chars > limits.max_chars:
        return []
    return [
        finding(
            CHECK_ID,
            Severity.WARN,
            f"the always-on listing takes {totals.chars} characters; "
            f"the warning threshold is {limits.warn_chars}",
            path=LISTING_PATH,
            fix=_FIX_WARN,
        )
    ]


class BudgetCheck:
    """MK-020: the always-on plugins at head fit the skill cap and the listing budget."""

    id = CHECK_ID
    name = "always-on-budget"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        if not _is_evaluated(ctx):
            return ()
        totals = always_on_totals(ctx.plugins)
        limits = _limits(ctx)
        return (*_budget_errors(ctx, totals, limits), *_chars_warning(totals, limits))

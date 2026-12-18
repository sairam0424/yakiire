"""The listing estimator (spec 5.7, D-S03-25): how much of an agent's skill listing a set of skills
would use, and what the agent cuts when the listing is too long. It is a diagnostic and decides
nothing; every figure is an estimate, and the ones that rest on an unconfirmed fact say so in
`ListingEstimate.unconfirmed`.

Codex follows `render.rs` on main (an upper bound, not the 0.167.1 binary): the budget is
`max_context_tokens` (capped at 10,000 tokens), else 2% of the context window in tokens, else 8,000
characters when the window is unknown. A line costs `ceil((utf8 bytes + 1) / 4)` tokens, or its code
points plus one in characters; the `+ 1` is the newline (K-S03-5, unconfirmed). Over budget, Codex
shortens descriptions, then drops them, then omits whole skills: here a skill is kept when its
name-only line still fits after the ones kept before it, otherwise it is skipped and the next one is
tried, so an omission is not a tail cut.

Claude is approximate: 1% of the window at four characters per token (a third-party formula,
K-S03-7), 8,000 characters when the window is unknown, a description cut at 1,536 characters, names
always kept. The always-on figure `claude plugin details` prints comes from the CLI and is not
computed here. Gemini, OpenCode and Cursor have no documented budget, so only the total is reported,
costed with the Codex line as a stand-in. Standard library only, no I/O.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Literal

from yakiire.install.seam import AgentId

type Unit = Literal["tokens", "characters"]
type Verdict = Literal["fits", "descriptions_shortened", "skills_omitted", "totals_only"]

BYTES_PER_TOKEN: Final = 4
CODEX_DESCRIPTION_CAP: Final = 1024
ELLIPSIS: Final = "..."
CODEX_TOKEN_BUDGET_CAP: Final = 10_000
CODEX_WINDOW_PERCENT: Final = 2
CODEX_FALLBACK_CHARACTERS: Final = 8_000
CLAUDE_ENTRY_CAP: Final = 1_536
CLAUDE_CHARS_PER_TOKEN: Final = 4
CLAUDE_WINDOW_PERCENT: Final = 1
CLAUDE_FALLBACK_CHARACTERS: Final = 8_000
CODEX_UNCONFIRMED: Final = ("K-S03-5",)
CLAUDE_UNCONFIRMED: Final = ("K-S03-7",)


@dataclass(frozen=True, slots=True)
class ListedSkill:
    """One skill as the agent lists it: `path` is the SKILL.md path the agent would print."""

    name: str
    description: str
    path: str


@dataclass(frozen=True, slots=True)
class ListingEstimate:
    """What a listing would cost and what would be cut.

    `leftover` is the budget minus the cost of the lines the verdict keeps at their smallest
    form (the full lines for `fits`, the name-only lines otherwise); it is negative when the
    names alone overflow a budget that never omits them (Claude). `kept` and `omitted` are names
    in list order. A totals-only agent has no budget, names cost, leftover or omission.
    """

    agent: AgentId
    unit: Unit
    budget: int | None
    full_cost: int
    names_cost: int | None
    verdict: Verdict
    leftover: int | None
    kept: tuple[str, ...]
    omitted: tuple[str, ...]
    unconfirmed: tuple[str, ...]


def line_cost(line: str, unit: Unit) -> int:
    """The cost of one listing line in `unit`, newline included."""
    if unit == "characters":
        return len(line) + 1
    size = len(line.encode("utf-8", "surrogatepass")) + 1
    return (size + BYTES_PER_TOKEN - 1) // BYTES_PER_TOKEN


def _cap_description(description: str) -> str:
    if len(description) > CODEX_DESCRIPTION_CAP:
        return description[: CODEX_DESCRIPTION_CAP - len(ELLIPSIS)] + ELLIPSIS
    return description


def name_only_line(skill: ListedSkill) -> str:
    return f"- {skill.name}: (file: {skill.path})"


def full_line(skill: ListedSkill) -> str:
    """The Codex line with its description cut at 1,024 code points; no description gives the
    name-only line."""
    description = _cap_description(skill.description)
    if not description:
        return name_only_line(skill)
    return f"- {skill.name}: {description} (file: {skill.path})"


def codex_budget(context_window: int | None, max_context_tokens: int | None) -> tuple[Unit, int]:
    """The unit and the size of the Codex budget; `max_context_tokens` below 1 is refused (Codex
    reads it as a non-zero number)."""
    if max_context_tokens is not None:
        if max_context_tokens < 1:
            raise ValueError(f"max_context_tokens must be at least 1, got {max_context_tokens}")
        return "tokens", min(max_context_tokens, CODEX_TOKEN_BUDGET_CAP)
    if context_window is not None and context_window > 0:
        return "tokens", max(1, context_window * CODEX_WINDOW_PERCENT // 100)
    return "characters", CODEX_FALLBACK_CHARACTERS


def keep_in_order(costs: Sequence[int], budget: int) -> tuple[bool, ...]:
    """Keep a line when it fits after the lines kept before it, else skip it and try the next.

    The kept set and its size are not monotone in the budget (1, 3, 1, 1 keeps three at 3 and
    two at 4); the cost of what is kept is.
    """
    used = 0
    kept: list[bool] = []
    for cost in costs:
        fits = used + cost <= budget
        if fits:
            used += cost
        kept.append(fits)
    return tuple(kept)


def _estimate_codex(
    skills: Sequence[ListedSkill], context_window: int | None, max_context_tokens: int | None
) -> ListingEstimate:
    unit, budget = codex_budget(context_window, max_context_tokens)
    names = tuple(skill.name for skill in skills)
    full = sum(line_cost(full_line(skill), unit) for skill in skills)
    name_costs = tuple(line_cost(name_only_line(skill), unit) for skill in skills)
    names_total = sum(name_costs)

    def result(
        verdict: Verdict, leftover: int, kept: tuple[str, ...], omitted: tuple[str, ...]
    ) -> ListingEstimate:
        return ListingEstimate(
            "codex", unit, budget, full, names_total, verdict, leftover, kept, omitted,
            CODEX_UNCONFIRMED,
        )  # fmt: skip

    if full <= budget:
        return result("fits", budget - full, names, ())
    if names_total <= budget:
        return result("descriptions_shortened", budget - names_total, names, ())
    flags = keep_in_order(name_costs, budget)
    kept = tuple(name for name, keep in zip(names, flags, strict=True) if keep)
    omitted = tuple(name for name, keep in zip(names, flags, strict=True) if not keep)
    used = sum(cost for cost, keep in zip(name_costs, flags, strict=True) if keep)
    return result("skills_omitted", budget - used, kept, omitted)


def _claude_budget(context_window: int | None) -> int:
    if context_window is not None and context_window > 0:
        return max(1, context_window * CLAUDE_CHARS_PER_TOKEN * CLAUDE_WINDOW_PERCENT // 100)
    return CLAUDE_FALLBACK_CHARACTERS


def _claude_entry(skill: ListedSkill) -> str:
    description = skill.description[:CLAUDE_ENTRY_CAP]
    return f"- {skill.name}: {description}" if description else f"- {skill.name}"


def _estimate_claude(skills: Sequence[ListedSkill], context_window: int | None) -> ListingEstimate:
    budget = _claude_budget(context_window)
    names = tuple(skill.name for skill in skills)
    full = sum(line_cost(_claude_entry(skill), "characters") for skill in skills)
    names_total = sum(line_cost(f"- {skill.name}", "characters") for skill in skills)
    verdict: Verdict = "fits" if full <= budget else "descriptions_shortened"
    leftover = budget - (full if verdict == "fits" else names_total)
    return ListingEstimate(
        "claude-code", "characters", budget, full, names_total, verdict, leftover, names, (),
        CLAUDE_UNCONFIRMED,
    )  # fmt: skip


def _estimate_totals(agent: AgentId, skills: Sequence[ListedSkill]) -> ListingEstimate:
    names = tuple(skill.name for skill in skills)
    total = sum(line_cost(full_line(skill), "tokens") for skill in skills)
    return ListingEstimate(agent, "tokens", None, total, None, "totals_only", None, names, (), ())


def estimate_listing(
    agent: AgentId,
    skills: Sequence[ListedSkill],
    context_window: int | None,
    max_context_tokens: int | None = None,
) -> ListingEstimate:
    """Estimate the listing of `skills` (in list order) for `agent`; only Codex reads
    `max_context_tokens`."""
    if agent == "codex":
        return _estimate_codex(skills, context_window, max_context_tokens)
    if agent == "claude-code":
        return _estimate_claude(skills, context_window)
    return _estimate_totals(agent, skills)

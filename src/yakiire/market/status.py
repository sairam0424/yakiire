"""`status`: the tier table and the always-on budget of the newest stored release (S02 5.5, 5.7).

`build_status` reads the projection (`mk_release_entries` joined to `mk_plugin_versions`) and
returns a frozen `StatusReport`; `render_status` prints it as a fixed-width table or as canonical
JSON. Plain SQL over an open `sqlite3.Connection`: nothing here writes, commits, reads the clock,
makes an id, starts a process or reaches a network.

- The release is the newest one stored for the marketplace of the configuration, by INGEST order
  (`sync_rows.newest_release_id`, the one rule every reader of "the last stored release" uses). No
  stored release gives an empty report: `release_id` and `source_commit` are None, the three tier
  rows are zero and the budget state is `ok`.
- A tier row counts the plugins of that tier in the release, the skills they hold
  (`mk_plugin_versions.skill_count`) and their listing characters
  (`mk_plugin_versions.listing_chars`). The rows come in tier order, always-on, core, domain.
- The always-on skills and characters are the always-on row. They are held against the limits of
  `tiers.always-on` of the configuration (defaults 100 skills, 40,000 characters, warn at 8,000) by
  the rule of MK-020: more skills than `max_skills` or more characters than
  `listing_budget_chars` is `error`, more characters than `listing_warn_chars` inside the budget
  is `warn`, anything else is `ok`. A total that sits exactly on a limit is inside it.
- `tier` narrows the table to one row (`always-on`, `core` or `domain`; any other value raises
  `StoreError`, exit 2). PROPOSAL where the spec is silent: the budget block always describes the
  always-on tier, whatever the filter, so the exit decision of a caller never depends on it.
- `claude_tokens` maps a plugin name to the `Always-on: ~N tok` text of `claude plugin details`.
  It is INJECTED: this module never starts `claude` (that call belongs to `claude_check`), it
  keeps a copy, prints it as given (control characters shown as `?` in the table) and never
  needs it. A key or a value that is not text raises `StoreError`.
- `render_status` returns the text without a trailing newline; the JSON form is canonical (keys
  sorted at every depth, no spaces) and carries every field of the report.
"""

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from yakiire.core.canonical_json import canonical_json
from yakiire.market.config_model import MarketConfig
from yakiire.market.index import TIER_NAMES
from yakiire.market.store import StoreError
from yakiire.market.sync_rows import newest_release_id

__all__ = ["BudgetState", "StatusReport", "TierRow", "build_status", "render_status"]

BudgetState = Literal["ok", "warn", "error"]

_ALWAYS_ON: Final = "always-on"
_TIER_HEADERS: Final = ("tier", "plugins", "skills", "listing_chars")
_BY_TIER: Final = (
    "SELECT e.tier, COUNT(*), COALESCE(SUM(v.skill_count), 0), COALESCE(SUM(v.listing_chars), 0)"
    " FROM mk_release_entries AS e"
    " JOIN mk_plugin_versions AS v ON v.plugin = e.plugin AND v.version = e.version"
    " WHERE e.release_id = ? GROUP BY e.tier"
)
_SOURCE_COMMIT: Final = "SELECT source_commit FROM mk_releases WHERE release_id = ?"


@dataclass(frozen=True, slots=True)
class TierRow:
    """One line of the tier table: what the plugins of a tier take in the listing."""

    tier: str
    plugins: int
    skills: int
    listing_chars: int


@dataclass(frozen=True, slots=True)
class StatusReport:
    """The tier table and the always-on budget of the newest stored release."""

    release_id: str | None
    source_commit: str | None
    tiers: tuple[TierRow, ...]
    always_on_skills: int
    always_on_chars: int
    max_skills: int
    listing_budget_chars: int
    listing_warn_chars: int
    budget_state: BudgetState
    claude_tokens: Mapping[str, str]


def _copy_tokens(claude_tokens: Mapping[str, str] | None) -> Mapping[str, str]:
    if claude_tokens is None:
        return MappingProxyType({})
    held: dict[str, str] = {}
    for plugin, text in claude_tokens.items():
        if not isinstance(plugin, str) or not isinstance(text, str):
            raise StoreError("claude_tokens holds an entry that is not text")
        held[plugin] = text
    return MappingProxyType(dict(sorted(held.items())))


def _tier_rows(conn: sqlite3.Connection, release_id: str | None) -> dict[str, TierRow]:
    rows = {name: TierRow(name, 0, 0, 0) for name in TIER_NAMES}
    if release_id is None:
        return rows
    for row in conn.execute(_BY_TIER, (release_id,)):
        name = str(row[0])
        rows[name] = TierRow(name, int(row[1]), int(row[2]), int(row[3]))
    return rows


def _budget_state(row: TierRow, cfg: MarketConfig) -> BudgetState:
    limits = cfg.tiers.always_on
    if row.skills > limits.max_skills or row.listing_chars > limits.listing_budget_chars:
        return "error"
    if row.listing_chars > limits.listing_warn_chars:
        return "warn"
    return "ok"


def build_status(
    conn: sqlite3.Connection,
    cfg: MarketConfig,
    *,
    tier: str | None = None,
    claude_tokens: Mapping[str, str] | None = None,
) -> StatusReport:
    """The status of the newest stored release of `cfg.marketplace`; reads only, never commits."""
    if tier is not None and tier not in TIER_NAMES:
        raise StoreError(f"tier is not one of {', '.join(TIER_NAMES)}")
    tokens = _copy_tokens(claude_tokens)
    release_id = newest_release_id(conn, cfg.marketplace.name)
    source_commit: str | None = None
    if release_id is not None:
        source_commit = str(conn.execute(_SOURCE_COMMIT, (release_id,)).fetchone()[0])
    rows = _tier_rows(conn, release_id)
    always_on = rows[_ALWAYS_ON]
    limits = cfg.tiers.always_on
    return StatusReport(
        release_id=release_id,
        source_commit=source_commit,
        tiers=tuple(rows[name] for name in TIER_NAMES if tier is None or name == tier),
        always_on_skills=always_on.skills,
        always_on_chars=always_on.listing_chars,
        max_skills=limits.max_skills,
        listing_budget_chars=limits.listing_budget_chars,
        listing_warn_chars=limits.listing_warn_chars,
        budget_state=_budget_state(always_on, cfg),
        claude_tokens=tokens,
    )


def _printable(text: str) -> str:
    return "".join(char if char.isprintable() else "?" for char in text)


def _table(rows: tuple[TierRow, ...]) -> list[str]:
    cells = [(row.tier, str(row.plugins), str(row.skills), str(row.listing_chars)) for row in rows]
    widths = [
        max(len(header), *(len(line[i]) for line in cells))
        for i, header in enumerate(_TIER_HEADERS)
    ]

    def line(parts: tuple[str, ...]) -> str:
        first, *numbers = (
            part.ljust(widths[0]) if i == 0 else part.rjust(widths[i])
            for i, part in enumerate(parts)
        )
        return "  ".join([first, *numbers])

    return [line(_TIER_HEADERS), *(line(parts) for parts in cells)]


def _as_text(report: StatusReport) -> str:
    lines = [
        f"release  {report.release_id or 'none'}",
        f"source   {report.source_commit or 'none'}",
        "",
        *_table(report.tiers),
        "",
        f"always-on budget: {report.budget_state}",
        f"  skills         {report.always_on_skills} of {report.max_skills}",
        f"  listing chars  {report.always_on_chars} of {report.listing_budget_chars}"
        f" (warns above {report.listing_warn_chars})",
    ]
    if report.claude_tokens:
        width = max(len(_printable(plugin)) for plugin in report.claude_tokens)
        lines += ["", "claude plugin details:"]
        lines += [
            f"  {_printable(plugin).ljust(width)}  {_printable(text)}"
            for plugin, text in report.claude_tokens.items()
        ]
    return "\n".join(lines)


def _as_payload(report: StatusReport) -> dict[str, object]:
    return {
        "release_id": report.release_id,
        "source_commit": report.source_commit,
        "tiers": [
            {
                "tier": row.tier,
                "plugins": row.plugins,
                "skills": row.skills,
                "listing_chars": row.listing_chars,
            }
            for row in report.tiers
        ],
        "always_on_skills": report.always_on_skills,
        "always_on_chars": report.always_on_chars,
        "max_skills": report.max_skills,
        "listing_budget_chars": report.listing_budget_chars,
        "listing_warn_chars": report.listing_warn_chars,
        "budget_state": report.budget_state,
        "claude_tokens": dict(report.claude_tokens),
    }


def render_status(report: StatusReport, *, as_json: bool) -> str:
    """The report as a fixed-width table, or as canonical JSON when `as_json`; no final newline."""
    if as_json:
        return canonical_json(_as_payload(report)).decode("utf-8")
    return _as_text(report)

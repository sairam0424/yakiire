"""MK-008 no-mcp (S02 section 5.1, D-S02-11): a plugin installs no MCP server, in every tier.

The check never looks at a folder itself. It asks the injected `ctx.mcp_finder` (the real one is
`core.mcpsurfaces.find_mcp_surfaces`, wired in a later wave) for the surfaces of each selected
plugin folder and turns what comes back into findings:

- a hit with severity `error` (the bans BAN-1..BAN-8: `.mcp.json` and `mcpServers` through any
  carrier) is an `error` finding whose path is the hit path under the plugin folder, in ALL tiers;
- a hit with severity `warn` (BAN-9, BAN-10) is for display only and gives no finding.

With no finder the check cannot look, so it returns ONE `missing-capability` skip with the message
`no-mcp-finder`; `--strict-skips` turns it into an error, so a CI that forgot to inject the finder
is loud and never a silent pass.

PROPOSAL where the unit text is silent: a severity that is neither `warn` nor `error` is treated as
`error`, so a rule that guards an install surface fails closed on a severity it does not know.

An exception of the finder (a scan-limit error of `core.mcpsurfaces`, an `OSError` of a folder that
cannot be read) is not caught here: the engine ends the run with exit 2, never with a pass.

This module is pure and imports nothing of `yakiire.core`: the finder arrives through the context.
"""

from collections.abc import Sequence
from typing import Final

from yakiire.market.checks.issues import plugin_label, unique_findings
from yakiire.market.ci_model import CheckContext, SurfaceHit
from yakiire.market.models import PluginRecord
from yakiire.market.report import CheckFinding, Severity, SkipKind, finding, skipped

__all__ = ["CHECK_ID", "NO_FINDER_MESSAGE", "NoMcpCheck"]

CHECK_ID: Final = "MK-008"
NO_FINDER_MESSAGE: Final = "no-mcp-finder"
_WARN_SEVERITY: Final = "warn"
_FIX: Final = "Remove the MCP surface: a plugin of this marketplace installs no MCP server."


def _hit_finding(record: PluginRecord, hit: SurfaceHit) -> CheckFinding:
    return finding(
        CHECK_ID,
        Severity.ERROR,
        f"{hit.id} {hit.kind}: plugin {plugin_label(record)} installs an MCP server surface; "
        "MCP surfaces are banned in every tier",
        plugin=plugin_label(record),
        path=f"{record.path}/{hit.path}" if hit.path else record.path,
        fix=_FIX,
    )


class NoMcpCheck:
    """MK-008: every error surface the finder reports in a selected plugin is an error."""

    id = CHECK_ID
    name = "no-mcp"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        finder = ctx.mcp_finder
        if finder is None:
            return (skipped(CHECK_ID, SkipKind.MISSING_CAPABILITY, NO_FINDER_MESSAGE),)
        return unique_findings(
            _hit_finding(record, hit)
            for record in ctx.selected
            for hit in finder(ctx.root / record.path)
            if hit.severity != _WARN_SEVERITY
        )

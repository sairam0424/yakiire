"""MK-009 code-components (S02 section 5.1): a tier that forbids code carries none.

`PluginRecord.code_components` lists the code surfaces discovery found in a plugin (hooks, a `bin`
folder, monitors, an LSP file, workflows, hooks declared in a skill's frontmatter; the ids are
`listing.CODE_COMPONENT_IDS`). The judging configuration says per tier whether they are allowed
(`tiers.<tier>.allow_code_components`; by default only the domain tier forbids them). For each
selected plugin whose tier forbids them, every component is one `error` finding at the plugin
folder. Core and always-on pass with the defaults.

The judging configuration is `ctx.cfg` (the BASE configuration when there is a base), never
`ctx.head_cfg`, so a pull request cannot allow code in its own tier and pass in the same change.

This module is pure: it reads the records and the configuration and nothing else.
"""

from collections.abc import Sequence
from typing import Final

from yakiire.market.checks.issues import plugin_label, unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.config_model import tier_settings
from yakiire.market.models import PluginRecord
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = ["CHECK_ID", "CodeComponentsCheck"]

CHECK_ID: Final = "MK-009"
_FIX: Final = (
    "Remove the code component, or propose the plugin for a tier whose "
    "allow_code_components setting is true."
)


def _component_findings(record: PluginRecord) -> tuple[CheckFinding, ...]:
    return tuple(
        finding(
            CHECK_ID,
            Severity.ERROR,
            f"code component {component} is not allowed at tier {record.tier}",
            plugin=plugin_label(record),
            path=record.path,
            fix=_FIX,
        )
        for component in record.code_components
    )


class CodeComponentsCheck:
    """MK-009: every code component of a plugin in a tier that forbids code is an error."""

    id = CHECK_ID
    name = "code-components"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        return unique_findings(
            item
            for record in ctx.selected
            if not tier_settings(ctx.cfg, record.tier).allow_code_components
            for item in _component_findings(record)
        )

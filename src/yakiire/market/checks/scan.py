"""MK-011 scan (S02 section 5.1): the security scan of a plugin is complete and does not object.

For each selected plugin the check asks `ctx.ports.scanner` (the real one is `CoreScanner`, the S12
plugin scanner; the check never imports it) for a `ScanVerdict` of the plugin folder and turns it
into findings. Two things are judged independently, so no information is lost:

- a scan that is not `complete` is an `error` at every tier: a folder the scanner could not read
  to the end is not a folder that was found clean;
- the recommendation is read as the spec says: `DO_NOT_INSTALL` is an `error`; `CAUTION` is a
  `warn` in the domain tier and an `error` in core and always-on; `SAFE` gives nothing.

A scanner that fails (a `MarketError` of the real adapter) is not caught here: the engine ends the
run with exit 2, never with a pass. The tier read is the tier of the plugin at head.

This module is pure: it reads the records and the verdicts and nothing else.
"""

from collections.abc import Sequence
from typing import Final

from yakiire.market.checks.issues import plugin_label, unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.ports import ScanVerdict
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = ["CHECK_ID", "ScanCheck"]

CHECK_ID: Final = "MK-011"
_DO_NOT_INSTALL: Final = "DO_NOT_INSTALL"
_CAUTION: Final = "CAUTION"
_FIX_INCOMPLETE: Final = (
    "Make the plugin folder scannable (no unreadable, oversized or excess files) and run the "
    "scan again."
)
_FIX_REVIEW: Final = "Remove what the scan reports from the plugin, or have the finding reviewed."


def _incomplete(record: PluginRecord) -> CheckFinding:
    return finding(
        CHECK_ID,
        Severity.ERROR,
        "the security scan of the plugin is incomplete: the folder was not scanned to the end",
        plugin=plugin_label(record),
        path=record.path,
        fix=_FIX_INCOMPLETE,
    )


def _recommendation(record: PluginRecord, verdict: ScanVerdict) -> CheckFinding | None:
    recommendation = verdict.recommendation
    if recommendation == _DO_NOT_INSTALL:
        severity = Severity.ERROR
    elif recommendation == _CAUTION:
        severity = Severity.WARN if record.tier is Tier.DOMAIN else Severity.ERROR
    else:
        return None
    return finding(
        CHECK_ID,
        severity,
        f"the security scan recommends {recommendation} for a plugin at tier {record.tier}",
        plugin=plugin_label(record),
        path=record.path,
        fix=_FIX_REVIEW,
    )


def _plugin_findings(ctx: CheckContext, record: PluginRecord) -> tuple[CheckFinding, ...]:
    verdict = ctx.ports.scanner.scan(ctx.root / record.path)
    found: list[CheckFinding] = []
    if not verdict.complete:
        found.append(_incomplete(record))
    recommended = _recommendation(record, verdict)
    if recommended is not None:
        found.append(recommended)
    return tuple(found)


class ScanCheck:
    """MK-011: the scan of every selected plugin is complete and its recommendation is acted on."""

    id = CHECK_ID
    name = "scan"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        return unique_findings(
            item for record in ctx.selected for item in _plugin_findings(ctx, record)
        )

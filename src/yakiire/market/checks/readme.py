"""MK-022 readme (S02 section 5.1): the README, the maintainers and the rollback heading.

For every selected plugin:

- `README.md` exists at the plugin root as a regular file (a link, a folder or a file over
  `limits.max_file_bytes` is an error);
- in the core and always-on tiers, `record.maintainers` (the owner tokens of `metadata.maintainers`)
  has at least `gates.<tier>.maintainers_min` entries, and, when `rollback_heading` is true, the
  README has a heading line matching `^## Rollback\\s*$` outside a fenced code block.

The limits are read from the JUDGING configuration `ctx.cfg`. The domain tier has no gates, so only
the README is required of it. A README that cannot be read gives only the README finding: the
heading cannot be judged.

Fences follow CommonMark in the part that matters here: an opening run of at least three backticks
or tildes (up to three spaces of indent; a backtick fence has no backtick in its info text) is
closed by a run of the same character at least as long, and a fence that is never closed runs to
the end of the file. The heading itself is the spec's literal pattern, with no indent allowed.

This module is pure: it reads only the README, through `safe_io`.
"""

import re
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import Final

from yakiire.market.checks.issues import plugin_label, unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.config_model import effective_gates
from yakiire.market.manifest_file import MANIFEST_DIR, MANIFEST_FILE
from yakiire.market.models import PluginRecord, Tier
from yakiire.market.report import CheckFinding, Severity, finding
from yakiire.market.safe_io import (
    REASON_MISSING,
    REASON_NOT_REGULAR,
    REASON_TOO_LARGE,
    UnsafeFile,
    read_regular_file,
)

__all__ = ["ReadmeCheck", "has_rollback_heading"]

CHECK_ID: Final = "MK-022"
README_NAME: Final = "README.md"

_MK_ROLLBACK_HEADING: Final = re.compile(r"## Rollback\s*")
_MK_FENCE_OPEN: Final = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
_MK_FENCE_CLOSE: Final = re.compile(r" {0,3}(`{3,}|~{3,})[ \t]*")
_MK_LINE_BREAK: Final = re.compile(r"\r\n|\r|\n")

_README_PROBLEMS: Final[Mapping[str, str]] = MappingProxyType(
    {
        REASON_MISSING: "the plugin has no README.md",
        REASON_NOT_REGULAR: "README.md is not a regular file",
        REASON_TOO_LARGE: "README.md is larger than the limit max_file_bytes allows",
    }
)
_README_UNREADABLE: Final = "README.md cannot be read"
_README_FIX: Final = "Add a README.md regular file at the plugin root."


def _opens_fence(line: str) -> str | None:
    """The fence run a line opens, or None when it opens none."""
    opened = _MK_FENCE_OPEN.fullmatch(line)
    if opened is None:
        return None
    run, info = opened.group(1), opened.group(2)
    return None if run[0] == "`" and "`" in info else run


def _closes_fence(line: str, fence: str) -> bool:
    closed = _MK_FENCE_CLOSE.fullmatch(line)
    if closed is None:
        return False
    run = closed.group(1)
    return run[0] == fence[0] and len(run) >= len(fence)


def has_rollback_heading(text: str) -> bool:
    """True when a line of `text` outside a fenced code block is the heading `## Rollback`."""
    fence: str | None = None
    for line in _MK_LINE_BREAK.split(text):
        if fence is not None:
            fence = None if _closes_fence(line, fence) else fence
            continue
        fence = _opens_fence(line)
        if fence is None and _MK_ROLLBACK_HEADING.fullmatch(line) is not None:
            return True
    return False


def _read_readme(ctx: CheckContext, record: PluginRecord) -> tuple[str | None, str | None]:
    """The README text, or the finished message of why it cannot be had."""
    path = ctx.root.joinpath(*record.path.split("/"), README_NAME)
    try:
        raw = read_regular_file(path, max_bytes=ctx.cfg.limits.max_file_bytes)
    except UnsafeFile as refusal:
        return None, _README_PROBLEMS.get(refusal.reason, _README_UNREADABLE)
    return raw.decode("utf-8", errors="replace"), None


def _maintainers(count: int) -> str:
    return "1 maintainer" if count == 1 else f"{count} maintainers"


def _gate_findings(
    ctx: CheckContext, record: PluginRecord, readme: str | None
) -> tuple[CheckFinding, ...]:
    gates = effective_gates(ctx.cfg, record.tier)
    label = plugin_label(record)
    found: list[CheckFinding] = []
    if len(record.maintainers) < gates.maintainers_min:
        text = (
            f"the {record.tier} tier needs at least {_maintainers(gates.maintainers_min)} in "
            f"metadata.maintainers; found {len(record.maintainers)}"
        )
        found.append(
            finding(
                CHECK_ID,
                Severity.ERROR,
                text,
                plugin=label,
                path=f"{record.path}/{MANIFEST_DIR}/{MANIFEST_FILE}",
                fix="Add owner tokens to metadata.maintainers in plugin.json.",
            )
        )
    if gates.rollback_heading and readme is not None and not has_rollback_heading(readme):
        found.append(
            finding(
                CHECK_ID,
                Severity.ERROR,
                "README.md has no '## Rollback' heading outside a code block",
                plugin=label,
                path=f"{record.path}/{README_NAME}",
                fix="Add a '## Rollback' section: how to disable the plugin and which metrics "
                "trigger a rollback.",
            )
        )
    return tuple(found)


def _record_findings(ctx: CheckContext, record: PluginRecord) -> tuple[CheckFinding, ...]:
    readme, problem = _read_readme(ctx, record)
    found: list[CheckFinding] = []
    if problem is not None:
        found.append(
            finding(
                CHECK_ID,
                Severity.ERROR,
                problem,
                plugin=plugin_label(record),
                path=f"{record.path}/{README_NAME}",
                fix=_README_FIX,
            )
        )
    if record.tier is not Tier.DOMAIN:
        found.extend(_gate_findings(ctx, record, readme))
    return tuple(found)


class ReadmeCheck:
    """MK-022: a README; core and always-on also need maintainers and a rollback heading."""

    id = "MK-022"
    name = "readme"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for record in ctx.selected:
            found.extend(_record_findings(ctx, record))
        return unique_findings(found)

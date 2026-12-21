"""MK-023 retire (S02 section 5.1): a deleted plugin is retired in the same change, and only then.

A rule that compares with the base, from the change set of the run and the two `retired.yaml`
lists (`ctx.retired` at head, `ctx.base_retired` at the base):

- a plugin with change `deleted` needs an entry of the same name in `ctx.retired`;
- an entry in `ctx.retired` that the base list does not have needs a deleted plugin of that name in
  `ctx.changes`, so a name cannot be retired without the plugin going away in the same change;
- a `retired.yaml` that does not parse is an error.

Names are compared ignoring case, like MK-005. A moved plugin is not deleted: `detect_changes`
reports a move once, at the new path. The head-only question "a retired name is still present" is
MK-005 and is not asked here.

With no base the check reports nothing and adds no skipped entry (every plugin is added then).

PROPOSALS where the unit text is silent: when `retired.yaml` does not parse at head the entries
are unknown, so only the parse error is reported and the two comparisons wait for a file that
parses; when the base list could not be read, which entries are new is unknown, so the second
comparison is skipped and the first one still runs.

This module is pure: it reads nothing from disk.
"""

from collections.abc import Iterable, Sequence
from typing import Final

from yakiire.market.area import RETIRED_FILE, RetiredEntry
from yakiire.market.checks.issues import unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.report import ChangedPlugin, CheckFinding, Severity, finding

__all__ = ["RetireCheck"]

CHECK_ID: Final = "MK-023"
_DELETED: Final = "deleted"


def _folded(entries: Iterable[RetiredEntry]) -> frozenset[str]:
    return frozenset(entry.name.casefold() for entry in entries)


def _deleted(ctx: CheckContext) -> tuple[ChangedPlugin, ...]:
    return tuple(change for change in ctx.changes if change.change == _DELETED)


def _deleted_without_entry(ctx: CheckContext) -> tuple[CheckFinding, ...]:
    retired = _folded(ctx.retired.entries)
    return tuple(
        finding(
            CHECK_ID,
            Severity.ERROR,
            f"plugin {change.name} is deleted but {RETIRED_FILE} has no entry for it; "
            "a deleted plugin is retired in the same change",
            plugin=change.name,
            path=change.path,
            fix=f"Add an entry for {change.name} to {RETIRED_FILE} (name, retired_at, reason).",
        )
        for change in _deleted(ctx)
        if change.name.casefold() not in retired
    )


def _entry_without_deletion(ctx: CheckContext) -> tuple[CheckFinding, ...]:
    if ctx.base_retired is None or ctx.base_retired.error is not None:
        return ()
    known = _folded(ctx.base_retired.entries)
    deleted = frozenset(change.name.casefold() for change in _deleted(ctx))
    return tuple(
        finding(
            CHECK_ID,
            Severity.ERROR,
            f"{RETIRED_FILE} adds an entry for {entry.name} but this change deletes no plugin "
            "of that name",
            plugin=entry.name,
            path=RETIRED_FILE,
            fix=f"Delete the plugin {entry.name} in the same change, or remove the entry.",
        )
        for entry in ctx.retired.entries
        if entry.name.casefold() not in known and entry.name.casefold() not in deleted
    )


class RetireCheck:
    """MK-023: deletions and `retired.yaml` entries must come together, judged against the base."""

    id = CHECK_ID
    name = "retired-diff"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        if ctx.base is None:
            return ()
        if ctx.retired.error is not None:
            return (
                finding(
                    CHECK_ID,
                    Severity.ERROR,
                    ctx.retired.error,
                    path=RETIRED_FILE,
                    fix=f"Make {RETIRED_FILE} a valid yakiire.market.retired/1 file.",
                ),
            )
        return unique_findings((*_deleted_without_entry(ctx), *_entry_without_deletion(ctx)))

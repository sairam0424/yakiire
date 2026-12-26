"""MK-023 retire (S02 section 5.1): a deleted plugin is retired in the same change, and only then.

A rule that compares with the base, from the change set of the run and the two `retired.yaml`
lists (`ctx.retired` at head, `ctx.base_retired` at the base):

- a plugin with change `deleted` needs an entry of the same name in `ctx.retired`;
- an entry in `ctx.retired` that the base list does not have needs a deleted plugin of that name in
  `ctx.changes`, so a name cannot be retired without the plugin going away in the same change;
- every entry of the base list is in `ctx.retired` unchanged: it is never removed and never edited,
  so that a retired name cannot be freed by one change and reused by the next;
- a `retired.yaml` that does not parse at head is an error.

Names are compared ignoring case, like MK-005. A moved plugin is not deleted: `detect_changes`
reports a move once, at the new path. The head-only question "a retired name is still present" is
MK-005 and is not asked here.

With no base the check reports nothing and adds no skipped entry (every plugin is added then).

When `retired.yaml` does not parse at head the entries are unknown, so only the parse error is
reported and the comparisons wait for a file that parses. When the list at the base does not parse,
which entries are new, removed or changed is unknown: the first comparison still runs and one
warning says what was not checked. It is a warning, not an error, because an error would also stop
the change that repairs the file.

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


def _tombstone(entry: RetiredEntry, head_names: frozenset[str]) -> CheckFinding:
    """The error for a base entry that head does not have as it was."""
    message = (
        f"{RETIRED_FILE} changes the entry for {entry.name}; an entry is never edited"
        if entry.name.casefold() in head_names
        else f"{RETIRED_FILE} no longer has the entry for {entry.name}; "
        "a retired name is never reused"
    )
    return finding(
        CHECK_ID,
        Severity.ERROR,
        message,
        plugin=entry.name,
        path=RETIRED_FILE,
        fix=f"Restore the entry for {entry.name} in {RETIRED_FILE} exactly as it is at the base.",
    )


def _removed_or_changed(ctx: CheckContext) -> tuple[CheckFinding, ...]:
    if ctx.base_retired is None:
        return ()
    if ctx.base_retired.error is not None:
        return (
            finding(
                CHECK_ID,
                Severity.WARN,
                f"{RETIRED_FILE} at the base does not parse, "
                "so removed or changed entries cannot be checked",
                path=RETIRED_FILE,
                fix="Check by hand that no earlier entry is removed or changed.",
            ),
        )
    kept = frozenset(ctx.retired.entries)
    head_names = _folded(ctx.retired.entries)
    return tuple(
        _tombstone(entry, head_names) for entry in ctx.base_retired.entries if entry not in kept
    )


class RetireCheck:
    """MK-023: a deletion comes with its `retired.yaml` entry, and an entry stays for good."""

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
        return unique_findings(
            (
                *_deleted_without_entry(ctx),
                *_entry_without_deletion(ctx),
                *_removed_or_changed(ctx),
            )
        )

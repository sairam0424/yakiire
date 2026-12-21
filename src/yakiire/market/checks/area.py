"""MK-015 area schema (S02 section 5.1): every `AREA.yaml` in scope is a valid area file.

`snapshot.load_areas` has already read each `plugins/domain/<area>/AREA.yaml` of the head checkout
through `area.parse_area`; an area that could not be read is an `AreaEntry` that carries the
refusal text. This check only maps those entries to findings, so every schema rule (the name that
equals the folder, the schema id, the reviewer minimum of one team or two users, the owner tokens)
is the one rule of `parse_area` and is never derived a second time here.

Scope. With `--all`, every area. Otherwise the areas of the selected domain plugins and the areas
whose `AREA.yaml` the diff touches, so a pull request that edits an area file is judged on it even
when no plugin of the area changes. PROPOSAL: a run with no base judges every area, the same
reading as the layout checks, because the whole tree is the change then.

CRLF in `AREA.yaml` is not reported here: line endings are MK-003 (hygiene).

This module is pure: it reads nothing from disk.
"""

from collections.abc import Sequence
from typing import Final

from yakiire.market.area import AREA_FILE
from yakiire.market.checks.issues import unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.layout import classify_path
from yakiire.market.models import PathKind, Tier
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = ["AreaCheck"]

CHECK_ID: Final = "MK-015"
_DOMAIN_DIR: Final = "plugins/domain"
_FIX: Final = (
    "Write AREA.yaml with schema yakiire.market.area/1, a name equal to its folder, a title and "
    "reviewers with at least one team or two users."
)


def _areas_of_diff(ctx: CheckContext) -> set[str]:
    names: set[str] = set()
    for entry in ctx.diff_paths:
        classified = classify_path(entry.path)
        if classified.kind is PathKind.AREA_FILE and classified.area is not None:
            names.add(classified.area)
    return names


def _areas_in_scope(ctx: CheckContext) -> tuple[str, ...]:
    if ctx.base is None or ctx.options.all_plugins:
        return tuple(sorted(ctx.areas))
    wanted = _areas_of_diff(ctx)
    wanted.update(
        record.area
        for record in ctx.selected
        if record.tier is Tier.DOMAIN and record.area is not None
    )
    return tuple(sorted(name for name in wanted if name in ctx.areas))


class AreaCheck:
    """MK-015: an `AREA.yaml` in scope that cannot be read is an error carrying its refusal."""

    id = CHECK_ID
    name = "area-schema"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for name in _areas_in_scope(ctx):
            error = ctx.areas[name].error
            if error is not None:
                found.append(
                    finding(
                        CHECK_ID,
                        Severity.ERROR,
                        f"area {name}: {error}",
                        path=f"{_DOMAIN_DIR}/{name}/{AREA_FILE}",
                        fix=_FIX,
                    )
                )
        return unique_findings(found)

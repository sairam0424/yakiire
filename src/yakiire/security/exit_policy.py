"""The exit code of the scan commands (decision D-S12-28, plan D8).

`scan skill` and `scan plugin` end with 1 when the band of some path reaches `--fail-on`, with 3
when no band does but some path was only partly read, and with 0 otherwise. The band is the score
band of the result (`SAFE`, `CAUTION`, `DO_NOT_INSTALL`), not its `scan_status`: an incomplete scan
of a clean skill is `fail` in the report (an incomplete scan never passes) and still exits 3, not
1. A path that could not be scanned at all, a bad path or an internal error, makes it 2 whatever
the other paths found. `scan text` is 1 for any finding, else 3 for an incomplete scan, else 0.

So the precedence is 2 > 1 > 3 > 0: the first of the three is decided here, the last two by
`core.exitcodes.group_exit_code`. Standard library only.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from yakiire.core.exitcodes import ExitCode, group_exit_code
from yakiire.security.models import Recommendation, TextScanResult


class FailOn(StrEnum):
    """The lowest band that fails the command, as `--fail-on` spells it."""

    CAUTION = "caution"
    DO_NOT_INSTALL = "do-not-install"


_FAILING_BANDS: Final = {
    FailOn.CAUTION: frozenset({Recommendation.CAUTION, Recommendation.DO_NOT_INSTALL}),
    FailOn.DO_NOT_INSTALL: frozenset({Recommendation.DO_NOT_INSTALL}),
}


@dataclass(frozen=True, slots=True)
class PathOutcome:
    """What the exit code needs of one scanned path: its band and whether it was fully read."""

    recommendation: Recommendation
    is_complete: bool


def path_exit_code(
    outcomes: Sequence[PathOutcome], *, fail_on: FailOn, had_error: bool
) -> ExitCode:
    """The exit code of `scan skill` or `scan plugin` over the paths that were scanned.

    `had_error` is true when some path could not be scanned (it is not in `outcomes`).
    """
    if had_error:
        return ExitCode.USAGE
    failing = _FAILING_BANDS[fail_on]
    return group_exit_code(
        negative=any(each.recommendation in failing for each in outcomes),
        partial=any(not each.is_complete for each in outcomes),
    )


def text_exit_code(result: TextScanResult) -> ExitCode:
    """The exit code of `scan text`: 1 for any finding, else 3 if it is incomplete, else 0."""
    return group_exit_code(negative=bool(result.findings), partial=not result.is_complete)

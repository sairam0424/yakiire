"""The strict-skips conversion and the counts of a CI report (contract F).

This module is pure: it works on `CheckFinding` records and nothing else.

- `apply_strict_skips` is the `--strict-skips` pass. A check that could not run because something
  it needs is missing (`missing-capability`) becomes an error, so a CI that asks for strictness
  cannot go green on a check that never ran. A check that does not apply (`not-applicable`) never
  converts, and neither does a finding that did not come from a skip. The conversion itself is
  `report.strict_skips_error`; there is no second copy of it.
- `summarize` counts the errors and the warnings of the findings, and counts `passed` once per
  registered check id: an id passes when it gave no error, no warning and no skipped finding. An
  `info` finding that is not a skip does not stop a check from passing.
"""

from collections.abc import Iterable
from typing import Final

from yakiire.market.report import CheckFinding, CiSummary, Severity, strict_skips_error

__all__ = ["apply_strict_skips", "summarize"]

_IDS_AS_TEXT: Final = "check_ids must be a collection of check ids, not one text"


def apply_strict_skips(findings: Iterable[CheckFinding]) -> tuple[CheckFinding, ...]:
    """The findings with every skipped `missing-capability` finding turned into a strict error.

    The order is kept. Anything else, a `not-applicable` skip included, comes back unchanged, and
    a finding that already is a strict-skips error is not converted twice.
    """
    return tuple(strict_skips_error(item) for item in findings)


def _is_clean(item: CheckFinding) -> bool:
    """True when the finding does not stop its check from counting as passed."""
    return item.severity is Severity.INFO and not item.skipped


def summarize(findings: Iterable[CheckFinding], *, check_ids: Iterable[str]) -> CiSummary:
    """The counts of a run: errors, warnings, and the registered checks that passed.

    `errors` and `warnings` count the findings of those severities, a strict-skips error among
    them. `passed` counts each id of `check_ids` once, however many findings it has and however
    often it is listed; a finding of an id that is not in `check_ids` is counted as an error or a
    warning but never changes `passed`.
    """
    if isinstance(check_ids, str):
        raise TypeError(_IDS_AS_TEXT)
    items = tuple(findings)
    not_passed = frozenset(item.id for item in items if not _is_clean(item))
    registered = frozenset(check_ids)
    return CiSummary(
        errors=sum(1 for item in items if item.severity is Severity.ERROR),
        warnings=sum(1 for item in items if item.severity is Severity.WARN),
        passed=len(registered - not_passed),
    )

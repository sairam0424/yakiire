"""The JSON of a lint run (S01 4.2): the report, the rule catalog and the stage reports.

`report_to_dict` is the report `yakiire.lint-report/1` with the key order of the spec (the models
know their own order, so the order is theirs and is pinned by the golden tests). `checks` lists only
the rules whose status is `fail`, `n/a` or `skipped`, and a check row counts the findings that are
not suppressed. Every document is written with an indent of two and the default `ensure_ascii`, so
a name with a terminal control code or a right-to-left override reaches the output as a `\\uXXXX`
escape and never raw. The generation time is the one the run took from its clock
(`format_utc_seconds`), already in the report. Standard library plus the models.
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.core.lint.models import LintReport, RuleSpec
from yakiire.core.skillfmt.models import StageReport

STAGES_SCHEMA: Final = "yakiire.lint-stages/1"
JSON_INDENT: Final = 2


@dataclass(frozen=True, slots=True)
class StageEntry:
    """One skill of `lint stages`: the path the report shows, its name and its three stages."""

    path: str
    name: str
    stages: StageReport

    def to_dict(self) -> dict[str, object]:
        return {"path": self.path, "name": self.name, "stages": self.stages.to_dict()}


def report_to_dict(report: LintReport) -> dict[str, object]:
    """The report as plain JSON values, keys in the order of the spec."""
    return report.to_dict()


def report_to_json(report: LintReport) -> str:
    """The report as JSON text (no trailing newline)."""
    return _dump(report_to_dict(report))


def rules_to_json(specs: Sequence[RuleSpec]) -> str:
    """The rules as a JSON array, in the order given."""
    return _dump([item.to_dict() for item in specs])


def stages_to_json(items: Sequence[StageEntry]) -> str:
    """The stage reports of some skills, with the schema of `lint stages`."""
    return _dump({"schema": STAGES_SCHEMA, "skills": [item.to_dict() for item in items]})


def _dump(document: object) -> str:
    return json.dumps(document, indent=JSON_INDENT)

"""How `scan rules` and `scan explain` print the catalogue, as text and as JSON.

The catalogue is our own static text, so it is printed as it is; only the examples go through
`core.terminal.printable` (some hold tabs, line breaks or control characters on purpose, and a run
of 20 or more of one character is shown as a count so a 200-space example stays readable).
Regular expressions are printed raw: `printable` would double every backslash. Standard library
only.
"""

import json
from collections.abc import Mapping, Sequence
from itertools import groupby
from typing import Final

from yakiire.core.terminal import printable
from yakiire.security.catalog import RuleSpec
from yakiire.security.models import RULESET_VERSION
from yakiire.security.rules import patterns

NO_TAG: Final = "-"
PADDED: Final = 6  # table columns before the title, which is last and not padded
SEPARATOR: Final = "  "
INDENT: Final = "  "
LABEL_WIDTH: Final = 12
RUN_MIN: Final = 20  # a run this long of one character is shown as a count
_RUN_NAMES: Final = {" ": "space", "\t": "tab", "\n": "newline"}


def rules_text(specs: Sequence[RuleSpec]) -> str:
    """One aligned row per rule, then `N rules, ruleset V`."""
    rows = [
        (
            spec.id,
            spec.severity,
            spec.confidence,
            spec.where,
            spec.category,
            spec.ast or NO_TAG,
            spec.title,
        )
        for spec in specs
    ]
    widths = [max((len(row[column]) for row in rows), default=0) for column in range(PADDED)]
    lines = [
        SEPARATOR.join(
            [cell.ljust(width) for cell, width in zip(row[:-1], widths, strict=True)] + [row[-1]]
        )
        for row in rows
    ]
    lines.append(f"{len(specs)} rules, ruleset {RULESET_VERSION}")
    return "\n".join(lines)


def rules_json(specs: Sequence[RuleSpec]) -> str:
    payload = {"ruleset_version": RULESET_VERSION, "rules": [_row(spec) for spec in specs]}
    return _dump(payload)


def explain_text(spec: RuleSpec) -> str:
    """Everything about one rule: what it is, how it detects, its regexes and its examples."""
    lines = [f"{spec.id}  {spec.title}", f"ruleset {RULESET_VERSION}", ""]
    fields = (
        ("severity", spec.severity),
        ("confidence", spec.confidence),
        ("where", spec.where),
        ("category", spec.category),
        ("ast", spec.ast or NO_TAG),
        ("method", spec.method),
        ("detection", spec.detection),
        ("basis", ", ".join(spec.basis)),
    )
    lines.extend(f"{label.ljust(LABEL_WIDTH)}{value}" for label, value in fields)
    lines.extend(_pattern_lines(spec))
    lines.extend(_example_lines("positive examples", spec.positive))
    lines.extend(_example_lines("negative examples", spec.negative))
    return "\n".join(lines)


def explain_json(spec: RuleSpec) -> str:
    payload = {
        **_row(spec),
        "ruleset_version": RULESET_VERSION,
        "method": spec.method,
        "detection": spec.detection,
        "basis": list(spec.basis),
        "patterns": {name: _sources_of(name) for name in spec.patterns},
        "positive_examples": list(spec.positive),
        "negative_examples": list(spec.negative),
    }
    return _dump(payload)


def _dump(payload: Mapping[str, object]) -> str:
    return json.dumps(payload, separators=(",", ":"))


def _row(spec: RuleSpec) -> dict[str, object]:
    return {
        "id": spec.id,
        "title": spec.title,
        "severity": spec.severity,
        "confidence": spec.confidence,
        "where": spec.where,
        "category": spec.category,
        "ast": spec.ast,
    }


def _sources_of(name: str) -> list[str]:
    """The regex strings of a constant; a scan function has none."""
    return list(patterns.sources(name)) if name in patterns.PATTERN_NAMES else []


def _pattern_lines(spec: RuleSpec) -> list[str]:
    if not spec.patterns:
        return []
    lines = ["", "patterns"]
    for name in spec.patterns:
        found = _sources_of(name)
        if not found:
            lines.append(f"{INDENT}{name}  (a scan function, not a regex)")
        lines.extend(f"{INDENT}{name}[{index}]  {source}" for index, source in enumerate(found))
    return lines


def _example_lines(heading: str, examples: tuple[str, ...]) -> list[str]:
    if not examples:
        return []
    return ["", heading, *(f"{INDENT}{_example(text)}" for text in examples)]


def _example(text: str) -> str:
    """`text` with unsafe characters escaped and long runs of one character shown as a count."""
    parts: list[str] = []
    for char, group in groupby(text):
        count = len(list(group))
        if count >= RUN_MIN:
            parts.append(f"[{count} x {_RUN_NAMES.get(char) or printable(char)}]")
        else:
            parts.append(printable(char) * count)
    return "".join(parts)

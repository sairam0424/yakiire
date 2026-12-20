"""Token rows of lane s12 (the supply-chain scan wiring): the `Entry` of each NEW paragraph.

`loader.wave2_tokens` hands these rows to `test_docs_ledger.py`. The row of a paragraph that already
has an `Entry` in the older ledger files is edited there, not here: two entries must not claim one
paragraph. The documentation units of the wave add the rows of the paragraphs they add.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from tests.contracts.test_docs_ledger_checks import (
    cmd,
    code,
    literal,
    module,
    of,
    opt,
    path,
    val,
)
from tests.contracts.test_docs_ledger_support import Entry
from yakiire.security.baseline import TIERS as SCAN_TIERS

SCAN_OPTIONS: Final = (
    "--output",
    "--json",
    "--record",
    "--home",
    "--tier",
    "--baseline",
    "--skillspector",
)

README_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "**What a scan writes, and wh",
        (
            opt("scan skill", *SCAN_OPTIONS),
            opt("scan plugin", *SCAN_OPTIONS),
            cmd("", "scan plugin"),
            path("$YAKIIRE_HOME", "~/.yakiire"),
            of(frozenset(SCAN_TIERS), "domain", "external", "always-on", "core"),
            code(
                "baseline_ignored_for_tier",
                "baseline_unapproved",
                "baseline_stale",
                "ledger_tampered",
                "scanner.skillspector.enabled",
                "scanner.skillspector.osv_ack",
                "scan_status",
            ),
            literal(
                "a field path of the JSON report that a reader reaches by its keys; "
                "test_docs_report_field and the exit-table tests read the report itself",
                "external.skillspector",
            ),
        ),
    ),
)

EXTERNAL_FIELD: Final = literal(
    "a field path of the JSON report that a reader reaches by its keys; "
    "test_docs_report_field and the exit-table tests read the report itself",
    "external.skillspector",
)

CHANGELOG_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "- `scan skill` and `scan plu",
        (
            cmd("", "scan skill", "scan plugin"),
            val("scan skill", "--output FILE", "--home DIR", "--baseline FILE"),
            opt(
                "scan skill", "--record", "--tier", "--skillspector", "--output", "--json", "--home"
            ),
            opt(
                "scan plugin",
                "--record",
                "--tier",
                "--skillspector",
                "--output",
                "--json",
                "--home",
            ),
            path("$YAKIIRE_HOME", "~/.yakiire"),
        ),
    ),
    Entry(
        "- A baseline (`--baseline`)",
        (
            opt("scan skill", "--baseline", "--tier"),
            opt("scan plugin", "--baseline", "--tier"),
            of(frozenset(SCAN_TIERS), "domain", "external", "core", "always-on"),
            code(
                "baseline_ignored_for_tier",
                "baseline_unapproved",
                "baseline_stale",
                "ledger_tampered",
            ),
        ),
    ),
    Entry(
        "- `--skillspector` adds the",
        (
            cmd("", "scan plugin"),
            opt("scan skill", "--skillspector", "--json"),
            opt("scan plugin", "--skillspector", "--json"),
            EXTERNAL_FIELD,
            code("scan_status", "scanner.skillspector.enabled", "scanner.skillspector.osv_ack"),
        ),
    ),
    Entry(
        "- Proposal: `--home` on its",
        (
            opt("scan skill", "--home", "--record", "--baseline", "--skillspector", "--tier"),
            opt("scan plugin", "--home", "--record", "--baseline", "--skillspector", "--tier"),
        ),
    ),
    Entry(
        "- Proposal: a SkillSpector r",
        (
            EXTERNAL_FIELD,
            opt("scan skill", "--json"),
            code("error", "skillspector_not_found", "skillspector_timeout"),
        ),
    ),
    Entry(
        "- Proposal: a baseline that",
        (of(frozenset(SCAN_TIERS), "domain", "external", "core", "always-on"),),
    ),
    Entry(
        "- Proposal: the notes that t",
        (
            code(
                "reason: baseline_ignored_for_tier",
                "reason: baseline_stale",
                "reason: baseline_unapproved",
                "reason: ledger_tampered",
                "note: report written to",
                "note: recorded run",
                "reason: partial_coverage",
            ),
        ),
    ),
    Entry(
        "- Proposal: how a baseline i",
        (
            code(
                "baseline",
                "baseline:",
                "baseline_sha256",
                "tier",
                "ruleset_version",
                "entries",
                "reason",
                "scan",
            ),
            opt("scan skill", "--record", "--tier"),
            opt("scan plugin", "--record", "--tier"),
        ),
    ),
)

SECURITY_SCAN_OPTIONS: Final = (
    "--output",
    "--record",
    "--home",
    "--tier",
    "--baseline",
    "--skillspector",
)

SECURITY_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "- `yakiire scan` letting a b",
        (
            cmd("", "yakiire scan"),
            opt("scan skill", "--skillspector"),
            opt("scan plugin", "--skillspector"),
            code("scanner.skillspector.enabled", "scanner.skillspector.osv_ack", "config.yaml"),
        ),
    ),
    Entry(
        "- `scan skill` and `scan plu",
        (
            cmd("", "scan skill", "scan plugin"),
            opt("scan skill", *SECURITY_SCAN_OPTIONS),
            opt("scan plugin", *SECURITY_SCAN_OPTIONS),
            code("yakiire.db", "config.yaml"),
            path("$YAKIIRE_HOME", "~/.yakiire"),
        ),
    ),
    Entry(
        "- **A scan baseline is only",
        (
            opt("scan skill", "--baseline", "--tier", "--home"),
            opt("scan plugin", "--baseline", "--tier", "--home"),
            of(frozenset(SCAN_TIERS), "always-on", "core", "domain", "external"),
            code(
                "baseline_ignored_for_tier",
                "baseline_unapproved",
                "baseline_stale",
                "ledger_tampered",
                "config.yaml",
            ),
        ),
    ),
    Entry(
        "- **SkillSpector is a progra",
        (
            module("core.proc"),
            opt("scan skill", "--skillspector"),
            opt("scan plugin", "--skillspector"),
            code(
                "scanner.skillspector.enabled",
                "scanner.skillspector.osv_ack",
                "config.yaml",
                "osv_ack",
                "PATH",
                "HOME",
                "skillspector",
                "scan_status",
                "skillspector_not_found",
                "skillspector_timeout",
            ),
        ),
    ),
)

TOKENS: Final[Mapping[str, tuple[Entry, ...]]] = MappingProxyType(
    {
        "README.md": README_TOKENS,
        "CHANGELOG.md": CHANGELOG_TOKENS,
        "SECURITY.md": SECURITY_TOKENS,
    }
)

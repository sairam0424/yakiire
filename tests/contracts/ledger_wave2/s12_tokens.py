"""Token rows of lane s12 (the supply-chain scan wiring): the `Entry` of each NEW paragraph.

`loader.wave2_tokens` hands these rows to `test_docs_ledger.py`. The row of a paragraph that already
has an `Entry` in the older ledger files is edited there, not here: two entries must not claim one
paragraph. The documentation units of the wave add the rows of the paragraphs they add.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from tests.contracts.test_docs_ledger_checks import cmd, code, literal, of, opt, path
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

TOKENS: Final[Mapping[str, tuple[Entry, ...]]] = MappingProxyType(
    {
        "README.md": README_TOKENS,
        "CHANGELOG.md": (),
        "SECURITY.md": (),
    }
)

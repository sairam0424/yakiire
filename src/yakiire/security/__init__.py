"""The static skill and plugin scanner (S12 part 1).

Reads a skill or plugin folder and reports what a static look can see: hidden text, injected
instructions, remote execution, credential reads, sends, MCP configuration, binaries. It never
runs or imports anything it reads, uses no network and calls no model. A clean result means "no
static finding", not "safe".

This is the public surface, standard library only: it compiles no regex and reads no file at
import. The folder-hash names live in `yakiire.core.folderhash` and are re-exported here
(decision D-S12-3). The scan entry points live in the scanner module and are exported lazily
(PEP 562), so that importing the command line, or this package, never loads the scanner: asking
for `scan_skill`, `scan_plugin`, `PluginScanner` or `scan_text` is what imports it.
"""

from typing import TYPE_CHECKING, Final

from yakiire.core.folderhash import (
    FolderHasher,
    HashRefused,
    TreeManifest,
    folder_hash,
    skill_sha256,
    tree_manifest,
)
from yakiire.security.errors import ScanInputError, ScanInternalError, SecurityError
from yakiire.security.models import (
    RULESET_VERSION,
    Finding,
    PluginScanResult,
    Recommendation,
    ScanOptions,
    ScanResult,
    ScanSummary,
    Severity,
    TextScanResult,
)

if TYPE_CHECKING:  # the names the lazy lookup below gives, for the type checker
    from yakiire.security.scanner import PluginScanner, scan_plugin, scan_skill, scan_text

__all__ = [
    "RULESET_VERSION",
    "Finding",
    "FolderHasher",
    "HashRefused",
    "PluginScanResult",
    "PluginScanner",
    "Recommendation",
    "ScanInputError",
    "ScanInternalError",
    "ScanOptions",
    "ScanResult",
    "ScanSummary",
    "SecurityError",
    "Severity",
    "TextScanResult",
    "TreeManifest",
    "folder_hash",
    "scan_plugin",
    "scan_skill",
    "scan_text",
    "skill_sha256",
    "tree_manifest",
]

_SCANNER_EXPORTS: Final = frozenset({"PluginScanner", "scan_plugin", "scan_skill", "scan_text"})


def __getattr__(name: str) -> object:
    """The scan functions and the plugin scanner, imported when first asked for (PEP 562)."""
    if name in _SCANNER_EXPORTS:
        from yakiire.security import scanner

        return getattr(scanner, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted({*globals(), *_SCANNER_EXPORTS})

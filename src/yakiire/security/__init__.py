"""The static skill and plugin scanner (S12 part 1).

Reads a skill or plugin folder and reports what a static look can see: hidden text, injected
instructions, remote execution, credential reads, sends, MCP configuration, binaries. It never
runs or imports anything it reads, uses no network and calls no model. A clean result means "no
static finding", not "safe".

This is the public surface, standard library only: it compiles no regex and reads no file at
import. The folder-hash names live in `yakiire.core.folderhash` and are re-exported here
(decision D-S12-3). The scan entry points (`scan_skill`, `scan_plugin`, `scan_text`,
`PluginScanner`) will join it with the scanner module, exported lazily so that importing the
command line never loads the scanner.
"""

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
    Severity,
    TextScanResult,
)

__all__ = [
    "RULESET_VERSION",
    "Finding",
    "FolderHasher",
    "HashRefused",
    "PluginScanResult",
    "Recommendation",
    "ScanInputError",
    "ScanInternalError",
    "ScanOptions",
    "ScanResult",
    "SecurityError",
    "Severity",
    "TextScanResult",
    "TreeManifest",
    "folder_hash",
    "skill_sha256",
    "tree_manifest",
]

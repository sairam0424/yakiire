"""The scan report: the scan-report/1 object of S12 4.2 and the line of JSON that prints it.

The object is what `ScanResult.to_dict` builds, key for key in the order of the spec, and its
`report_sha256` is the SHA-256 of the canonical JSON (`core.canonical_json`) of the same object
without that key: it is worked out from the result and never stored, so it cannot disagree with
what it covers. It holds no time stamp and does not depend on `--fail-on`, so two runs over one
tree, started from one folder, print the same bytes.

What is printed is one line per path: compact, keys sorted at every depth, and ASCII only. A name
or an excerpt that holds a bidirectional override, a zero-width character, an escape or a line
separator reaches the terminal as a `\\uXXXX` escape, never raw (JSON leaves only the delete
character, U+007F, which is escaped here). The same object read back and put through canonical
JSON gives the same digest, so a report can be checked from the line alone.

A plugin prints `{is_complete, plugin, recommendation, skills}` and a text scan prints
`{findings, is_complete, reasons}`; the spec gives neither a schema string. Standard library only.
"""

import json
from typing import Final

from yakiire.security.models import PluginScanResult, ScanResult, TextScanResult

_DELETE: Final = "\x7f"
_DELETE_ESCAPE: Final = "\\u007f"


def to_report(result: ScanResult) -> dict[str, object]:
    """The scan-report/1 object of `result`, with its `report_sha256` last."""
    return result.to_dict()


def report_json(result: ScanResult) -> str:
    """The report of `result` as one line of JSON (see the module docstring)."""
    return _line(to_report(result))


def plugin_report(result: PluginScanResult) -> dict[str, object]:
    """The object `scan plugin` prints: the whole tree and each skill, each a scan report."""
    return result.to_dict()


def plugin_json(result: PluginScanResult) -> str:
    return _line(plugin_report(result))


def text_report(result: TextScanResult) -> dict[str, object]:
    """The object `scan text` prints."""
    return result.to_dict()


def text_json(result: TextScanResult) -> str:
    return _line(text_report(result))


def _line(document: dict[str, object]) -> str:
    """`document` as one compact line, keys sorted, with nothing a terminal could act on.

    `ensure_ascii` escapes every non-ASCII character and every control character below U+0020;
    U+007F is ASCII and is the one that is left, so it is escaped here. In JSON text it can only
    stand inside a string, so replacing it cannot change the structure.
    """
    text = json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return text.replace(_DELETE, _DELETE_ESCAPE)

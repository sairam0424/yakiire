"""The scan report: the scan-report/1 object of S12 4.2 and the line of JSON that prints it.

The object is what `ScanResult.to_dict` builds, key for key in the order of the spec, and its
`report_sha256` is the SHA-256 of the canonical JSON (`core.canonical_json`) of the same object
without that key: it is worked out from the result and never stored, so it cannot disagree with
what it covers. It holds no time stamp and does not depend on `--fail-on`, so two runs over one
tree, started from one folder, print the same bytes.

What is printed is one line per path: compact, keys sorted at every depth, and ASCII only. A name
or an excerpt that holds a bidirectional override, a zero-width character, an escape or a line
separator reaches the terminal as a `\\uXXXX` escape, never raw (so does the delete character,
U+007F). The same object read back and put through canonical JSON gives the same digest, so a
report can be checked from the line alone.

A plugin prints `{is_complete, plugin, recommendation, skills}` and a text scan prints
`{findings, is_complete, reasons}`; the spec gives neither a schema string. Standard library only.
"""

import json

from yakiire.security.models import PluginScanResult, ScanResult, TextScanResult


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

    `ensure_ascii` writes every character outside the printable ASCII range (U+0020 to U+007E)
    as a `\\uXXXX` escape: controls, the delete character, bidirectional and zero-width
    characters, lone surrogates and everything above. A NaN or an infinity is refused (it is not
    JSON); the digest of a report would refuse it first.
    """
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )

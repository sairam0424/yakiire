"""Canonical JSON: one byte string per value, so a digest of it never depends on key order.

Keys sorted by code point at every depth, no spaces between tokens, non-ASCII kept as UTF-8
(not `\\u` escapes) and NaN or infinity refused. The scan report's `report_sha256`, and later the
ledger, hash these bytes. Standard library only.
"""

import hashlib
import json


def canonical_json(obj: object) -> bytes:
    """`obj` as canonical JSON bytes.

    Raises ValueError for NaN or infinity and TypeError for a value JSON cannot represent: it is
    never turned into a string silently.
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(obj: object) -> str:
    """The SHA-256 of `canonical_json(obj)` as 64 lowercase hex characters, with no prefix."""
    return hashlib.sha256(canonical_json(obj)).hexdigest()

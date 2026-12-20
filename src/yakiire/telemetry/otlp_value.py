"""OTLP/JSON value layer: AnyValue decode, text scrub, numeric validation, bounded gzip (S05 2.3).

Pure functions over the plain objects `json.loads` returns, no I/O and no network or process
import. This is the lowest layer of the OTLP decoder: the record layer builds on it and never sees
a raw wire value.

* `scrub_text` removes every character of Unicode category Cc, Cs, Zl or Zp (ESC, NUL, newline,
  tab, U+2028, U+2029 and lone surrogates, S05-12). An ordinary space and the zero-width format
  characters (Cf) stay, because the redactor has to see them. `clean_text` is the scrub followed
  by the cut at `MAX_STRING_CHARS`; both run on EVERY decoded string, keys included.
* `inflate_bounded` reads a gzip body in chunks and stops as soon as the output would pass the
  limit, so a decompression bomb never allocates more than one chunk beyond the cap.
* `decode_any_value` decodes one AnyValue one-of; `decode_attributes` decodes a key/value list
  (the first occurrence of a key wins). `to_int` and `to_float` are the numeric validators the
  record layer reuses.

The five caps below are module globals read AT CALL TIME (no default-argument binding), so a test
can lower one with `monkeypatch.setattr`. No error message holds payload text.

Standard library and `telemetry.pipeline_types` only. Nothing here is loaded by `import yakiire`.
"""

from __future__ import annotations

import base64
import math
import re
import zlib
from collections.abc import Callable, Mapping, Sequence
from typing import Final

from yakiire.telemetry.pipeline_types import OtlpDecodeError

#: Decompressed request bodies larger than this answer 413 (S05 2.3).
MAX_BODY_BYTES: int = 64 * 1024 * 1024
#: AnyValue nesting deeper than this decodes to None.
MAX_DEPTH: int = 8
#: At most this many items of an array or key/value list are decoded.
MAX_ARRAY_ITEMS: int = 256
#: At most this many distinct attribute keys are kept per record or resource.
MAX_ATTRS: int = 256
#: Strings are cut to this many characters after the scrub.
MAX_STRING_CHARS: int = 4096

_CHUNK: Final[int] = 64 * 1024
_INT64_MIN: Final[int] = -(2**63)
_INT64_MAX: Final[int] = 2**63 - 1
_INT64_DIGITS: Final[int] = 19
_MAX_NUMBER_TEXT: Final[int] = 512

# Cc is U+0000-001F and U+007F-009F, Zl is U+2028, Zp is U+2029, Cs is U+D800-DFFF.
_FORBIDDEN: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")
_DECIMAL_INT: Final[re.Pattern[str]] = re.compile(r"[+-]?[0-9]+")
_DECIMAL_FLOAT: Final[re.Pattern[str]] = re.compile(
    r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
)


def scrub_text(text: str) -> str:
    """`text` without any character of category Cc, Cs, Zl or Zp."""
    return _FORBIDDEN.sub("", text)


def clean_text(text: str) -> str:
    """`scrub_text`, then the cut at `MAX_STRING_CHARS` (the scrub runs first)."""
    return scrub_text(text)[:MAX_STRING_CHARS]


def inflate_bounded(body: bytes, limit: int | None = None) -> bytes:
    """Inflate a gzip `body`; 413 as soon as the output would pass `limit`, 400 when corrupt.

    `limit` defaults to `MAX_BODY_BYTES`, read at call time. The decompressor is asked for at most
    one chunk at a time, so the whole bomb is never allocated. A truncated stream, a body that is
    not gzip and bytes after the end of the gzip member are all `bad gzip body`.
    """
    cap = max(0, MAX_BODY_BYTES if limit is None else limit)
    inflater = zlib.decompressobj(wbits=31)
    parts: list[bytes] = []
    total = 0
    pending = body
    try:
        while not inflater.eof:
            chunk = inflater.decompress(pending, min(_CHUNK, cap - total + 1))
            pending = inflater.unconsumed_tail
            total += len(chunk)
            if total > cap:
                raise OtlpDecodeError(413, "body too large")
            parts.append(chunk)
            if not chunk and not pending:
                break
    except zlib.error:
        raise OtlpDecodeError(400, "bad gzip body") from None
    if not inflater.eof or inflater.unused_data:
        raise OtlpDecodeError(400, "bad gzip body")
    return b"".join(parts)


def _clamp(number: int) -> int:
    return max(_INT64_MIN, min(_INT64_MAX, number))


def _int_from_text(text: str) -> int | None:
    if _DECIMAL_INT.fullmatch(text) is None:
        return None
    digits = text.lstrip("+-").lstrip("0")
    negative = text.startswith("-")
    if len(digits) > _INT64_DIGITS:
        return _INT64_MIN if negative else _INT64_MAX
    number = int(digits or "0")
    return _clamp(-number if negative else number)


def to_int(value: object) -> int | None:
    """An OTLP int64 as an int clamped to the int64 range, or None when it is not one.

    Accepts a decimal string or a JSON number. A bool, a float with a fraction, a non-finite
    float, text that is not a plain decimal integer and every other type give None.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return _clamp(value)
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            return _clamp(int(value))
        return None
    if isinstance(value, str):
        return _int_from_text(value)
    return None


def to_float(value: object) -> float | None:
    """A finite float from a JSON number or a decimal text, else None (bool, NaN and inf too)."""
    if isinstance(value, bool):
        return None
    number: float
    if isinstance(value, int | float):
        try:
            number = float(value)
        except OverflowError:
            return None
    elif isinstance(value, str):
        if len(value) > _MAX_NUMBER_TEXT or _DECIMAL_FLOAT.fullmatch(value) is None:
            return None
        number = float(value)
    else:
        return None
    return number if math.isfinite(number) else None


def _decode_string(raw: object, _depth: int) -> object:
    return clean_text(raw) if isinstance(raw, str) else None


def _decode_bool(raw: object, _depth: int) -> object:
    return raw if isinstance(raw, bool) else None


def _decode_int(raw: object, _depth: int) -> object:
    return to_int(raw)


def _decode_double(raw: object, _depth: int) -> object:
    return to_float(raw)


def _values_of(raw: object) -> list[object] | None:
    """The `values` list of an arrayValue or kvlistValue, `[]` when absent, None when malformed."""
    if not isinstance(raw, Mapping):
        return None
    values = raw.get("values")
    if values is None:
        return []
    return values if isinstance(values, list) else None


def _decode_array(raw: object, depth: int) -> object:
    values = _values_of(raw)
    if values is None:
        return None
    return [decode_any_value(item, depth + 1) for item in values[:MAX_ARRAY_ITEMS]]


def _decode_kvlist(raw: object, depth: int) -> object:
    values = _values_of(raw)
    if values is None:
        return None
    return _collect_pairs(values[:MAX_ARRAY_ITEMS], depth + 1, MAX_ARRAY_ITEMS)


def _decode_bytes(raw: object, _depth: int) -> object:
    if not isinstance(raw, str) or len(raw) > MAX_STRING_CHARS:
        return None
    try:
        return base64.b64decode(raw, validate=True)
    except ValueError:
        return None


_ONE_OF: Final[tuple[tuple[str, Callable[[object, int], object]], ...]] = (
    ("stringValue", _decode_string),
    ("boolValue", _decode_bool),
    ("intValue", _decode_int),
    ("doubleValue", _decode_double),
    ("arrayValue", _decode_array),
    ("kvlistValue", _decode_kvlist),
    ("bytesValue", _decode_bytes),
)


def decode_any_value(value: object, depth: int = 0) -> object:
    """Decode one AnyValue object; None for anything malformed, unknown or nested too deep.

    Strings are scrubbed and cut, ints are clamped, arrays and key/value lists are capped, bytes
    come back as `bytes` after strict base64 validation. A one-of key that is not known and a
    depth over `MAX_DEPTH` give None; the function never recurses deeper than the cap.
    """
    if depth > MAX_DEPTH or not isinstance(value, Mapping):
        return None
    for name, decoder in _ONE_OF:
        if name in value:
            return decoder(value[name], depth)
    return None


def _collect_pairs(items: Sequence[object], depth: int, limit: int) -> dict[str, object]:
    """Key/value pairs into a dict: first occurrence wins, empty keys skipped, `limit` keys kept."""
    out: dict[str, object] = {}
    for item in items:
        if len(out) >= limit:
            break
        if not isinstance(item, Mapping):
            continue
        raw_key = item.get("key")
        if not isinstance(raw_key, str):
            continue
        key = clean_text(raw_key)
        if not key or key in out:
            continue
        out[key] = decode_any_value(item.get("value"), depth)
    return out


def decode_attributes(items: object) -> dict[str, object]:
    """Decode a `[{key, value}]` list; anything else is `OtlpDecodeError(400)`.

    The first occurrence of a key wins, an empty key is skipped, and at most `MAX_ATTRS` distinct
    keys are kept (the first ones). A value that cannot be decoded is stored as None, so the
    allowlist can count it as dropped.
    """
    if not isinstance(items, list):
        raise OtlpDecodeError(400, "attributes must be a list")
    if not all(isinstance(item, Mapping) for item in items):
        raise OtlpDecodeError(400, "attributes must be key/value objects")
    return _collect_pairs(items, 0, MAX_ATTRS)

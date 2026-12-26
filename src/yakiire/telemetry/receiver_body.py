"""Reading one request body within bounds (S05 2.4, S05-5).

The headers are judged before a single byte is read: the length must be given, plain and within the
wire cap, and the encoding must be one that can be bounded. A gzip body is inflated once as a
pre-check with `otlp_value.inflate_bounded` (there is no second inflater), and the bytes then go on
as they came, so `otlp.decode_logs` sees the wire body and counts its wire size.

Both caps are far below the decoder's own limit on purpose, and both are read at call time.

Standard library, `telemetry.otlp_value`, `telemetry.pipeline_types` and `receiver_guard` only. No
networking import. Nothing here is loaded by `import yakiire`.
"""

from __future__ import annotations

from typing import Final, Protocol

from yakiire.telemetry.otlp_value import inflate_bounded
from yakiire.telemetry.pipeline_types import OtlpDecodeError
from yakiire.telemetry.receiver_guard import (
    STATUS_BAD_REQUEST,
    STATUS_LENGTH_REQUIRED,
    STATUS_TOO_LARGE,
    STATUS_UNSUPPORTED_MEDIA,
    RequestHeaders,
    RequestRefused,
    header_values,
)

#: A request body larger than this as received answers 413.
MAX_WIRE_BYTES: int = 8 * 1024 * 1024
#: A gzip body that inflates past this answers 413.
MAX_DECODED_BYTES: int = 16 * 1024 * 1024

_CHUNK: Final[int] = 64 * 1024


class BodyStream(Protocol):
    def read(self, size: int, /) -> bytes:
        """At most `size` bytes; empty when the sender has nothing more."""


def read_body(headers: RequestHeaders, stream: BodyStream) -> bytes:
    """The body exactly as sent (still gzip if it came so); `RequestRefused` when it may not be.

    Never reads past Content-Length.
    """
    length = _declared_length(headers)
    gzipped = _is_gzip(headers)
    wire = _read_exactly(stream, length)
    if gzipped:
        try:
            inflate_bounded(wire, MAX_DECODED_BYTES)
        except OtlpDecodeError as error:
            raise RequestRefused(error.status, str(error)) from None
    return wire


def _declared_length(headers: RequestHeaders) -> int:
    if header_values(headers, "Transfer-Encoding"):
        raise RequestRefused(STATUS_BAD_REQUEST, "Transfer-Encoding is not accepted")
    values = header_values(headers, "Content-Length")
    if not values:
        raise RequestRefused(STATUS_LENGTH_REQUIRED, "Content-Length is required")
    text = values[0]
    if len(values) > 1 or not (text.isascii() and text.isdigit()):
        raise RequestRefused(STATUS_BAD_REQUEST, "bad Content-Length")
    digits = text.lstrip("0") or "0"
    # The number of digits is judged first: int() raises ValueError for a very long number.
    if len(digits) > len(str(MAX_WIRE_BYTES)) or int(digits) > MAX_WIRE_BYTES:
        raise RequestRefused(STATUS_TOO_LARGE, "body too large")
    return int(digits)


def _is_gzip(headers: RequestHeaders) -> bool:
    encodings = [value.lower() for value in header_values(headers, "Content-Encoding")]
    if encodings == ["gzip"]:
        return True
    if encodings in ([], [""], ["identity"]):
        return False
    raise RequestRefused(STATUS_UNSUPPORTED_MEDIA, "unsupported content encoding")


def _read_exactly(stream: BodyStream, length: int) -> bytes:
    # One buffer, not a list of chunks: a sender of tiny pieces would cost an object per piece.
    wire = bytearray()
    while len(wire) < length:
        chunk = stream.read(min(length - len(wire), _CHUNK))
        if not chunk:
            raise RequestRefused(STATUS_BAD_REQUEST, "the body is shorter than Content-Length")
        wire += chunk
    return bytes(wire)

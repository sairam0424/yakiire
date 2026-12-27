"""S05 M2, unit W11-U1: the bounded request body.

A body that must be refused on its headers is given a stream that fails the test when it is read.
The sizes are written out here (8 MiB on the wire, 16 MiB decoded), not read from the module.
"""

from __future__ import annotations

import gzip
import io
import tracemalloc
import zlib
from email.message import Message

import pytest

from yakiire.telemetry import receiver_body as body
from yakiire.telemetry.otlp import decode_logs
from yakiire.telemetry.receiver_guard import RequestRefused

MIB = 1024 * 1024
WIRE_CAP = 8 * MIB
DECODED_CAP = 16 * MIB


class Unread:
    def read(self, size: int) -> bytes:
        raise AssertionError("the body was read")


class Trickle:
    """A stream that hands back one byte at a time, as a slow socket may."""

    def __init__(self, data: bytes) -> None:
        self._inner = io.BytesIO(data)

    def read(self, size: int) -> bytes:
        return self._inner.read(min(size, 1))


def headers(*pairs: tuple[str, str]) -> Message[str, str]:
    message: Message[str, str] = Message()
    for name, value in pairs:
        message[name] = value
    return message


def sized(data: bytes, *pairs: tuple[str, str]) -> Message[str, str]:
    return headers(("Content-Length", str(len(data))), *pairs)


def gzip_zeros(size: int) -> bytes:
    squeeze = zlib.compressobj(9, zlib.DEFLATED, 31)
    block = bytes(MIB)
    parts = [squeeze.compress(block) for _ in range(size // MIB)]
    parts.append(squeeze.compress(bytes(size % MIB)))
    parts.append(squeeze.flush())
    return b"".join(parts)


def refused_unread(*pairs: tuple[str, str]) -> int:
    with pytest.raises(RequestRefused) as refusal:
        body.read_body(headers(*pairs), Unread())
    return refusal.value.status


def refused(request: Message[str, str], data: bytes) -> int:
    with pytest.raises(RequestRefused) as refusal:
        body.read_body(request, io.BytesIO(data))
    return refusal.value.status


def test_a_plain_body_comes_back_and_nothing_past_its_length_is_read() -> None:
    stream = io.BytesIO(b'{"a":1}GET /next')
    assert body.read_body(headers(("Content-Length", "7")), stream) == b'{"a":1}'
    assert stream.tell() == 7


def test_short_reads_are_joined() -> None:
    assert body.read_body(headers(("Content-Length", "5")), Trickle(b"hello")) == b"hello"


class Pairs:
    """Two bytes at a time: a one-byte object is cached by Python and would hide the cost."""

    def __init__(self, data: bytes) -> None:
        self._inner = io.BytesIO(data)

    def read(self, size: int) -> bytes:
        return self._inner.read(min(size, 2))


def test_tiny_reads_are_not_kept_as_one_object_each() -> None:
    data = bytes(MIB)
    stream, request = Pairs(data), sized(data)
    tracemalloc.start()
    try:
        wire = body.read_body(request, stream)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert wire == data
    assert peak < 4 * len(data)


def test_a_body_shorter_than_its_length_is_400() -> None:
    assert refused(headers(("Content-Length", "10")), b"short") == 400


def test_a_missing_length_is_411() -> None:
    assert refused_unread() == 411


@pytest.mark.parametrize(
    "text", ["-1", "+3", "abc", "1.5", "0x10", "1_000", "1 0", "", "\u00b2", "5, 5"]
)
def test_a_length_that_is_not_a_plain_number_is_400(text: str) -> None:
    assert refused_unread(("Content-Length", text)) == 400


def test_a_repeated_length_is_400() -> None:
    assert refused_unread(("Content-Length", "3"), ("Content-Length", "3")) == 400


@pytest.mark.parametrize(
    "text",
    [str(WIRE_CAP + 1), "4294967296", "9" * 5000],
    ids=["one-over", "4-GiB", "5000-digits"],
)
def test_a_wire_size_over_the_cap_is_413_before_any_read(text: str) -> None:
    assert refused_unread(("Content-Length", text)) == 413


def test_a_wire_size_at_the_cap_is_read() -> None:
    data = bytes(WIRE_CAP)
    assert body.read_body(sized(data), io.BytesIO(data)) == data


def test_leading_zeros_do_not_make_a_length_large() -> None:
    assert body.read_body(headers(("Content-Length", "0" * 20 + "2")), io.BytesIO(b"{}")) == b"{}"


@pytest.mark.parametrize("coding", ["chunked", "gzip", "identity", ""])
def test_transfer_encoding_is_refused_before_any_read(coding: str) -> None:
    assert refused_unread(("Transfer-Encoding", coding)) == 400
    assert refused_unread(("Content-Length", "2"), ("Transfer-Encoding", coding)) == 400


@pytest.mark.parametrize("coding", ["br", "deflate", "zstd", "x-gzip", "gzip, gzip"])
def test_another_content_encoding_is_415_before_any_read(coding: str) -> None:
    assert refused_unread(("Content-Length", "2"), ("Content-Encoding", coding)) == 415


def test_a_repeated_content_encoding_is_415_before_any_read() -> None:
    pairs = (("Content-Encoding", "gzip"), ("Content-Encoding", "identity"))
    assert refused_unread(("Content-Length", "2"), *pairs) == 415


@pytest.mark.parametrize("coding", ["identity", "Identity", ""])
def test_identity_is_the_plain_body(coding: str) -> None:
    request = sized(b"{}", ("Content-Encoding", coding))
    assert body.read_body(request, io.BytesIO(b"{}")) == b"{}"


@pytest.mark.parametrize("coding", ["gzip", "GZIP"])
def test_a_gzip_body_is_checked_and_returned_as_it_came(coding: str) -> None:
    wire = gzip.compress(b'{"resourceLogs":[]}' + b" " * 4000)
    request = sized(wire, ("Content-Encoding", coding))
    received = body.read_body(request, io.BytesIO(wire))
    assert received == wire
    assert decode_logs(received, "application/json", coding).bytes_in == len(wire)


@pytest.mark.parametrize(
    "wire",
    [b"", b"{}", gzip.compress(b"{}")[:-3], gzip.compress(b"{}") + b"x"],
    ids=["empty", "not-gzip", "truncated", "trailing"],
)
def test_a_corrupt_gzip_body_is_400(wire: bytes) -> None:
    assert refused(sized(wire, ("Content-Encoding", "gzip")), wire) == 400


def test_a_decoded_size_at_the_cap_passes_and_one_over_is_413() -> None:
    at_cap = gzip_zeros(DECODED_CAP)
    assert body.read_body(sized(at_cap, ("Content-Encoding", "gzip")), io.BytesIO(at_cap)) == at_cap
    over = gzip_zeros(DECODED_CAP + 1)
    assert refused(sized(over, ("Content-Encoding", "gzip")), over) == 413


def test_a_small_bomb_is_413_without_allocating_what_it_holds() -> None:
    wire = gzip_zeros(128 * MIB)
    assert len(wire) < MIB
    request = sized(wire, ("Content-Encoding", "gzip"))
    tracemalloc.start()
    try:
        assert refused(request, wire) == 413
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < DECODED_CAP + 8 * MIB

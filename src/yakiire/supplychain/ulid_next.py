"""The smallest valid ULID strictly greater than a given one (S12 5.8, the ledger id rule).

The ledger walks its chain in `id` order, so a new event must never get an id that sorts before the
head, whatever the clock says and whichever process drew the id (`core.ids.UlidGenerator` keeps its
order per instance only). `core.ids` is frozen and has no public increment, so the twelve lines that
encode and decode a ULID are copied here with their own tests (test_ledger_ids.py). The successor is
the 128-bit value plus one: the 80-bit random part counts up and carries into the millisecond field,
exactly as the generator does when it runs out of room in one millisecond. Standard library only.
"""

from typing import Final

from yakiire.core.ids import is_ulid

__all__ = ["next_after"]

_ALPHABET: Final = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_DECODE: Final = {char: index for index, char in enumerate(_ALPHABET)}
_LARGEST: Final = (1 << 128) - 1
_CHARS: Final = 26


def next_after(ulid: str) -> str:
    """The ULID that follows `ulid` in sort order, with nothing between them.

    Raises ValueError when `ulid` is not a ULID (the text is not repeated in the message: it may
    come from a tampered row) and OverflowError for the largest ULID, which has no successor.
    """
    if not is_ulid(ulid):
        raise ValueError("not a ULID")
    value = 0
    for char in ulid:
        value = (value << 5) | _DECODE[char]
    if value >= _LARGEST:
        raise OverflowError("no ULID sorts after the largest one")
    value += 1
    chars = []
    for _ in range(_CHARS):
        chars.append(_ALPHABET[value & 31])
        value >>= 5
    return "".join(reversed(chars))

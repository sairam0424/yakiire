"""The token estimator and the line counter (S01 5.3, D-S01-7).

There is no tokenizer and no network: a text is estimated as one token per four UTF-8 bytes,
rounded up, which the spec checked on a fixture against what `claude plugin details` prints (33
against ~40 for the listing, 27 against ~30 for the body, both within the 25% it accepts).
Standard library only.
"""

from yakiire.core.skillfmt.constants import BYTES_PER_TOKEN


def estimate_tokens(text: str) -> int:
    """`ceil(utf8_bytes / 4)`.

    A lone surrogate (which no decoded file holds, but a caller's string may) counts as the three
    bytes it takes, so the estimate never raises.
    """
    size = len(text.encode("utf-8", "surrogatepass"))
    return (size + BYTES_PER_TOKEN - 1) // BYTES_PER_TOKEN


def count_lines(text: str) -> int:
    """The number of lines an editor shows: line feeds, plus one for an unfinished last line.

    This is the spec's `len(text.split("\\n")) - (1 if text.endswith("\\n") else 0)`, so the empty
    text is one line. Only `\\n` ends a line (CRLF text is normalised before it gets here), and
    nothing else does: not a lone carriage return, not U+2028.
    """
    return text.count("\n") + (0 if text.endswith("\n") else 1)

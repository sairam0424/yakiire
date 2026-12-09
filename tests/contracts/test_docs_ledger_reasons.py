"""The reasons that a number of the documents says nothing about the code (see `prose`)."""

from typing import Final

R_DET: Final = "a determiner or pronoun for one item of the sentence; no limit is stated"
R_COUNT: Final = "counts the items that the same sentence lists or shows; no limit"
R_ORDINARY: Final = "an ordinary use of the word (an order, a repeat, a pair), not a figure"
R_EXAMPLE: Final = "an illustration inside the sentence, not a figure of the code"
R_NAME: Final = "digits inside a name, an address or a standard (base64, UTF-8, PEP 263)"
R_EXTERNAL: Final = "a figure of Claude Code or of another program or format, not of yakiire"
R_MEASURED: Final = "a measurement made when the sentence was written, said as one; no limit"
R_VALUE: Final = "the value that an output or a field of the sentence shows, not a limit"
R_RANGE: Final = "the lower end of a range whose other end is tied in the same sentence"
R_FORMAT: Final = "the shape of an output (one line each, one document), shown by the examples"
R_ONE_LINE: Final = "a suppression comment sits on one line: the grammar, pinned by IC-05"
R_LITERAL: Final = "a literal at a call site or in a pattern, with no constant to import"
R_ITEM: Final = "the number of an item of the numbered list that the sentence gives"
R_PLACES: Final = "the three places of the list, tied by the named test of test_docs_ledger"
R_MIME: Final = "the usual line width of MIME, a standard, not a limit of yakiire"
R_RULE_LINE: Final = (
    "the rule reads one physical line at a time: shown by the continued-line tests of "
    "test_docs_gap_exec_reads"
)
R_ONE_IN: Final = "the 1 of '1 in N': the N is tied to a measurement in the same sentence"

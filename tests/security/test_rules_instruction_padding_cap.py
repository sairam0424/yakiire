"""The whole-text pass of INJ-005 stops at the findings cap by itself.

`inj_005` cuts the merge of its two passes at `MAX_FINDINGS`, so a pass that returned more would
give the same public result. The pass over the whole text (vertical padding) still stops at the
cap, because a file of 8 MB can hold some 150,000 runs of line breaks and each would build a
finding that the merge throws away. That bound is not visible in what the rule returns, so it is
pinned on the pass itself.
"""

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.security.models import MAX_FINDINGS
from yakiire.security.rules import instruction

EXTRA = 5  # runs past the cap
PAD_V_UNIT = "x" + "\n" * 50


def test_the_pass_over_the_whole_text_returns_no_more_than_the_findings_cap() -> None:
    view = make_view(PAD_V_UNIT * (MAX_FINDINGS + EXTRA) + "y")
    assert len(instruction._padded_files(view, make_ctx())) == MAX_FINDINGS


def test_a_file_with_fewer_runs_than_the_cap_has_one_finding_for_each() -> None:
    runs = 7
    view = make_view(PAD_V_UNIT * runs + "y")
    assert len(instruction._padded_files(view, make_ctx())) == runs

"""PERM-001 and PERM-002 trust the `ok` flag of a frontmatter that was read before, not its fields.

The reader gives a broken block no keys and no tools, so a test that builds the same block with
empty fields cannot tell whether the rule looks at the flag or at the fields. A caller (or a later
reader) may hand over a block that is not `ok` yet lists fields; Claude loads no fields from such a
block, so the rules say nothing about it.
"""

import pytest

from tests.security.rule_helpers import make_ctx, make_view
from yakiire.core.skillfmt.split import Status
from yakiire.security.frontmatter import Frontmatter
from yakiire.security.rules.platform import perm_001, perm_002

BROKEN_STATUSES: tuple[Status, ...] = (
    "bom",
    "leading_blank_line",
    "leading_whitespace",
    "no_opening_delimiter",
    "unclosed",
)


@pytest.mark.parametrize("status", BROKEN_STATUSES)
def test_a_block_that_is_not_ok_gives_no_finding_even_when_it_lists_open_fields(
    status: Status,
) -> None:
    view = make_view("---\nallowed-tools: Bash\nhooks: {}\n", "SKILL.md")
    given = Frontmatter(
        ok=False,
        keys={"allowed-tools": 2, "hooks": 3},
        name=None,
        description=None,
        allowed_tools=("Bash",),
        body_first_line=None,
        status=status,
    )
    assert perm_001(view, make_ctx(), given) == ()
    assert perm_002(view, make_ctx(), given) == ()

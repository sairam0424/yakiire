"""The pure rules about the code surfaces that discovery finds inside a plugin.

Discovery (`discover`) lists and reads the files of a plugin; this module decides what to say about
what it saw, and reads nothing itself.

`unreadable_frontmatter_issues` names the skill, agent and command files whose frontmatter could
not be read. In a tier that forbids code such a file counts as declaring hooks, so MK-009 refuses
the plugin; the issue (MK-001, at the file) says which file it is and what is really wrong with it.
The detail is fixed text: nothing read from the file is carried into a finding.
"""

from collections.abc import Iterable
from typing import Final

from yakiire.market.models import DiscoveryIssue

__all__ = ["unreadable_frontmatter_issues"]

_UNREADABLE_DETAIL: Final = (
    "the frontmatter cannot be read (not closed, too large or not YAML), "
    "so hooks cannot be ruled out"
)


def unreadable_frontmatter_issues(paths: Iterable[str]) -> tuple[DiscoveryIssue, ...]:
    """A `layout-invalid` issue for each of `paths`, in the order given."""
    return tuple(DiscoveryIssue("layout-invalid", path, _UNREADABLE_DETAIL) for path in paths)

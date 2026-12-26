"""The pure rules about the code surfaces that discovery finds inside a plugin.

Discovery (`discover`) lists and reads the files of a plugin; this module decides what to say about
what it saw, and reads nothing itself.

`unreadable_frontmatter_issues` names the skill, agent and command files whose frontmatter could
not be read. In a tier that forbids code such a file counts as declaring hooks, so MK-009 refuses
the plugin; the issue (MK-001, at the file) says which file it is and what is really wrong with it.
The detail is fixed text: nothing read from the file is carried into a finding.

`case_variant_issues` refuses an entry of the plugin root that is a component folder in another
letter case (`Hooks`, `BIN`), in every tier. A default macOS disk loads such an entry as the
component, while a disk that tells the cases apart does not, so what CI judged is not what a user
runs. Its detail names the entry, which casefolds to one of the fixed names below.

`custom_path_issues` refuses the `skills`, `commands`, `agents` and `workflows` keys of
`plugin.json`, in every tier and whatever their value. Claude Code loads what such a key points
at, and no check reads it, so the default folder is the only place for a skill, a command, an
agent or a workflow. Its detail names the key, one of the four, and never the value.
"""

from collections.abc import Iterable, Mapping
from typing import Final

from yakiire.market.models import DiscoveryIssue

__all__ = ["case_variant_issues", "custom_path_issues", "unreadable_frontmatter_issues"]

# The folders of a plugin that Claude Code loads, in the spelling it documents.
_COMPONENT_FOLDERS: Final = frozenset(
    {"skills", "commands", "agents", "hooks", "bin", "monitors", "workflows"}
)
# The keys of plugin.json that name a place of their own for a skill, command, agent or workflow.
_CUSTOM_PATH_KEYS: Final = ("skills", "commands", "agents", "workflows")
_UNREADABLE_DETAIL: Final = (
    "the frontmatter cannot be read (not closed, too large or not YAML), "
    "so hooks cannot be ruled out"
)


def unreadable_frontmatter_issues(paths: Iterable[str]) -> tuple[DiscoveryIssue, ...]:
    """A `layout-invalid` issue for each of `paths`, in the order given."""
    return tuple(DiscoveryIssue("layout-invalid", path, _UNREADABLE_DETAIL) for path in paths)


def case_variant_issues(rel: str, names: Iterable[str]) -> tuple[DiscoveryIssue, ...]:
    """A `layout-invalid` issue for each of `names` that is a component folder in another case.

    `rel` is the plugin folder from the checkout root and `names` are the entries of its root.
    """
    found: list[DiscoveryIssue] = []
    for name in names:
        folded = name.casefold()
        if folded != name and folded in _COMPONENT_FOLDERS:
            detail = f"{name} differs only in letter case from {folded}; rename it"
            found.append(DiscoveryIssue("layout-invalid", f"{rel}/{name}", detail))
    return tuple(found)


def custom_path_issues(
    rel: str, manifest: Mapping[str, object] | None
) -> tuple[DiscoveryIssue, ...]:
    """A `layout-invalid` issue for each custom component path key that `manifest` has.

    `rel` is the plugin folder from the checkout root and `manifest` the parsed plugin.json. None
    gives no issue: a manifest that cannot be read has its own `manifest-*` issue already.
    """
    if manifest is None:
        return ()
    path = f"{rel}/.claude-plugin/plugin.json"
    return tuple(
        DiscoveryIssue(
            "layout-invalid",
            path,
            f"plugin.json sets {key}, a custom component path that no check reads; "
            "keep the default folder",
        )
        for key in _CUSTOM_PATH_KEYS
        if key in manifest
    )

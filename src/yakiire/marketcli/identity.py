"""Who a move commit is written by: the two git author variables, and nothing else.

No git configuration is read and nothing has a default: a commit is written under the name a user
or a job states on purpose. The values are held to the rule of the commit writer (printable, no
`<` or `>`) here, so a value it would refuse is refused before a blob or a tree is written.

Nothing of `yakiire.market` is imported at module level, so loading the command group stays cheap.
"""

import os
from collections.abc import Mapping
from typing import TYPE_CHECKING, ClassVar, Final

from yakiire.core.errors import YakiireError

if TYPE_CHECKING:
    from yakiire.market.git_port import Identity

__all__ = ["MissingIdentity", "identity_from_env"]

NAME_VARIABLE: Final = "GIT_AUTHOR_NAME"
EMAIL_VARIABLE: Final = "GIT_AUTHOR_EMAIL"
FORBIDDEN: Final = frozenset("<>")


class MissingIdentity(YakiireError):
    """One of the two variables is unset, blank or not plain text."""

    exit_code: ClassVar[int] = 2

    def __init__(self) -> None:
        super().__init__(
            f"a commit needs an author: set {NAME_VARIABLE} and {EMAIL_VARIABLE} "
            "to plain text without < or >"
        )


def _is_usable(text: str) -> bool:
    return bool(text.strip()) and text.isprintable() and not FORBIDDEN.intersection(text)


def identity_from_env(source: Mapping[str, str] | None = None) -> "Identity":
    """The author the environment names; `source` replaces the environment."""
    from yakiire.market.git_port import Identity

    env = os.environ if source is None else source
    name, email = env.get(NAME_VARIABLE, ""), env.get(EMAIL_VARIABLE, "")
    if not (_is_usable(name) and _is_usable(email)):
        raise MissingIdentity
    return Identity(name, email)

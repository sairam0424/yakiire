"""The variable names that a command hands on to a child process as they are.

Both starts of the background sync read this list, so the child reads the layers that a sync in
the terminal reads. `HOME`, `YAKIIRE_HOME` and the agent folder variables are not in it: each
start adds them itself. Nothing here reads the environment.
"""

from typing import Final

__all__ = ["PICKED_NAMES"]

# `YAKIIRE_GROUP` and `YAKIIRE_PERSONAS` choose layers, and a layer may pin a version.
PICKED_NAMES: Final = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "YAKIIRE_GROUP",
    "YAKIIRE_PERSONAS",
)

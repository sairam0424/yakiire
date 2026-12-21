"""File names of the dashboard: the only place where a skill key becomes part of a path.

A skill key reaches the file system only through `page_name`, and only after it fully matches the
name guard of D-S05-21. A key that does not match (empty, `..`, a separator, a NUL, a backslash,
over-long, non-ASCII, a trailing newline) raises ValueError, so no hostile string ever becomes a
file name; a hostile key is only escaped when it is displayed. Both patterns below are used with
`fullmatch` and never with `match` or `search`.
"""

from __future__ import annotations

import re
from typing import Final

MARKER_NAME: Final[str] = ".yakiire-dash.json"
INDEX_FILE: Final[str] = "index.html"
HEALTH_FILE: Final[str] = "health.html"
SKILLS_DIR: Final[str] = "skills"

_NAME_PART: Final[str] = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"

#: One skill key: a name of 1 to 64 characters, optionally `:` and a second name (plugin:skill).
SKILL_KEY_PATTERN: Final[re.Pattern[str]] = re.compile(rf"{_NAME_PART}(:{_NAME_PART})?")

#: Every file name a build may write or remove, relative to the output folder. A skill page name
#: holds 1 to 140 characters of the key alphabet with `~` in place of `:`, and no separator.
PAGE_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(
    rf"{re.escape(INDEX_FILE)}|{re.escape(HEALTH_FILE)}"
    rf"|{re.escape(SKILLS_DIR)}/[A-Za-z0-9._~-]{{1,140}}\.html"
)

_NOT_A_KEY: Final[str] = "not a valid skill key"


def page_name(skill_key: str) -> str:
    """The page of `skill_key`, `skills/<key with : replaced by ~>.html`.

    The replacement is injective because `~` is outside the key alphabet. The longest result is
    134 bytes after the folder (a 129 character key plus `.html`), under the 255 byte limit.
    """
    if SKILL_KEY_PATTERN.fullmatch(skill_key) is None:
        raise ValueError(_NOT_A_KEY)
    return f"{SKILLS_DIR}/{skill_key.replace(':', '~')}.html"

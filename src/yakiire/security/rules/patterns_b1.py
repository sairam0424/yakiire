"""The regular expressions that wave B1 adds to the catalogue of `rules.patterns`, as strings.

The 25 constants of S12 5.3 stay as the spec has them (decision D9, pinned by
`tests/security/test_patterns_golden.py`); what this wave adds lives here, so that no constant of
the spec has to be touched for it. `rules.patterns` merges `B1_SOURCES` after its own names into
the closed mapping that `compiled` and `sources` read, so a constant of this module is compiled
once on first use, is printed by `scan explain` and is found by the ReDoS contract (IC-16) like
any other; `tests/contracts/test_b1_patterns_discovered.py` holds that. Importing this module
compiles nothing, and it must not: a pattern compiled here would be a second catalogue.

Each constant is bounded or has no quantifier that can nest, so the cost of a line stays linear.
Standard library only.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

# the start of a file name: not the tail of a longer name (`monkey4.db`, `my-logins.json`)
_NAME_START: Final = r"(?<![\w.-])"
# a blank of a path, written plain or escaped for a shell (`Application\ Support`)
_BLANK: Final = r"\\? "
# the separator of a Windows path, written plain or doubled inside a string literal
_WIN_SEP: Final = r"[/\\]{1,2}"

# the `User Data` folder of Chrome and Edge on Windows (case-exact, like the file `Local State`)
_USER_DATA: Final = r"(?-i:User" + _BLANK + r"Data)"
# a profile folder of a Chromium on Windows: `Default`, or `Profile` with a number of up to 3 digits
_PROFILE: Final = r"(?:Default|Profile" + _BLANK + r"\d{1,3})"

# the cookie and login stores of browsers, by their place: Safari; the profile folders of Chrome,
# Chromium, Brave, Edge, Arc and Firefox on macOS; the folders of Chrome, Chromium, Brave and Edge
# on Linux and the folder of the Chromium snap (the one of Ubuntu); `Network/Cookies` of a current
# Chromium; `logins.json` and `key4.db` of Firefox; and on Windows `User Data/Local State` and
# `User Data/<profile>/Cookies` (the place of the store before Chrome 96 moved it to `Network`).
# A bare `Local State` or `Cookies` is English, so a name is read only with the folder or the
# file that it belongs to, and `User Data` and `Local State` are case-exact
CRED_001_BROWSER: Final = (
    r"(?i)(?:"
    + _NAME_START
    + r"Cookies\.binarycookies\b"
    + r"|Application"
    + _BLANK
    + r"Support/(?:Google/Chrome|Chromium|BraveSoftware|Microsoft"
    + _BLANK
    + r"Edge|Arc|Firefox)\b"
    + r"|\.config/(?:google-chrome|chromium|BraveSoftware|microsoft-edge)\b"
    + r"|"
    + _NAME_START
    + r"snap/chromium/common/chromium\b"
    + r"|\bNetwork"
    + _WIN_SEP
    + r"Cookies\b"
    + r"|"
    + _NAME_START
    + r"(?:key4\.db|logins\.json)\b"
    + r"|"
    + _USER_DATA
    + _WIN_SEP
    + _PROFILE
    + _WIN_SEP
    + r"Cookies\b"
    + r"|(?-i:User"
    + _BLANK
    + r"Data"
    + _WIN_SEP
    + r"Local"
    + _BLANK
    + r"State\b)"
    + r")"
)

B1_SOURCES: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "CRED_001_BROWSER": (CRED_001_BROWSER,),
    }
)

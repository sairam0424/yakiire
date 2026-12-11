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

# --- a decoded payload that runs (SCAN-EXEC-001) ----------------------------------------------

# The shell pieces of the EXEC_001 patterns of `rules.patterns` (its private `_RUNNER`, `_PATH`,
# `_LAUNCHER`, `_OPTIONS`, `_TEE_HOPS` and `_NOT_JSON_TOOL`), copied because that module imports
# this one; `tests/security/test_patterns_b1_golden.py` holds each copy equal to its original, so
# a program that the download rule reads is read here too, and the two cannot drift apart.
_RUNNER: Final = r"(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|php)"
_PATH: Final = r"(?:[\w.~${}-]*+/)*+"
_LAUNCHER: Final = (
    r"(?:" + _PATH + r"(?:sudo|env)(?:\s++(?:(?-i:-[ughprtTUCDR])\s++\S++|-[\w-]++(?:=\S++)?+|"
    r"[A-Za-z_]\w*+=\S*+))*+\s++){0,2}"
)
_OPTIONS: Final = r"(?:\s++-[\w-]++){0,3}+"
_TEE_HOPS: Final = r"(?:tee(?:\s++[^\s|;&]++){0,5}+\s*+\|\s*+){0,2}+"
_NOT_JSON_TOOL: Final = r"(?!python[0-9.]*+\s+-m\s+json\.tool\s*(?:$|[;&)>#]|\x22\s*(?:[,}\]]|$)))"

# A decoder is a command word and its decode flag, up to 40 characters apart, none of which ends
# a command or a substitution: `base64 -d`, `-D`, a cluster of options that holds a `d`
# (`-di`) or `--decode`; `xxd` with `-r` (alone or in a cluster: `-rp`, `-pr`) or `-revert`, the
# letter case of the flag exact (`-R` is a colour); `openssl enc` with `-d` (`openssl base64 -d` is
# read as `base64`, the name of the program being a word of its own).
# The group is atomic, so a command is read at its first flag and the cost stays linear. A
# decompressor (`gunzip`, `zcat`, `unzip -p`) is not a decoder here: `zcat data.gz | python3
# report.py` is how data is read.
_DECODE_GAP: Final = r"[^\n|;&)`]{0,40}?"
_BASE64_FLAG: Final = r"(?:-[A-Za-z]{0,3}[dD][A-Za-z]{0,6}|--decode)(?![\w-])"
_XXD_FLAG: Final = r"-(?:[A-Za-z]{0,3}(?-i:r)[A-Za-z]{0,3}|revert)(?![\w-])"
_OPENSSL_FLAG: Final = r"-d(?![\w-])"
_DECODER: Final = (
    _NAME_START
    + r"(?:base64\b(?>"
    + _DECODE_GAP
    + r"\s"
    + _BASE64_FLAG
    + r")|xxd\b(?>"
    + _DECODE_GAP
    + r"\s"
    + _XXD_FLAG
    + r")|openssl\s++enc\b(?>"
    + _DECODE_GAP
    + r"\s"
    + _OPENSSL_FLAG
    + r"))"
)

# What the decoded text is handed to, in the three shapes of EXEC_001: [0] a pipe, with what the
# download rule allows between the pipe and the program (a `tee`, `sudo` or `env` with options, a
# path) and the same pass over `python -m json.tool`, which pretty-prints what it reads; [1] a
# command substitution (a quote, `$(` or a backquote) that the program runs: `eval "$(...)"`,
# `bash -c "$(...)"`; [2] a process substitution that the program reads: `bash <(...)`,
# `source <(...)`, `. <(...)`. Each is bounded (200 characters between the decoder and the pipe or
# the end of the substitution) and the tail of [0] is possessive.
EXEC_001_DECODE: Final = (
    r"(?i)"
    + _DECODER
    + r"[^\n|;&]{0,200}+\|\s*+"
    + _TEE_HOPS
    + _LAUNCHER
    + _PATH
    + _NOT_JSON_TOOL
    + _RUNNER
    + r"\b",
    r"(?i)"
    + _NAME_START
    + r"(?:eval|"
    + _RUNNER
    + _OPTIONS
    + r")\s++\\?+[\"']?+(?:\$\([^\n)]{0,200}?|`[^\n`]{0,200}?)"
    + _DECODER,
    r"(?i)(?:"
    + _NAME_START
    + r"(?:source|"
    + _RUNNER
    + r")|(?<![^\s;&|(`\x22\x27])\.)"
    + _OPTIONS
    + r"\s*+(?:<\s*+)?<\([^\n)]{0,200}?"
    + _DECODER,
)

B1_SOURCES: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "CRED_001_BROWSER": (CRED_001_BROWSER,),
        "EXEC_001_DECODE": EXEC_001_DECODE,
    }
)

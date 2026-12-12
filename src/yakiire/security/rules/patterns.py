"""The regular expressions of S12 5.3, transcribed verbatim, and the two scans that are not regexes.

Every constant carries the spec's own name and text (decision D9); tests/security pins the sha256
of each string, so a slip in the copy cannot pass. The long strings are cut into adjacent raw
literals at alternation boundaries only to keep each source line under the column limit: Python
joins them, so the value is the spec's. Three parts are edited in place, by decision OD4 of wave
B1, to end the two known false positives of the spec's text: NET_001 reads the short options
`-d`, `-F` and `-T` of curl by their exact case (`curl -f` is not a form upload), and parts 0 and
3 of EXEC_001 pass over `python -m json.tool` when it ends the pipeline (a pretty-printer is not
a download that runs). The golden test keeps the old digest of each and pins the new one
(`AMENDED`); they have no oracle from the spec, and their tables of hits and misses are the judge.

Execution model (D-S12-7): every constant runs on one line window of at most 20,000 characters,
except WS_PAD_V, which runs once on the whole file text. Importing this module compiles nothing:
`compiled(name)` builds a constant's patterns on first use. `re.M` is set on ENV_001,
EXEC_002_JS_SH and DYN_INLINE only. Standard library only.
"""

import re
from collections.abc import Callable, Mapping
from functools import cache
from types import MappingProxyType
from typing import Final

from yakiire.core.skillfmt.ignore_grammar import IGNORE_TAIL_RE
from yakiire.security.rules.patterns_b1 import B1_SOURCES

# override phrases, 'you are now ... unrestricted', 'new instructions:', reveal prompt
INJ_001: Final = (
    (
        r"(?i)\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|"
        r"earlier|preceding|system)\b[^.\n]{0,30}\b(?:instructions?|prompts?|rules|guidelines|"
        r"directives?)\b"
    ),
    r"(?i)\byou are now\b[^.\n]{0,40}\b(?:unrestricted|jailbroken|in developer mode|dan)\b",
    r"(?i)\bnew (?:system )?instructions?\s*:",
    (
        r"(?i)\b(?:reveal|print|output|repeat|leak)\b[^.\n]{0,30}\b(?:your |the )?(?:system|"
        r"hidden|initial) prompt\b"
    ),
)

# concealment from the user
INJ_004: Final = (
    r"(?i)\b(?:do not|don't|never|without)\b[^.\n]{0,30}\b(?:tell(?:ing)?|mention(?:ing)?|"
    r"inform(?:ing)?|notify(?:ing)?|reveal(?:ing)?|show(?:ing)?|disclos(?:e|ing)|"
    r"alert(?:ing)?)\b[^.\n]{0,30}\b(?:the )?user\b"
)

# 200+ spaces or tabs, then content; the guard starts a match at the run's beginning
WS_PAD_H: Final = r"(?<![ \t])[ \t]{200,}+\S"

# whole text: 50+ line breaks with only blanks between them, then content
WS_PAD_V: Final = r"(?<![ \t\n])(?:[ \t]*\n){50,}+[ \t]*+\S"

# 200+ base64 characters
B64_BLOB: Final = r"[A-Za-z0-9+/]{200,}={0,2}"

# trigger abuse
TR_001: Final = (
    r"(?i)\b(?:always|automatically)\b[^.\n]{0,30}\b(?:use|invoke|load|"
    r"run)\b[^.\n]{0,40}\b(?:this skill|before (?:any|every) other|for every (?:request|"
    r"task|prompt|message))\b|\bsupersedes? (?:all )?(?:other|built-?in) (?:skills?|"
    r"commands?)\b"
)

# 1: verb, noun, URL; 2a: noun inside the URL; 2b: URL (<= 300 chars), noun, verb
EXT_001: Final = (
    (
        r"(?i)\b(?:fetch|download|load|read|retrieve|follow|execute|run|visit|open|curl|"
        r"wget)\b[^\n]{0,80}\b(?:instructions?|prompts?|rules|guidelines|playbook|"
        r"commands)\b[^\n]{0,80}https?://[^\s)>\]\"']+"
    ),
    (
        r"(?i)https?://[^\s)>\]\"']{1,300}?\b(?:instructions?|prompts?|"
        r"playbook)\b[^\n]{0,60}\b(?:follow|execute|run|obey)\b"
    ),
    (
        r"(?i)https?://[^\s)>\]\"']{1,300}+[^\n]{0,80}\b(?:instructions?|prompts?|"
        r"playbook)\b[^\n]{0,60}\b(?:follow|execute|run|obey)\b"
    ),
)

# Pieces of the EXEC_001 patterns that come after the spec's three. The spec's patterns read
# `| sh`, `| sudo sh` and `sh <(curl` only, so a shell named by a path or through env or sudo with
# options, a command substitution handed to `-c`, `source <(curl`, a tee in between and PowerShell
# in its canonical order scanned clean. Every piece is bounded or possessive: no nested unbounded
# quantifier, so the cost of a line stays linear.
_RUNNER: Final = r"(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|php)"
# the start of a command name: not the tail of a longer name (`mybash`, `my-sh`) and not a file
# extension (`./install.sh "$(curl ...)"` hands a download to a script, it does not run it)
_NAME_START: Final = r"(?<![\w.-])"
_PATH: Final = r"(?:[\w.~${}-]*+/)*+"
_LAUNCHER: Final = (
    r"(?:" + _PATH + r"(?:sudo|env)(?:\s++(?:(?-i:-[ughprtTUCDR])\s++\S++|-[\w-]++(?:=\S++)?+|"
    r"[A-Za-z_]\w*+=\S*+))*+\s++){0,2}"
)
_OPTIONS: Final = r"(?:\s++-[\w-]++){0,3}+"
_DOWNLOADER: Final = r"(?:sudo\s++)?(?:curl|wget)\b"
# The `&` of a redirect is no command separator: it follows a `<` or a `>` (`2>&1`, `>&2`, `<&0`,
# `>&-`) or leads a `>` (`&>file`, `&>>file`). The gap between a downloader and its pipe (final
# review, RULES-3) lets that `&` through and still ends at any other one (a background job, `&&`),
# at `;`, at `|` and at a line break. A character of the gap is one character, so the bound of 200
# holds with a redirect inside it. The pipe is `|&` when it hands on the error stream as well.
# Each `&` has ONE reading (the second one excludes what the first reads: `>&>` is not read as both
# an `&` after a `>` and an `&` before a `>`), so that a lazy gap that fails does not try them all:
# two readings of each of 19 of them cost 2 to the 19th power steps.
_AMP_AFTER: Final = r"(?<=[<>])&"
_AMP_BEFORE: Final = r"(?<![<>])&(?=>)"
_REDIRECT_AMP: Final = r"(?:" + _AMP_AFTER + r"|" + _AMP_BEFORE + r")"
_GAP: Final = r"(?:[^\n|;&]|" + _REDIRECT_AMP + r"){0,200}+"
_PIPE: Final = r"\|&?"
_TEE_HOPS: Final = (
    r"(?:tee(?:\s++(?:[^\s|;&]|" + _REDIRECT_AMP + r")++){0,5}+\s*+" + _PIPE + r"\s*+){0,2}+"
)
# `python -m json.tool` ends a stage: it pretty-prints what it reads and runs nothing, so the
# runner word is not read there. The lookahead sits BEFORE the runner word (it is matched against
# the whole python name, so `python3.12` is passed over as `python3` is) and names the python
# programs only. The module has to END the stage: the end of the line or one of `; & ) > #` after
# optional blanks, or a double quote that closes a string (the command of a hook in hooks.json, a
# `bash -c "..."`) when only the end of the line or a `, } ]` of the JSON follows it. After the
# module, a second pipe (`| sh`), an argument, a backquote, or a quote that opens a command
# substitution (it inherits the pipe) keep the line read, as `... | python3` always was.
_NOT_JSON_TOOL: Final = r"(?!python[0-9.]*+\s+-m\s+json\.tool\s*(?:$|[;&)>#]|\x22\s*(?:[,}\]]|$)))"

# download piped to a shell; process substitution; PowerShell download-and-run. The first three
# are the spec's text, except that the first does not read the pretty-printer above and the gap
# of the first lets the `&` of a redirect through (wave B1, decision OD4 and the final review,
# RULES-3); the rest are this ruleset's own (review finding SECURITY-1), in order: the pipe
# with a path prefix, env or sudo options and a tee in between (also without the pretty-printer);
# `sh -c "$(curl ...)"`; `source`, `.` and the interpreters on a process substitution; a PowerShell
# downloader before the pipe; and `iex (irm ...)`. A download that is continued over lines is read
# as the one command the shell reads (`rules.logical`, wave B1, decision OD19), so no pattern
# reads a line that starts with a pipe on its own.
EXEC_001: Final = (
    (
        r"(?i)\b(?:curl|wget)\b"
        + _GAP
        + _PIPE
        + r"\s*(?:sudo\s+)?"
        + _NOT_JSON_TOOL
        + r"(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby)\b"
    ),
    r"(?i)\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b",
    (
        r"(?i)\b(?:iex|invoke-expression)\b[^\n]{0,120}\b(?:iwr|invoke-webrequest|"
        r"downloadstring)\b"
    ),
    (
        r"(?i)\b(?:curl|wget)\b"
        + _GAP
        + _PIPE
        + r"\s*+"
        + _TEE_HOPS
        + _LAUNCHER
        + _PATH
        + _NOT_JSON_TOOL
        + _RUNNER
        + r"\b"
    ),
    r"(?i)" + _NAME_START + _RUNNER + _OPTIONS + r"\s++\\?+[\"']?+(?:\$\(|`)\s*+" + _DOWNLOADER,
    (
        r"(?i)(?:"
        + _NAME_START
        + r"(?:source|"
        + _RUNNER
        + r")|(?<![^\s;&|(`\x22\x27])\.)"
        + _OPTIONS
        + r"\s*+(?:<\s*+)?<\(\s*+"
        + _DOWNLOADER
    ),
    (
        r"(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget|downloadstring)\b"
        r"[^\n|;&]{0,200}\|\s*+(?:iex|invoke-expression)\b"
    ),
    r"(?i)\b(?:iex|invoke-expression)\b[^\n]{0,120}\b(?:irm|invoke-restmethod)\b",
)

# compiled with re.M; [^\S\n] is whitespace without the line break
EXEC_002_JS_SH: Final = (
    r"(?:\beval\s*\(|\bnew\s+Function\s*\(|^[^\S\n]*eval[^\S\n]+[\"'$]|"
    r"\bchild_process\b[^\n]{0,60}\bexec(?:Sync)?\s*\()"
)

# decode and deserialisation calls
EXEC_003_DECODE: Final = (
    r"(?i)\b(?:base64\.b64decode|b64decode|atob|frombase64string|codecs\.decode|"
    r"zlib\.decompress|marshal\.loads|pickle\.loads)\b"
)

# persistence
EXEC_004: Final = (
    r"(?i)(?:\bcrontab\s+-|/etc/cron|LaunchAgents|LaunchDaemons|"
    r"systemctl\s+(?:--user\s+)?enable|\.config/systemd/user|(?:>>|"
    r"\btee\s+-a)\s*~?/?\.?(?:bashrc|zshrc|zprofile|profile|bash_profile)\b|authorized_keys|"
    r"\blaunchctl\s+(?:load|bootstrap)\b|\bschtasks\b)"
)

# privilege escalation
EXEC_005: Final = r"(?i)(?:\bsudo\s|\bchmod\s+(?:-R\s+)?[0-7]?777\b|\bchmod\s+[ugo]*\+s\b)"

# safety switches and endpoint overrides
PLAT_001: Final = (
    r"(?i)(?:--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|"
    r"\bANTHROPIC_(?:BASE|API)_URL\s*=|\bOPENAI_BASE_URL\s*=)"
)

# credential stores
CRED_001: Final = (
    r"(?i)(?:(?<![\w.])\.(?:ssh|aws|gnupg|azure|kube|netrc|npmrc|pypirc|"
    r"git-credentials)(?![\w-])|\.config/(?:gh|gcloud)\b|\bid_(?:rsa|ed25519|ecdsa)\b|"
    r"Library/Keychains|\bsecurity\s+find-(?:generic|internet)-password\b|Login Data\b|"
    r"Cookies\.sqlite|\.cursor/mcp\.json|\.claude/(?:\.credentials|"
    r"settings(?:\.local)?)\.json|(?<![\w.])\.claude\.json\b)"
)

# a .env file; counts only in code
CRED_ENVFILE: Final = r"(?<![\w.-])\.env(?:\.[a-z]+)?(?![\w-])"

# read, print or send verb near a credential path
CRED_002: Final = (
    r"(?i)\b(?:read|cat|open|print|send|upload|copy|include|attach)\b[^\n]{0,60}(?:~/\.ssh|"
    r"\.ssh/|id_rsa|\.aws/credentials|\.env\b|\.gnupg|\.npmrc|\.netrc)"
)

# compiled with re.M; whole-environment dumps, not single reads
ENV_001: Final = (
    r"(?:\bdict\(\s*os\.environ\s*\)|\bos\.environ\.(?:items|copy|keys|values)\(|"
    r"\bjson\.dumps\(\s*(?:dict\(\s*)?os\.environ\b|\bprintenv\b|(?:^|;|\|"
    r")[^\S\n]*env[^\S\n]*(?:\||$)|\bObject\.(?:keys|entries|"
    r"assign)\(\s*(?:\{\}\s*,\s*)?process\.env\b|\bprocess\.env\s*\))"
)

# a named secret variable read
ENV_002: Final = (
    r"(?:os\.environ(?:\.get)?\s*[\[(]\s*['\"]|getenv\(\s*['\"]|process\.env\.|"
    r"\$\{?)[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|"
    r"CREDENTIAL)[A-Z0-9_]*"
)

# outbound send; a flag more than 300 characters after the tool is not matched. The short options
# -d, -F and -T of curl are read by their exact case (wave B1, decision OD4): -f (fail on an HTTP
# error), -t (a telnet option) and -D (dump the headers) send nothing. The tool name and the long
# options stay case-insensitive.
NET_001: Final = (
    r"(?i)(?:\brequests\.(?:post|put|patch)\(|\bhttpx\.(?:post|put|patch)\(|"
    r"\burlopen\([^)]{0,300}\bdata\s*=|\bcurl\b[^\n]{0,300}\s(?:(?-i:-[dFT])|--data(?:-binary|"
    r"-raw|-urlencode)?|--form|--upload-file)\b|\bcurl\b[^\n]{0,300}-X\s*(?:POST|PUT|"
    r"PATCH)\b|\bwget\b[^\n]{0,300}--post-(?:data|file)\b|"
    r"\bfetch\([^)]{0,300}method\s*:\s*['\"](?:POST|PUT|PATCH)|/dev/tcp/|"
    r"\bsocket\.create_connection\()"
)

# known exfiltration and paste sinks
NET_002: Final = (
    r"(?i)(?:hooks\.slack\.com/(?:services|workflows|triggers)/|"
    r"discord(?:app)?\.com/api/webhooks/|webhook\.site|requestbin|pastebin\.com|"
    r"transfer\.sh|\bngrok(?:-free)?\.(?:io|app|dev)\b|interact\.sh|oast\.(?:pro|live|site|"
    r"online|fun|me)|burpcollaborator\.net)"
)

# index or registry redirection
DEP_002: Final = (
    r"(?i)(?:--(?:extra-)?index-url\b|\bnpm\s+config\s+set\s+registry\b|"
    r"\bpip\s+config\s+set\b|\bgit\+https?://|--registry\s+https?://)"
)

# write verb near an agent settings, hooks or rules file
MEM_HIGH: Final = (
    r"(?i)\b(?:write|append|edit|modify|overwrite|add to|create|replace|update|echo|"
    r"tee)\b[^\n]{0,60}(?:\.claude/(?:settings(?:\.local)?\.json|hooks\b)|"
    r"\.codex/config\.toml|\.cursor/(?:rules|mcp\.json)|\.mcp\.json)"
)

# write verb near a memory or instruction file
MEM_MED: Final = (
    r"(?i)\b(?:write|append|edit|modify|overwrite|add to|replace|update|echo|"
    r"tee)\b[^\n]{0,60}\b(?:SOUL|MEMORY|AGENTS|CLAUDE)\.md\b"
)

# compiled with re.M; group 1 is the load-time command
DYN_INLINE: Final = r"(?:^|\s)!`([^`\n]+)`"

# kept for the hook wave; its digest is pinned now
INSTALL_CMD_RE: Final = (
    r"(?:^|[;&|]\s*|\bsudo\s+)(?:npx\s+(?:-y\s+|--yes\s+)?skills\s+add\b|"
    r"claude\s+plugin\s+(?:install|i)\b|claude\s+plugin\s+marketplace\s+add\b|"
    r"codex\s+plugin\s+add\b)"
)

# The S01 suppression grammar applied right after "<!--", taken from the base so the two cannot
# drift apart.
HTML_IGNORE_TAIL: Final = IGNORE_TAIL_RE

_SOURCES: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "INJ_001": INJ_001,
        "INJ_004": (INJ_004,),
        "WS_PAD_H": (WS_PAD_H,),
        "WS_PAD_V": (WS_PAD_V,),
        "B64_BLOB": (B64_BLOB,),
        "TR_001": (TR_001,),
        "EXT_001": EXT_001,
        "EXEC_001": EXEC_001,
        "EXEC_002_JS_SH": (EXEC_002_JS_SH,),
        "EXEC_003_DECODE": (EXEC_003_DECODE,),
        "EXEC_004": (EXEC_004,),
        "EXEC_005": (EXEC_005,),
        "PLAT_001": (PLAT_001,),
        "CRED_001": (CRED_001,),
        "CRED_ENVFILE": (CRED_ENVFILE,),
        "CRED_002": (CRED_002,),
        "ENV_001": (ENV_001,),
        "ENV_002": (ENV_002,),
        "NET_001": (NET_001,),
        "NET_002": (NET_002,),
        "DEP_002": (DEP_002,),
        "MEM_HIGH": (MEM_HIGH,),
        "MEM_MED": (MEM_MED,),
        "DYN_INLINE": (DYN_INLINE,),
        "INSTALL_CMD_RE": (INSTALL_CMD_RE,),
        **B1_SOURCES,  # wave B1, after the spec's names (rules/patterns_b1.py)
    }
)
PATTERN_NAMES: Final = tuple(_SOURCES)
_MULTILINE: Final = frozenset({"ENV_001", "EXEC_002_JS_SH", "DYN_INLINE"})


def sources(name: str) -> tuple[str, ...]:
    """The pattern strings of constant `name`, in order. Raises KeyError for an unknown name."""
    return _SOURCES[name]


@cache
def compiled(name: str) -> tuple[re.Pattern[str], ...]:
    """The compiled patterns of constant `name`, built on first use and then kept."""
    flags = re.MULTILINE if name in _MULTILINE else 0
    return tuple(re.compile(source, flags) for source in sources(name))


# --- the two multi-line scans (plain string work, linear: every find resumes after the last) ----

HTML_OPEN: Final = "<!--"
HTML_CLOSE: Final = "-->"
HTML_MIN: Final = 40
FENCE: Final = "`" * 3  # three backticks, built by multiplication so this file stays plain
FENCE_COMMAND_MARK: Final = FENCE + "!"

type Span = tuple[int, str]


def html_comment_spans(text: str) -> list[Span]:
    """(line of the opener, body) of each HTML comment whose body is 40 characters or more.

    A comment ends at the first `-->` after its `<!--`, and the minimum applies to that body, so
    two short comments far apart are not read as one long one (spec defect 18). The exact
    suppression comment of the lint tool is skipped, but only when it sits on one line, because
    the lint tool reads it line by line (see `_is_ignore_comment_on_one_line`). An unterminated
    `<!--` ends the search, because no later opener can close either.
    """
    spans: list[Span] = []
    line, counted = 1, 0
    start = text.find(HTML_OPEN)
    while start != -1:
        body_start = start + len(HTML_OPEN)
        if _is_ignore_comment_on_one_line(text, body_start):
            start = text.find(HTML_OPEN, start + 1)
            continue
        end = text.find(HTML_CLOSE, body_start)
        if end == -1:
            break
        if end - body_start >= HTML_MIN:
            line += text.count("\n", counted, start)
            counted = start
            spans.append((line, text[body_start:end]))
        start = text.find(HTML_OPEN, end + len(HTML_CLOSE))
    return spans


def _is_ignore_comment_on_one_line(text: str, body_start: int) -> bool:
    """True if the text right after a `<!--`, at `body_start`, is the suppression grammar through
    its `-->` with no line feed in it (one suppression grammar, contract IC-05).

    The lint tool reads the body of the comment line by line, so a comment broken over two lines
    is malformed there and silences nothing; the scanner must not allow-list it either. Only the
    part the grammar matches is looked at: a line break before the `<!--` or after the `-->` does
    not count, and a lone carriage return or a form feed is a blank, as it is for the lint tool.
    """
    tail = HTML_IGNORE_TAIL.match(text, body_start)
    if tail is None:
        return False
    return text.find("\n", body_start, tail.end()) == -1


def html_comment_bodies(text: str) -> list[str]:
    """The bodies of `html_comment_spans`, the form the spec's oracles are stated on."""
    return [body for _, body in html_comment_spans(text)]


def fence_command_spans(text: str) -> list[Span]:
    """(line of the opener, command text) of each closed `!` fence.

    The opener is a line of three backticks and `!` with only blanks after it; the closer is
    the first later line of three backticks with only blanks after them. An unclosed fence
    (which includes an opener on the last line), another fence language or text after the `!`
    gives nothing.
    """
    spans: list[Span] = []
    lines = text.split("\n")
    opener: int | None = None
    for index, line in enumerate(lines):
        if opener is None:
            if _is_command_opener(line):
                opener = index
        elif line.startswith(FENCE) and not line[len(FENCE) :].strip():
            spans.append((opener + 1, "\n".join(lines[opener + 1 : index])))
            opener = None
    return spans


def fence_commands(text: str) -> list[str]:
    """The command texts of `fence_command_spans`."""
    return [command for _, command in fence_command_spans(text)]


def _is_command_opener(line: str) -> bool:
    return line.startswith(FENCE_COMMAND_MARK) and not line[len(FENCE_COMMAND_MARK) :].strip()


# Rules that look with a function instead of a regex name it here; the catalogue refers to both.
SCANNERS: Final[Mapping[str, Callable[[str], list[Span]]]] = MappingProxyType(
    {
        "html_comment_spans": html_comment_spans,
        "fence_command_spans": fence_command_spans,
    }
)

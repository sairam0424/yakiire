"""The numbers, word lists and regexes of the skill format rules (S01 5.1, ruleset 1.0.0).

Every value is the spec's, written once here; the rules import it and never restate it. A number
or a pattern changes only together with `RULESET_VERSION`, because a report is only comparable with
an earlier one under the same ruleset. The long regexes are split at alternation boundaries to fit
the line length, and a test pins the joined text of each by digest.

Two sets of names are ours rather than the spec's: `LINT_TIME_BUDGET_S` and `MAX_FINDINGS_PER_SKILL`
(a deadline for a whole run and a cap on one skill's findings, so a hostile folder cannot make a
run hang or a report grow without limit; reaching either makes the coverage partial).

A pattern is compiled and compared as the spec wrote it. `NAME_RE` ends in `$`, which also matches
before a final newline: match it with `fullmatch`, never `match`. Standard library only.
"""

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final, Literal

from yakiire.core.skillfmt.ignore_grammar import IGNORE_RE as IGNORE_RE
from yakiire.core.skillfmt.split import DEFAULT_MAX_FRONTMATTER_BYTES

RULESET_VERSION: Final = "1.0.0"

# --- the vocabulary the report and the gate share --------------------------------------------

type Severity = Literal["error", "warn", "info"]
type Tier = Literal["domain", "core", "always-on"]
type Target = Literal[
    "claude-code", "agent-skills", "claude-ai", "codex", "gemini", "cursor", "opencode"
]

SEVERITIES: Final[tuple[Severity, ...]] = ("error", "warn", "info")
TIERS: Final[tuple[Tier, ...]] = ("domain", "core", "always-on")
TARGETS: Final[tuple[Target, ...]] = (
    "claude-code",
    "agent-skills",
    "claude-ai",
    "codex",
    "gemini",
    "cursor",
    "opencode",
)
# A warn finding blocks the gate from the tier its rule names upward: domain < core < always-on.
TIER_RANK: Final[Mapping[Tier, int]] = MappingProxyType({"domain": 0, "core": 1, "always-on": 2})

# --- the Agent Skills spec and Claude Code limits --------------------------------------------

MAX_NAME_LEN: Final = 64
MAX_DESC_CHARS: Final = 1024
MAX_COMPAT_CHARS: Final = 500
CC_LISTING_DESC_CAP: Final = 1536  # description + when_to_use are cut here in Claude Code's listing
MAX_SKILL_LINES_EXCLUSIVE: Final = 500  # the whole file must be shorter: 500 lines fails (D-S01-6)
MAX_BODY_TOKENS: Final = 5000

# --- the token model (D-S01-7, D-S01-8) ------------------------------------------------------

STAGE1_TARGET_TOKENS: Final = 100
STAGE1_WARN_TOKENS: Final = 150
BYTES_PER_TOKEN: Final = 4

# --- parser guards (D-S01-13) ----------------------------------------------------------------

MAX_SKILL_MD_BYTES: Final = 1_048_576
MAX_FRONTMATTER_BYTES: Final = DEFAULT_MAX_FRONTMATTER_BYTES  # one number, shared with the splitter
MAX_FLOW_DEPTH: Final = 32
MAX_INDENT: Final = 64
MAX_REGEX_LINE_CHARS: Final = 10_000  # a longer line is skipped by the regex rules

# --- run limits that are ours, not the spec's ------------------------------------------------

LINT_TIME_BUDGET_S: Final = 60
MAX_FINDINGS_PER_SKILL: Final = 10_000

# --- rule thresholds -------------------------------------------------------------------------

DISCOVERY_ENTRY_CAP: Final = 500  # skill folders read per `skills` directory
REF_TOC_MIN_LINES: Final = 100
MIN_DESC_CHARS: Final = 40
MAX_ACTIONS_PER_STEP: Final = 3
MIN_TABLE_DATA_ROWS: Final = 2
MIN_FIX_WORDS: Final = 2
HOOK_MAX_COUNT: Final = 1024
HOOK_MAX_MATCHER_CHARS: Final = 16_384
HOOK_IF_EVENTS: Final = frozenset(
    {
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "PermissionRequest",
        "PermissionDenied",
        "PreSkillShellCommand",
    }
)

# --- names -----------------------------------------------------------------------------------

RESERVED_NAMES: Final = frozenset({"synced", "anthropic-skills"})
RESERVED_SUBSTRINGS: Final = ("anthropic", "claude")
GENERIC_NAME_SEGMENTS: Final = frozenset({"helper", "utils", "tools", "documents", "data", "files"})

# --- frontmatter fields, enums and booleans --------------------------------------------------

CLAUDE_CODE_FIELDS: Final = frozenset(
    [
        "name",
        "description",
        "when_to_use",
        "argument-hint",
        "arguments",
        "disable-model-invocation",
        "user-invocable",
        "allowed-tools",
        "disallowed-tools",
        "model",
        "effort",
        "context",
        "agent",
        "background",
        "hooks",
        "paths",
        "shell",
        "metadata",
        "license",
        "compatibility",
    ]
)
SPEC_FIELDS: Final = frozenset(
    {"name", "description", "license", "allowed-tools", "metadata", "compatibility"}
)
# The six-key baseline of the targets other than Claude Code is ours (D-S01-4): their vendors
# document fewer keys than they accept.
TARGET_FIELDS: Final[Mapping[Target, frozenset[str]]] = MappingProxyType(
    {
        "claude-code": CLAUDE_CODE_FIELDS,
        "agent-skills": SPEC_FIELDS,
        "claude-ai": SPEC_FIELDS,
        "codex": SPEC_FIELDS,
        "gemini": frozenset({"name", "description"}),
        "cursor": SPEC_FIELDS | {"paths", "disable-model-invocation", "icon", "color"},
        "opencode": SPEC_FIELDS | {"disable-model-invocation"},
    }
)
EFFORT_VALUES: Final = ("low", "medium", "high", "xhigh", "max")
CONTEXT_VALUES: Final = ("fork",)
SHELL_VALUES: Final = ("bash", "powershell")
# A boolean-like value is a bool, the int 0 or 1, or one of these strings in any case.
BOOLEAN_STRINGS: Final = frozenset({"yes", "no", "on", "off", "true", "false", "1", "0"})

# --- regexes (tuned only with a ruleset bump) ------------------------------------------------

NAME_RE: Final = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
TRIGGER_RE: Final = re.compile(
    r"(?i)\buse (?:this skill )?(?:when|for|if)\b|\bwhen the user\b|\btriggers?\b"
    r"|\binvoke when\b"
)
PRONOUN_RE: Final = re.compile(r"(?i)\b(?:i|i'm|i'll|me|my|we|our|you|your)\b")
VAGUE_RE: Final = re.compile(
    r"(?i)^\s*(?:(?:helps?|assists?) with\b.{0,40}"
    r"|(?:processes|handles|manages) (?:data|files|documents)\b.{0,20}"
    r"|does stuff\b.*)$"
)
TIME_RE: Final = re.compile(
    r"(?i)\b(?:(?:before|after|until|since|as of)\s+"
    r"(?:(?:january|february|march|april|may|june|"
    r"july|august|september|october|november|december)\s+)?"
    r"20\d\d|currently|latest version)\b"
)
ABS_PATH_RE: Final = re.compile(r"/Users/[^/\s`]+|/home/[^/\s`]+|[A-Za-z]:\\Users\\[^\\\s`]+")
HOME_RE: Final = re.compile(r"(?<![\w.~])~/")
OS_CMD_RE: Final = re.compile(
    r"^\s*(?:\$\s+)?(?:(?:brew|pbcopy|pbpaste|xdg-open|apt-get|apt|yum|choco|osascript)\s"
    r"|open\s+-a\b)"
)
INTERACTIVE_RE: Final = re.compile(r"\binput\s*\(|\bgetpass\b|\bread\s+-p\b|\binquirer\b")
PATH_REF_RE: Final = re.compile(
    r"(?<![\w/.\\-])(?:\./)?(?:scripts|references|assets)/[\w./-]*\w"
    r"|\$\{CLAUDE_SKILL_DIR\}/[\w./-]*\w"
)
BACKSLASH_RE: Final = re.compile(r"(?<![\w\\])(?:scripts|references|assets)\\[\w\\./-]*\w")
STEP_HEAD_RE: Final = re.compile(r"(?i)^\s*(?:(?:step|phase|stage)\s*(\d+)\b|(\d+)[.)]\s+\S)")
NONPROC_RE: Final = re.compile(
    r"(?i)^(?:when to use|use when|triggers?|prerequisites?|requirements?|inputs?|outputs?"
    r"|examples?|options|flags|arguments|notes?|references?|gotchas|checklist|error recovery"
    r"|error handling|troubleshooting|failure modes?)\b"
)
ERR_HEADING_RE: Final = re.compile(
    r"(?i)^(?:error recovery|error handling|troubleshooting|failure modes?"
    r"|common (?:errors|failures|problems)(?: and (?:fixes|remedies))?"
    r"|failures? and (?:fixes|remedies)|recovery)$"
)
RETRY_ONLY_RE: Final = re.compile(
    r"(?i)^(?:please\s+)?(?:just\s+)?(?:try again|retry|re-?run(?: it)?|run (?:it )?again"
    r"|try (?:it )?once more)(?:\s+later)?[.!]?$"
)
CMD_SPAN_RE: Final = re.compile(
    r"^(?:\$\s+)?(?:(?:git|uv|uvx|pip|python|python3|node|npm|npx|pnpm|yarn|bun|cargo|go|make"
    r"|docker|kubectl|gh|claude|yakiire|yk|aifx|curl|jq|rg|grep|sed|awk|cat|ls|cd|mkdir|rm|cp"
    r"|mv|chmod|bash|sh|ruff|mypy|pytest|terraform|aws|az|gcloud|helm|bazel)(?:\s|$)"
    r"|\.{0,2}/|(?:scripts|references|assets)/|\$\{CLAUDE_(?:SKILL_DIR|PLUGIN_ROOT)\}/|mcp__)"
)

# --- the workflow rules' word lists (D-S01-9) ------------------------------------------------

# "!" is the load-time injection fence of Claude Code.
SHELL_LANGS: Final = frozenset(
    {
        "bash",
        "sh",
        "shell",
        "zsh",
        "console",
        "shell-session",
        "sh-session",
        "powershell",
        "pwsh",
        "bat",
        "cmd",
        "!",
    }
)
OUT_LANGS: Final = frozenset({"text", "output", "expected", "stdout", "txt"})
VERIFY_CUES: Final = (
    "verify",
    "verifies",
    "verified",
    "validate",
    "validates",
    "validated",
    "check",
    "checks",
    "checked",
    "confirm",
    "confirms",
    "confirmed",
    "ensure",
    "ensures",
    "assert",
    "asserts",
    "expect",
    "expects",
    "expected",
    "exit code",
    "exit status",
    "exits",
    "should see",
    "should print",
    "should show",
    "should return",
    "should output",
    "should contain",
    "should exit",
    "should pass",
    "prints",
    "printed",
    "outputs",
    "returns",
    "non-zero",
    "nonzero",
    "succeeds",
    "fails",
    "passes",
    "matches",
    "contains",
    "no errors",
    "no output",
    "stop if",
    "stop and",
    "ok",
)
# Verification verbs are left out on purpose: a sentence that verifies is not an action.
ACTION_VERBS: Final = frozenset(
    [
        "add",
        "analyze",
        "apply",
        "ask",
        "build",
        "call",
        "change",
        "clone",
        "commit",
        "compare",
        "configure",
        "copy",
        "create",
        "delete",
        "deploy",
        "download",
        "edit",
        "enable",
        "execute",
        "export",
        "extract",
        "fetch",
        "find",
        "fix",
        "generate",
        "identify",
        "import",
        "initialize",
        "inspect",
        "install",
        "list",
        "load",
        "merge",
        "move",
        "open",
        "parse",
        "pull",
        "push",
        "query",
        "read",
        "record",
        "remove",
        "rename",
        "replace",
        "report",
        "restart",
        "review",
        "run",
        "save",
        "scan",
        "search",
        "select",
        "send",
        "set",
        "start",
        "stop",
        "submit",
        "summarize",
        "test",
        "update",
        "upload",
        "use",
        "write",
    ]
)


def build_verify_re() -> re.Pattern[str]:
    """The alternation of `VERIFY_CUES`, ignoring case, as whole words.

    Each cue is escaped, a space inside a cue matches any run of whitespace, and a cue must not
    touch a word character or a hyphen on either side (`check` is a cue, `pre-check` is not).
    """
    alternatives = "|".join(_cue_pattern(cue) for cue in VERIFY_CUES)
    return re.compile(rf"(?<![\w-])(?:{alternatives})(?![\w-])", re.IGNORECASE)


def _cue_pattern(cue: str) -> str:
    return r"\s+".join(re.escape(word) for word in cue.split(" "))


VERIFY_RE: Final = build_verify_re()

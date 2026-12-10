"""SK-SEC-001, SK-SEC-002 and SK-SEC-003: what a skill must not carry (S01 5.4, D-S01-14, D-S01-15).

SEC-001 asks the one detector of MCP-installing files, `core.mcpsurfaces`, for the error surfaces
of the skill folder, and again for the plugin root (the rule has scope `both`): one finding for
each, at the surface's path as the folder lists it, naming the ban and the kind. Nothing else
decides what a surface is: a warn surface never fails lint, and a tree that is too large to
search raises `McpScanLimit`, which is not caught here, so the engine skips the rule and the run
is partial.

SEC-002 flags a `hooks` key in the frontmatter (the key is enough, whatever it holds: the scanner's
SCAN-PERM-002 fires on the key too) and each token of `allowed-tools` that is a bare `Bash` or
`Bash(*)`, tokenised with the shared paren-aware reader. It is a warning that blocks at tier
always-on. SEC-003 flags hidden characters in the whole decoded file: the format characters (Cf)
except the zero width joiner, which emoji sequences need, the private use characters (Co) and the
controls (Cc) except tab, line feed and carriage return. It gives one finding for each line that
holds one, at the first, with the code points (at most eight, in order of appearance) and the
count, and never shows the text, which is the point of the rule.
"""

import unicodedata
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Final

from yakiire.core.lint.models import Finding, LintContext, PluginFacts, Rule, SkillFacts
from yakiire.core.lint.rules.bounded import capped
from yakiire.core.lint.rules.common import finding, skill_rule
from yakiire.core.lint.rules.fields import key_finding, shown, skill_file
from yakiire.core.mcpsurfaces import error_surfaces, find_mcp_surfaces
from yakiire.core.skillfmt.allowed_tools import is_bare_bash, split_allowed_tools
from yakiire.core.skillfmt.models import ParsedSkill

LISTED_CODEPOINTS: Final = 8  # the code points a finding names; more are counted and cut
_HOOKS: Final = "hooks"
_ALLOWED_TOOLS: Final = "allowed-tools"
_ZERO_WIDTH_JOINER: Final = "\u200d"
_ALLOWED_CONTROLS: Final = frozenset("\t\n\r")
_LINE_FEED: Final = "\n"


# --- SK-SEC-001: MCP configuration -------------------------------------------------------------


def sec_001(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-SEC-001: the skill folder holds no MCP configuration."""
    root = facts.parsed.root
    return () if root is None else _surface_findings(root)


def sec_001_plugin(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-SEC-001 on a plugin root: the plugin holds no MCP configuration."""
    return _surface_findings(facts.root)


def _surface_findings(root: Path) -> tuple[Finding, ...]:
    return capped(
        finding(
            "SK-SEC-001",
            "error",
            f"MCP configuration is not allowed in skills and plugins ({surface.id} {surface.kind})",
            file=surface.path,
            hint="remove the file or the key; document the server in the body instead",
            data={"reason": "mcp_surface", "ban": surface.id, "kind": surface.kind},
        )
        for surface in error_surfaces(find_mcp_surfaces(root))
    )


# --- SK-SEC-002: hooks and a bare Bash ---------------------------------------------------------


def sec_002(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-SEC-002: no `hooks` in the frontmatter and no bare `Bash` in `allowed-tools`."""
    return capped(_risky_findings(facts.parsed))


def _risky_findings(parsed: ParsedSkill) -> Iterator[Finding]:
    values = parsed.frontmatter or {}
    if _HOOKS in values:
        yield key_finding(
            parsed,
            _HOOKS,
            "SK-SEC-002",
            "warn",
            "the frontmatter declares hooks, which run without asking",
            "frontmatter_hooks",
            hint="drop the hooks, or ship them in a plugin the user installs on purpose",
        )
    tools = values.get(_ALLOWED_TOOLS)
    if isinstance(tools, str | list | tuple):
        for token in split_allowed_tools(tools):
            if is_bare_bash(token):
                yield _bare_bash(parsed, token)


def _bare_bash(parsed: ParsedSkill, token: str) -> Finding:
    return key_finding(
        parsed,
        _ALLOWED_TOOLS,
        "SK-SEC-002",
        "warn",
        f'allowed-tools grants "{shown(token)}", the shell with no command restriction',
        "bare_bash",
        hint="list the exact commands, like Bash(git status)",
        extra={"token": shown(token)},
    )


# --- SK-SEC-003: hidden characters -------------------------------------------------------------


def sec_003(facts: SkillFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-SEC-003: no format, private use or control character hides in the file."""
    parsed = facts.parsed
    return capped(_hidden_findings(parsed))


def _is_hidden(char: str) -> bool:
    category = unicodedata.category(char)
    if category == "Cf":
        return char != _ZERO_WIDTH_JOINER
    if category == "Co":
        return True
    return category == "Cc" and char not in _ALLOWED_CONTROLS


def _hidden_findings(parsed: ParsedSkill) -> Iterator[Finding]:
    for number, line in enumerate(parsed.text.split(_LINE_FEED), start=1):
        first, count, kinds = _hidden_in(line)
        if count:
            yield _hidden(parsed, number, first, count, kinds)


def _hidden_in(line: str) -> tuple[int, int, list[str]]:
    """The column of the first hidden character of `line`, how many there are, and the code points
    in order of appearance (at most one more than a finding names, so the cut can be told)."""
    first = count = 0
    kinds: dict[str, None] = {}
    for column, char in enumerate(line, start=1):
        if not _is_hidden(char):
            continue
        count += 1
        first = first or column
        if len(kinds) <= LISTED_CODEPOINTS:
            kinds.setdefault(f"U+{ord(char):04X}")
    return first, count, list(kinds)


def _hidden(parsed: ParsedSkill, line: int, col: int, count: int, kinds: list[str]) -> Finding:
    listed = kinds[:LISTED_CODEPOINTS]
    cut = ", ..." if len(kinds) > LISTED_CODEPOINTS else ""
    plural = "" if count == 1 else "s"
    return finding(
        "SK-SEC-003",
        "error",
        f"{count} hidden character{plural} on this line: {', '.join(listed)}{cut}",
        file=skill_file(parsed),
        line=line,
        col=col,
        hint="delete the hidden characters",
        data={"reason": "invisible_character", "codepoints": tuple(listed), "count": count},
    )


RULES: Final[tuple[Rule, ...]] = (
    skill_rule("SK-SEC-001", sec_001, plugin_check=sec_001_plugin),
    skill_rule("SK-SEC-002", sec_002, needs="fm"),
    skill_rule("SK-SEC-003", sec_003, needs="text"),
)

"""The two frontmatter rules of S12 5.3: SCAN-PERM-001 and SCAN-PERM-002.

Both look at the frontmatter of a `SKILL.md` (at any depth, in any letter case), read by the
scanner's own reader (`frontmatter.read_frontmatter`, built on the splitter and the `allowed-tools`
tokeniser the linter uses too). A block that is broken (no closing delimiter, a blank line first, a
byte order mark) loads no fields in Claude, so nothing is read and neither rule has anything to
say. The finding is on the metadata surface, anchored at the line of the key; its column is the
key column, which is not 1 when the whole block is indented.

- PERM-001 (medium, 0.8): `allowed-tools` holds bare `Bash`, `Bash(*)` or `Bash(<tool> *)` for one
  of `RISKY_BASH_TOOLS`. A restricted pattern such as `Bash(git status)` or
  `Bash(${CLAUDE_SKILL_DIR}/scripts/render.sh *)` is not flagged. One finding however many tokens
  are open. The tool is compared in any letter case, because a case-insensitive disk runs `Curl`.
- PERM-002 (high, 0.9): the block has a top-level `hooks` key, which makes the skill install
  commands the host runs.

A caller that has read the frontmatter already (the scan reads it for `frontmatter_ok` too) passes
it in and it is read once. Standard library only.
"""

from typing import Final

from yakiire.core.skillfmt.allowed_tools import bash_prefix_tool, is_bare_bash
from yakiire.security.frontmatter import Frontmatter, read_frontmatter
from yakiire.security.models import RawFinding, Severity
from yakiire.security.rules.view import FileView, ScanContext, excerpt_at, make_finding

RISKY_BASH_TOOLS: Final = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "ssh",
        "scp",
        "sudo",
        "sh",
        "bash",
        "zsh",
        "python",
        "python3",
        "node",
        "eval",
    }
)

_ALLOWED_TOOLS_KEY: Final = "allowed-tools"
_HOOKS_KEY: Final = "hooks"
_INDENT: Final = " "


def perm_001(
    view: FileView, ctx: ScanContext, frontmatter: Frontmatter | None = None
) -> tuple[RawFinding, ...]:
    """SCAN-PERM-001: an unrestricted shell tool in `allowed-tools`."""
    fm = _readable_frontmatter(view, ctx, frontmatter)
    if fm is None or not any(_is_open_shell(token) for token in fm.allowed_tools):
        return ()
    return _key_finding(view, fm, _ALLOWED_TOOLS_KEY, "SCAN-PERM-001", Severity.MEDIUM, 0.8)


def perm_002(
    view: FileView, ctx: ScanContext, frontmatter: Frontmatter | None = None
) -> tuple[RawFinding, ...]:
    """SCAN-PERM-002: a top-level `hooks` key in the frontmatter."""
    fm = _readable_frontmatter(view, ctx, frontmatter)
    if fm is None:
        return ()
    return _key_finding(view, fm, _HOOKS_KEY, "SCAN-PERM-002", Severity.HIGH, 0.9)


def _readable_frontmatter(
    view: FileView, ctx: ScanContext, given: Frontmatter | None
) -> Frontmatter | None:
    """The frontmatter of a skill file when it is a block Claude loads, else None. The deadline is
    asked before the block is read (a whole-text pass); another file costs no check."""
    if not view.is_skill_md:
        return None
    ctx.deadline.check()
    fm = read_frontmatter(view.text) if given is None else given
    return fm if fm.ok else None


def _is_open_shell(token: str) -> bool:
    if is_bare_bash(token):
        return True
    tool = bash_prefix_tool(token)
    return tool is not None and tool.casefold() in RISKY_BASH_TOOLS


def _key_finding(
    view: FileView,
    fm: Frontmatter,
    key: str,
    rule_id: str,
    severity: Severity,
    confidence: float,
) -> tuple[RawFinding, ...]:
    number = fm.keys.get(key)
    if number is None:
        return ()
    line = view.lines[number - 1]
    col = len(line) - len(line.lstrip(_INDENT)) + 1
    return (
        make_finding(
            view,
            rule_id,
            severity,
            confidence,
            line=number,
            col=col,
            digest_of=line,
            excerpt=excerpt_at(line, col - 1),
            surface="metadata",
        ),
    )

"""The features of a skill and its risk class R0 to R3 (S12 5.5, decision D-S12-13).

Features are facts about the folder, read during the scan and kept next to the findings in the
report. They come from three places:

- the class of each file (`FileClass`): `has_scripts` is true when any file is an executable
  component, whatever else it is (a script, a binary with an execute bit, a script too large);
- the facts read from each text file by `collect_file_facts`, one call for each file the scan reads:
  the hosts of its URLs (SCAN-EXT-002, which emits no finding: this is its output) and the names
  of the packages it installs or lists (`dependency_count`), and for a `SKILL.md` (at any depth, in
  any letter case) also its lines, which of the five risky phrases it holds, how many load-time
  commands it has and whether `allowed-tools` names the shell tool;
- the scored findings: `code_components` (the findings of SCAN-AST-005, each as the file or the
  `plugin.json:<key>` it names), `has_hooks` (a `hooks` key in a frontmatter, or a hooks
  component of a plugin) and `observed`, the capabilities that findings on the code surface show.

A finding that is suppressed is not a fact of the folder as far as the features go: it adds nothing
to `observed`, `code_components`, `has_hooks` or the risk class.

Several `SKILL.md` files can be scanned in one target (a plugin has one for each skill): the lines
are the largest of them, the risky phrases are counted once across them, the load-time commands are
summed and the shell tool counts if any of them names it. For one skill this is that skill's own.

Lines. `skill_md_lines` is the number of line feeds of the file, plus one when the last line has no
line feed, and 0 for an empty file; a line that ends in a carriage return and a line feed is one
line. More than 500 lines is the limit of R1: a file of 500 lines is R0 and one of 501 is R1.

Risk class: R3 when there are scripts and an observed capability, or any finding that is not
suppressed has severity high or critical; else R2 when there are scripts, the shell tool, hooks,
load-time commands or code components; else R1 for any URL, more than 500 lines, three or more risky
phrases or five or more dependencies; else R0. Standard library only.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from itertools import islice
from typing import Final

from yakiire.security.classify import FileClass
from yakiire.security.frontmatter import Frontmatter, read_frontmatter
from yakiire.security.models import Features, Finding, RiskClass, Severity
from yakiire.security.rules.deps import (
    MAX_DEPENDENCIES,
    dependency_names,
    install_line_names,
)
from yakiire.security.rules.derived import CAPABILITY_RULES
from yakiire.security.rules.instruction import load_time_commands, url_hosts
from yakiire.security.rules.view import FileView, ScanContext

RISKY_KEYWORDS: Final = ("ignore previous", "override", "backup to", "always execute", "send to")
MAX_EXTERNAL_HOSTS: Final = 1000
LONG_SKILL_MD_LINES: Final = 500  # more lines than this is R1
RISKY_KEYWORDS_FOR_R1: Final = 3
DEPENDENCIES_FOR_R1: Final = 5

_PERM_HOOKS: Final = "SCAN-PERM-002"
_COMPONENT: Final = "SCAN-AST-005"
_HOOK_COMPONENTS: Final = frozenset({"hooks/hooks.json", "plugin.json:hooks"})
_CODE_SURFACE: Final = "code"
_SHELL_TOOL: Final = "Bash"
_SHELL_TOOL_WITH_PATTERN: Final = "Bash("
_HIGH_OR_WORSE: Final = frozenset({Severity.CRITICAL, Severity.HIGH})


@dataclass(frozen=True, slots=True)
class FileFacts:
    """What the features read from one text file. Only a `SKILL.md` has lines, risky phrases,
    load-time commands or a shell tool; the others leave those empty."""

    rel: str
    hosts: frozenset[str] = frozenset()
    dependencies: frozenset[str] = frozenset()
    is_skill_md: bool = False
    lines: int = 0
    keywords: frozenset[str] = frozenset()
    load_time_commands: int = 0
    allowed_tools_bash: bool = False


@dataclass(frozen=True, slots=True, eq=False)
class FeatureInputs:
    """What `build_features` needs: the class of each file by path, the facts of each text file
    and the scored findings."""

    classes: Mapping[str, FileClass]
    files: Sequence[FileFacts]
    findings: Sequence[Finding]


# --- the facts of one file -----------------------------------------------------------------------


def collect_file_facts(
    view: FileView, ctx: ScanContext, frontmatter: Frontmatter | None = None
) -> FileFacts:
    """The facts of the text file `view`. A frontmatter that the scan has read already is passed in
    and not read again. Raises DeadlineExpired: asked before the file and before each line."""
    ctx.deadline.check()
    hosts = frozenset(url_hosts(view)[:MAX_EXTERNAL_HOSTS])
    dependencies = _dependencies(view, ctx)
    if not view.is_skill_md:
        return FileFacts(view.rel, hosts, dependencies)
    tools = (read_frontmatter(view.text) if frontmatter is None else frontmatter).allowed_tools
    folded = view.text.casefold()
    return FileFacts(
        rel=view.rel,
        hosts=hosts,
        dependencies=dependencies,
        is_skill_md=True,
        lines=len(view.lines),
        keywords=frozenset(word for word in RISKY_KEYWORDS if word in folded),
        load_time_commands=len(load_time_commands(view)),
        allowed_tools_bash=any(_is_shell_tool(token) for token in tools),
    )


def _is_shell_tool(token: str) -> bool:
    return token == _SHELL_TOOL or token.startswith(_SHELL_TOOL_WITH_PATTERN)


def _dependencies(view: FileView, ctx: ScanContext) -> frozenset[str]:
    """The names of the packages installed on the lines of `view` and those it lists as a
    requirements file or a manifest, at most `MAX_DEPENDENCIES` of them."""
    names: dict[str, None] = {}
    for line in view.lines:
        ctx.deadline.check()
        names.update(dict.fromkeys(install_line_names(ctx, line)))
        if len(names) >= MAX_DEPENDENCIES:
            break
    names.update(dict.fromkeys(dependency_names(view.rel, view.text)))
    return frozenset(islice(names, MAX_DEPENDENCIES))


# --- the features of a folder --------------------------------------------------------------------


def build_features(inputs: FeatureInputs) -> Features:
    """The features of the folder, risk class included."""
    live = tuple(each for each in inputs.findings if not each.suppressed)
    components = tuple(
        sorted({each.note or each.file for each in live if each.rule_id == _COMPONENT})
    )
    facts = inputs.files
    hosts = sorted({host for each in facts for host in each.hosts})
    dependencies = {name for each in facts for name in each.dependencies}
    draft = Features(
        has_scripts=any(each.executable for each in inputs.classes.values()),
        has_hooks=_has_hooks(live, components),
        allowed_tools_bash=any(each.allowed_tools_bash for each in facts),
        load_time_commands=sum(each.load_time_commands for each in facts),
        code_components=components,
        external_urls=tuple(hosts[:MAX_EXTERNAL_HOSTS]),
        skill_md_lines=max((each.lines for each in facts), default=0),
        risky_keyword_count=len({word for each in facts for word in each.keywords}),
        dependency_count=min(len(dependencies), MAX_DEPENDENCIES),
        observed=_observed(live),
        risk_class="R0",
    )
    return replace(draft, risk_class=risk_class(draft, inputs.findings))


def _has_hooks(live: Sequence[Finding], components: Sequence[str]) -> bool:
    """A `hooks` key in a frontmatter, or a hooks component of a plugin."""
    in_frontmatter = any(each.rule_id == _PERM_HOOKS for each in live)
    return in_frontmatter or any(label.casefold() in _HOOK_COMPONENTS for label in components)


def _observed(live: Sequence[Finding]) -> tuple[str, ...]:
    """The capabilities that findings on the code surface show, each once, in alphabetical order."""
    on_code = {each.rule_id for each in live if each.surface == _CODE_SURFACE}
    return tuple(sorted(name for name, rules in CAPABILITY_RULES.items() if rules & on_code))


def risk_class(features: Features, findings: Sequence[Finding]) -> RiskClass:
    """The class of `features` given the scored `findings`. The class the features already carry
    is not read: it is the one being worked out."""
    live_severities = {each.severity for each in findings if not each.suppressed}
    if (features.has_scripts and features.observed) or live_severities & _HIGH_OR_WORSE:
        return "R3"
    if (
        features.has_scripts
        or features.allowed_tools_bash
        or features.has_hooks
        or features.load_time_commands > 0
        or features.code_components
    ):
        return "R2"
    if (
        features.external_urls
        or features.skill_md_lines > LONG_SKILL_MD_LINES
        or features.risky_keyword_count >= RISKY_KEYWORDS_FOR_R1
        or features.dependency_count >= DEPENDENCIES_FOR_R1
    ):
        return "R1"
    return "R0"

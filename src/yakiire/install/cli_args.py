"""The argument parsers every installer command shares, so the commands cannot differ.

`parse_agent`, `parse_scope`, `parse_mode` and `parse_ref` read the text a user typed and refuse a
bad one with `cli_exit.usage_error` (exit 2): a fixed text that never repeats what was typed.
`parse_ref` checks the SHAPE of a reference only (`plugin:NAME[@MARKETPLACE][==VERSION]`,
`skill:NAME` or a bare name); whether a name exists is the catalog's business.
`resolve_bare_ref` is the one place a bare name becomes a plugin or a skill: both hit is
E_AMBIGUOUS_REF and neither is E_UNKNOWN_PLUGIN, both exit 2. `require_project_root` is the one
refusal of a project scope that has no project root, the same E_PATH_ESCAPE error as
`mcp register` (exit 1), for every consumer.

The Annotated option types give every command its own `--home`, `--cwd`, `--json` or `--format`
and `-q`; their help strings come from `cli_help` (frozen). `--json` and `--format` are read by
`yakiire.cli_common.resolve_format`, so the two spellings behave like those of the other groups.

Name shapes are those of a layer file (`layer_schema.LAYER_NAME_RE` and `VERSION_RE`), read inside
the functions so importing this module loads no layer code (IC-13). `Catalog` is a type only.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final, Literal, get_args

import typer

from yakiire.cli_common import OutputFormat, resolve_format
from yakiire.core.errors import ConfigError
from yakiire.install.cli_exit import usage_error
from yakiire.install.cli_help import OPTION_HELP
from yakiire.install.errors import install_error, scrub_text
from yakiire.install.roots import Roots, Scope
from yakiire.install.seam import AGENT_IDS, AgentId, ItemKind, ItemRequest, ModeRequest

if TYPE_CHECKING:
    from yakiire.install.catalog_model import Catalog

__all__ = [
    "CwdOption",
    "HomeOption",
    "InstallFormatOption",
    "InstallJsonOption",
    "ParsedRef",
    "QuietOption",
    "parse_agent",
    "parse_mode",
    "parse_ref",
    "parse_scope",
    "require_project_root",
    "resolve_bare_ref",
    "resolve_format",
]

AGENT_ALIASES: Final = {"claude": "claude-code"}
SCOPES: Final[tuple[Scope, ...]] = get_args(Scope)
MODES: Final[tuple[ModeRequest, ...]] = get_args(ModeRequest)
PLUGIN_PREFIX: Final = "plugin:"
SKILL_PREFIX: Final = "skill:"
MARKETPLACE_SEPARATOR: Final = "@"
VERSION_SEPARATOR: Final = "=="

BAD_AGENT: Final = "the agent is not one of: " + ", ".join((*AGENT_IDS, *AGENT_ALIASES))
BAD_SCOPE: Final = "the scope is not one of: " + ", ".join(SCOPES)
BAD_MODE: Final = "the mode is not one of: " + ", ".join(MODES)
BAD_REF: Final = (
    "the reference is not plugin:NAME (NAME may end in @MARKETPLACE or ==VERSION), "
    "skill:NAME or a bare name"
)
NO_PROJECT_MESSAGE: Final = "the scope root is not the root of the requested scope"

HomeOption = Annotated[Path | None, typer.Option("--home", help=OPTION_HELP["--home"])]
CwdOption = Annotated[Path | None, typer.Option("--cwd", help=OPTION_HELP["--cwd"])]
InstallFormatOption = Annotated[
    OutputFormat | None, typer.Option("--format", help=OPTION_HELP["--format"])
]
InstallJsonOption = Annotated[bool, typer.Option("--json", help=OPTION_HELP["--json"])]
QuietOption = Annotated[bool, typer.Option("-q", help=OPTION_HELP["-q"])]


@dataclass(frozen=True, slots=True)
class ParsedRef:
    """A reference of the right shape: a kind (`bare` has none yet), a name and the extras."""

    kind: Literal["plugin", "skill", "bare"]
    name: str
    marketplace: str | None = None
    version: str | None = None


def parse_agent(value: str) -> AgentId:
    """One of the five agent ids; `claude` is an alias of `claude-code`."""
    chosen = AGENT_ALIASES.get(value, value)
    for agent in AGENT_IDS:
        if agent == chosen:
            return agent
    usage_error(BAD_AGENT)


def parse_scope(value: str) -> Scope:
    """`user` or `project`."""
    for scope in SCOPES:
        if scope == value:
            return scope
    usage_error(BAD_SCOPE)


def parse_mode(value: str) -> ModeRequest:
    """`auto`, `native` or `skills-dir` (a Codex native request is the planner's refusal)."""
    for mode in MODES:
        if mode == value:
            return mode
    usage_error(BAD_MODE)


def _is_name(text: str) -> bool:
    from yakiire.install.layer_schema import LAYER_NAME_RE

    return LAYER_NAME_RE.fullmatch(text) is not None


def _is_version(text: str) -> bool:
    from yakiire.install.layer_schema import VERSION_RE

    return VERSION_RE.fullmatch(text) is not None


def _split(text: str, separator: str) -> tuple[str, str | None]:
    head, found, tail = text.partition(separator)
    return head, (tail if found else None)


def _plugin_ref(rest: str) -> ParsedRef:
    before_version, version = _split(rest, VERSION_SEPARATOR)
    name, marketplace = _split(before_version, MARKETPLACE_SEPARATOR)
    if not _is_name(name):
        usage_error(BAD_REF)
    if marketplace is not None and not _is_name(marketplace):
        usage_error(BAD_REF)
    if version is not None and not _is_version(version):
        usage_error(BAD_REF)
    return ParsedRef("plugin", name, marketplace, version)


def parse_ref(text: str) -> ParsedRef:
    """The shape of one REF; a bad shape is a usage error that does not repeat the text."""
    if text.startswith(PLUGIN_PREFIX):
        return _plugin_ref(text.removeprefix(PLUGIN_PREFIX))
    if text.startswith(SKILL_PREFIX):
        name = text.removeprefix(SKILL_PREFIX)
        if not _is_name(name):
            usage_error(BAD_REF)
        return ParsedRef("skill", name)
    if not _is_name(text):
        usage_error(BAD_REF)
    return ParsedRef("bare", text)


def resolve_bare_ref(name: str, catalog: Catalog) -> ItemRequest:
    """A bare name as a plugin or a skill of `catalog`: both is ambiguous, neither is unknown."""
    is_plugin = catalog.plugin(name) is not None
    is_skill = bool(catalog.skills_named(name))
    shown = scrub_text(name)
    if is_plugin and is_skill:
        raise install_error(
            "E_AMBIGUOUS_REF",
            f"{shown!r} is both a plugin and a skill; write plugin:{shown} or skill:{shown}",
            {"name": shown},
        )
    if not is_plugin and not is_skill:
        raise install_error(
            "E_UNKNOWN_PLUGIN", f"no plugin or skill is named {shown!r}", {"name": shown}
        )
    kind: ItemKind = "plugin" if is_plugin else "skill"
    return ItemRequest(kind, name)


def require_project_root(scope: Scope, roots: Roots) -> None:
    """Refuse a project scope that has no project root: E_PATH_ESCAPE, the error of `mcp`."""
    try:
        roots.scope_root(scope)
    except ConfigError:
        raise install_error("E_PATH_ESCAPE", NO_PROJECT_MESSAGE, {"reason": "scope_root"}) from None

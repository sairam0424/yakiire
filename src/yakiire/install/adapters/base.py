"""The adapter protocol of the seam (spec 4.4) and the helpers every adapter shares."""

import re
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Final, Protocol

from yakiire.install.capabilities import CapabilitySet, capabilities_for
from yakiire.install.errors import install_error
from yakiire.install.roots import Roots
from yakiire.install.seam import (
    AgentDetection,
    AgentId,
    CatalogItem,
    InstalledItem,
    McpServerRecord,
    NativeMcpEdit,
    OpResult,
    PlannedOp,
    PlanOptions,
    ReloadHint,
    ReloadKind,
    ScopeRef,
)

AGENTS_SKILLS: Final = ".agents/skills"
CLAUDE_SKILLS: Final = ".claude/skills"
SKILL_NAME_RE: Final = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
MAX_SKILL_NAME_CHARS: Final = 64
RELOAD_MESSAGES: Final[Mapping[ReloadKind, str]] = MappingProxyType(
    {
        "new-session": "start a new session to load the change",
        "hot": "the change is picked up without a restart",
        "restart": "restart the agent to load the change",
        "skills-reload": "run /skills reload to load the change",
        "unverified": "reload behaviour is unverified: restart the agent to be safe",
    }
)
NATIVE_UPDATE_MESSAGE: Final = "restart required: an updated plugin loads after a restart"


class AgentAdapter(Protocol):
    """One agent's side of an install plan (spec 4.4)."""

    agent_id: AgentId

    def detect(self, env: Mapping[str, str]) -> AgentDetection: ...

    def capabilities(self) -> CapabilitySet: ...

    def plan_item(
        self, item: CatalogItem, scope: ScopeRef, roots: Roots, opts: PlanOptions
    ) -> tuple[PlannedOp, ...]: ...

    def apply(self, op: PlannedOp) -> OpResult: ...

    def list_installed(self, roots: Roots) -> tuple[InstalledItem, ...]: ...

    def reload_hint(self, op: PlannedOp) -> ReloadHint: ...

    def mcp_entry(
        self, server: McpServerRecord, scope: ScopeRef, roots: Roots
    ) -> NativeMcpEdit | None: ...

    def isolate_env(self, tmp: Path) -> dict[str, str]: ...


class DirectoryApplier(Protocol):
    """Writes the directory and link ops of a plan through the jail, the stage and the swap
    (fine step 13 binds it); the adapter only plans them and hands them over."""

    def apply(self, op: PlannedOp) -> OpResult: ...


def require_skill_name(name: str) -> str:
    """A skill directory name: lowercase words joined by single hyphens, 64 characters at most."""
    if (
        not isinstance(name, str)
        or len(name) > MAX_SKILL_NAME_CHARS
        or SKILL_NAME_RE.fullmatch(name) is None
    ):
        raise install_error(
            "E_SKILL_INVALID",
            f"{str(name)[:40]!r} is not a valid skill name",
            {"reason": "bad_name"},
        )
    return name


def reload_hint_for(agent: AgentId, op: PlannedOp | None = None) -> ReloadHint:
    kind = capabilities_for(agent).reload
    if op is not None and op.mode == "native" and op.op in ("update", "repair"):
        return ReloadHint(agent, kind, NATIVE_UPDATE_MESSAGE)
    return ReloadHint(agent, kind, RELOAD_MESSAGES[kind])


def isolate_env_for(agent: AgentId, tmp: Path) -> dict[str, str]:
    """The variables that put one agent's config under `tmp` (spec 2.7); HOME always moves too,
    because the shared skills folders live under it."""
    own: Mapping[AgentId, Mapping[str, Path]] = {
        "claude-code": {"CLAUDE_CONFIG_DIR": tmp / ".claude"},
        "codex": {"CODEX_HOME": tmp / ".codex"},
        "opencode": {
            "XDG_CONFIG_HOME": tmp / ".config",
            "XDG_DATA_HOME": tmp / ".local" / "share",
            "XDG_STATE_HOME": tmp / ".local" / "state",
            "XDG_CACHE_HOME": tmp / ".cache",
        },
        "cursor": {},
        "gemini": {"GEMINI_CLI_HOME": tmp / ".gemini-home"},
    }
    return {"HOME": str(tmp), **{name: str(path) for name, path in own[agent].items()}}


# --- the gateway entry that every adapter's MCP command or snippet is built from ----------

GATEWAY_VAR: Final = "YAKIIRE_GATEWAY_TOKEN"
MAX_GATEWAY_URL_CHARS: Final = 2048
ENV_NAME_RE: Final = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
# ASCII allowlists. `$`, `{` and `}` are outside both, so no `${env:X}`, `{env:X}` or `${X}` that
# an agent would expand can sit in a printed or merged entry; nor can C1 or bidi characters.
_HOST: Final = r"(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?"
_PATH: Final = r"(?:/[A-Za-z0-9._~%/@:+,;=-]*)?"
GATEWAY_URL_RE: Final = re.compile(rf"https?://{_HOST}{_PATH}")


def vet_gateway_url(url: str) -> str:
    """A plain `http(s)://host[:port][/path]` URL in ASCII: no credentials, query, fragment or
    variable syntax, so no secret can ride along in an argv or a printed snippet. The refusal
    never echoes the URL."""
    if (
        not isinstance(url, str)
        or len(url) > MAX_GATEWAY_URL_CHARS
        or GATEWAY_URL_RE.fullmatch(url) is None
    ):
        raise install_error(
            "E_URL_SCHEME",
            "the gateway URL must be a plain http or https address without credentials, "
            "query or fragment",
            {"reason": "bad_gateway_url"},
        )
    return url


def vet_token_env(name: str | None) -> str:
    """The NAME of the environment variable that holds the gateway credential (the default when
    None). Only a name is accepted, so a value pasted here by mistake is refused, never echoed."""
    chosen = GATEWAY_VAR if name is None else name
    if not isinstance(chosen, str) or ENV_NAME_RE.fullmatch(chosen) is None:
        raise install_error(
            "E_GATEWAY_BAD_ARGS",
            "the credential variable must be an upper-case environment variable name",
            {"reason": "bad_env_name"},
        )
    return chosen

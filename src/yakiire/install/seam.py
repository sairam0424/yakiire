"""The frozen installer seam (S03 step 1): types and protocols only, no behaviour to speak of.

Every wave-2 install lane (pure, write, adapters, sync) imports these names and none redefines
them. Models are frozen dataclasses holding tuples, so functions return new objects (spec 4.4).
A lane may add an optional field with a default; it may not rename or retype a field.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, Protocol

from yakiire.install.roots import Scope, scope_key

AgentId = Literal["claude-code", "codex", "opencode", "cursor", "gemini"]
AGENT_IDS: Final[tuple[AgentId, ...]] = ("claude-code", "codex", "opencode", "cursor", "gemini")
ItemKind = Literal["plugin", "skill"]
InstallMode = Literal["native", "skills-dir", "symlink"]
ModeRequest = Literal["auto", "native", "skills-dir"]
OpKind = Literal["install", "update", "noop", "repair", "remove", "skip"]
RowStatus = Literal["installed", "drifted", "missing", "removed"]
ReloadKind = Literal["new-session", "hot", "restart", "skills-reload", "unverified"]
GateLevel = Literal["SAFE", "CAUTION", "DO_NOT_INSTALL", "UNSCANNED"]
LockStatus = Literal["match", "mismatch", "unlocked", "absent"]

__all__ = ["Scope", "scope_key"]  # re-exported: one home for the scope names


@dataclass(frozen=True, slots=True)
class ItemRequest:
    """One plugin or skill that a layer asks for (spec 4.4)."""

    kind: ItemKind
    name: str
    marketplace: str | None = None
    version: str | None = None
    agents: tuple[AgentId, ...] | None = None
    declared_by: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ScopeRef:
    """Where an item lands: `user` (the home) or `project` (the dir holding `.yakiire/`)."""

    scope: Scope
    scope_root: Path

    @property
    def key(self) -> str:
        return scope_key(self.scope_root)


@dataclass(frozen=True, slots=True)
class CatalogItem:
    """One plugin or skill of the marketplace catalog, with the release tree it comes from."""

    kind: ItemKind
    name: str
    marketplace: str
    version: str | None
    source_dir: Path
    skills: tuple[str, ...] = ()
    tier: str | None = None
    area: str | None = None
    owners: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PlanOptions:
    """The flags of `install` that shape a plan (spec 4.1)."""

    mode: ModeRequest = "auto"
    strict: bool = False
    force: bool = False
    prune: bool = False
    frozen: bool = False
    dry_run: bool = False
    no_scan: bool = False
    no_sync: bool = False


@dataclass(frozen=True, slots=True)
class AgentDetection:
    """What `<bin> --version` said; `runnable=False, reason="killed"` for exit 137 or SIGKILL."""

    found: bool
    path: Path | None
    version: str | None
    runnable: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class PlannedOp:
    """One line of a plan; the fields are those of the `--json` plan item (spec 4.1)."""

    op: OpKind
    agent: AgentId
    kind: ItemKind
    name: str
    marketplace: str
    version: str | None
    mode: InstallMode
    scope: Scope
    scope_root: Path
    targets: tuple[Path, ...] = ()
    plugin: str | None = None
    skill: str | None = None
    source_sha256: str | None = None
    installed_sha256: str | None = None
    declared_by: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class OpResult:
    """The outcome of applying one op; `error_code` is an `E_*` code when `ok` is False."""

    op: PlannedOp
    ok: bool
    installed_sha256: str | None = None
    error_code: str | None = None
    notes: tuple[str, ...] = ()
    # Set by an adapter that asks its agent for the plugin list after a native install, update or
    # repair: `listed` is False when the list did not confirm the plugin, and `read_from` is the
    # folder the agent says it loads in place. Both stay None for every other op.
    read_from: Path | None = None
    listed: bool | None = None


@dataclass(frozen=True, slots=True)
class InstalledRow:
    """One `ins_install` row (spec 4.3): one per agent and installed directory or registration."""

    id: str
    scope: Scope
    scope_root: Path
    agent: AgentId
    kind: ItemKind
    marketplace: str
    version: str
    source_sha256: str
    installed_sha256: str
    mode: InstallMode
    target_path: Path
    status: RowStatus
    declared_by: tuple[str, ...] = ("manual",)
    plugin: str | None = None
    skill: str | None = None
    installed_at: str = ""
    updated_at: str = ""

    @property
    def key(self) -> tuple[str, str, str, str, str, str, str]:
        """The columns of the unique index `ins_install_key`, NULL as the empty string."""
        return (
            self.scope,
            str(self.scope_root),
            self.agent,
            self.kind,
            self.marketplace,
            self.plugin or "",
            self.skill or "",
        )


@dataclass(frozen=True, slots=True)
class InstalledState:
    """The installed rows a plan is computed against."""

    rows: tuple[InstalledRow, ...] = ()

    def for_agent(self, agent: AgentId) -> tuple[InstalledRow, ...]:
        return tuple(row for row in self.rows if row.agent == agent)

    def find(self, key: tuple[str, str, str, str, str, str, str]) -> InstalledRow | None:
        return next((row for row in self.rows if row.key == key), None)


@dataclass(frozen=True, slots=True)
class InstalledItem:
    """What an adapter sees on disk for one installed item (`AgentAdapter.list_installed`)."""

    agent: AgentId
    kind: ItemKind
    name: str
    path: Path
    mode: InstallMode
    skill: str | None = None
    version: str | None = None
    sha256: str | None = None


@dataclass(frozen=True, slots=True)
class ReloadHint:
    """How an agent picks a change up (spec 3.2 'Reload after change')."""

    agent: AgentId
    kind: ReloadKind
    message: str = ""


@dataclass(frozen=True, slots=True)
class McpServerRecord:
    """A gateway server entry for `mcp register`."""

    name: str
    url: str
    token_env: str | None = None


@dataclass(frozen=True, slots=True)
class NativeMcpEdit:
    """A planned edit of one agent's native MCP config; `entry_json` is canonical JSON text."""

    agent: AgentId
    path: Path
    server: str
    entry_json: str


@dataclass(frozen=True, slots=True)
class GateVerdict:
    """The answer of the install gate: the level, the hash it scanned, and notes to print."""

    level: GateLevel
    source_sha256: str
    notes: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.level != "DO_NOT_INSTALL"


class InstallGate(Protocol):
    """Scans a release tree before any write (D-S03-24); `W_UNSCANNED` when no scanner exists."""

    def check(self, tree: Path, item: CatalogItem) -> GateVerdict: ...


class LockVerifier(Protocol):
    """Checks one item against `skills.lock` for `--frozen` (AT-S03-28): the lock binds the
    SOURCE hash, never the installed one."""

    def check(self, skill_key: str, source_sha256: str) -> LockStatus: ...


@dataclass(frozen=True, slots=True)
class ToolInfo:
    server: str
    name: str
    description: str = ""


@dataclass(frozen=True, slots=True)
class ToolResult:
    is_error: bool
    content_json: str


class GatewayClient(Protocol):
    """The MCP gateway as the installer sees it (spec 4.4)."""

    async def list_tools(self, server: str | None) -> Sequence[ToolInfo]: ...

    async def call_tool(
        self, server: str, tool: str, args: Mapping[str, object], timeout_s: float
    ) -> ToolResult: ...


class GatewayClientFactory(Protocol):
    """Builds a client for a gateway URL and a bearer token (None when none is configured)."""

    def __call__(self, url: str, token: str | None) -> GatewayClient: ...

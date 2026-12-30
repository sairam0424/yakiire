"""The Gemini adapter: skills in the shared `.agents/skills` store, a snippet to paste, and no
write below any `.gemini` folder.

Gemini reads `.agents/skills` (spec 2.6), so planning, applying, listing and the isolated
environment are the inherited `SkillsDirAdapter` ones; only the pieces below are Gemini's own.

Detection is inherited (`gemini --version`, first `x.y.z` of the first line). It is UNVERIFIED:
Gemini is not installed on the machine this was built on, so the parsing rests on the documented
version output only.

Gemini's own config lives under a `.gemini` folder (`settings.json`, extensions). The adapter never
writes there: a plan or an applied op whose scope root or target lies below `<scope_root>/.gemini`,
below `<home>/.gemini`, or below the `.gemini` folder of a `GEMINI_CLI_HOME`-style root, is refused
with `E_PATH_ESCAPE` (reason `gemini_config_root`), like Codex refuses its admin folder.
`GEMINI_CLI_HOME` is read as a home-like root that HOLDS a `.gemini` folder (PROPOSAL, K-S03-4 is
open): only `<root>/.gemini` and the root itself as a target are refused, never everything below
the root, so a root equal to the home still plans `<home>/.agents/skills/<name>`. `apply` has no
`Roots`, so the home-based folders are checked at plan time only; the constructor's optional
`gemini_home` is the one injected root that `apply` can check as well (PROPOSAL).

The gateway entry is never written: `mcp_entry` describes the `settings.json` edit and
`register_snippet` prints it for a person to paste, with `httpUrl` only. The variable NAME is
vetted but not written, because header interpolation in Gemini settings is unverified (K-S03-10).
Nothing here reads the process environment or the home, and no process is started.
"""

import json
from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path
from typing import Final

from yakiire.core.errors import ConfigError
from yakiire.install.adapters import AdapterDeps
from yakiire.install.adapters.base import (
    RELOAD_MESSAGES,
    AgentAdapter,
    DirectoryApplier,
    vet_gateway_url,
    vet_token_env,
)
from yakiire.install.adapters.jsonmerge import ENTRY_KEY, SERVERS_KEY
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.errors import install_error
from yakiire.install.mcp.scope import check_scope
from yakiire.install.roots import Roots, is_within, real
from yakiire.install.runner import CommandRunner
from yakiire.install.seam import (
    CatalogItem,
    McpServerRecord,
    NativeMcpEdit,
    OpResult,
    PlannedOp,
    PlanOptions,
    ReloadHint,
    ReloadKind,
    ScopeRef,
)

AGENT: Final = "gemini"
GEMINI_DIR_NAME: Final = ".gemini"
SETTINGS_FILE_NAME: Final = "settings.json"
GEMINI_HOME_VARIABLE: Final = "GEMINI_CLI_HOME"
WORKSPACE_TRUST_NOTE: Final = "workspace-trust"
RELOAD_KIND: Final[ReloadKind] = "skills-reload"
HTTP_URL_KEY: Final = "httpUrl"


def _refuse_gemini_config(op: PlannedOp, bases: Iterable[Path], homes: tuple[Path, ...]) -> None:
    """Refuse an op that reaches a `.gemini` folder: the scope root and every target may not lie
    below `<base>/.gemini` for the scope root, a base or a home-like root, and no target may be a
    home-like root itself. The refusal never prints a path."""
    folders = tuple(base / GEMINI_DIR_NAME for base in (op.scope_root, *bases, *homes))
    paths = (op.scope_root, *op.targets)
    inside = any(is_within(folder, path) for folder in folders for path in paths)
    is_home = any(real(target) == real(home) for home in homes for target in op.targets)
    if inside or is_home:
        raise install_error(
            "E_PATH_ESCAPE",
            "the Gemini config folder .gemini is never written",
            {"agent": AGENT, "reason": "gemini_config_root"},
        )


class GeminiAdapter(SkillsDirAdapter):
    """Gemini: skills-dir ops under `.agents/skills`; the gateway entry is a snippet only."""

    def __init__(
        self,
        runner: CommandRunner,
        *,
        applier: DirectoryApplier | None = None,
        gemini_home: Path | None = None,
    ) -> None:
        super().__init__(AGENT, runner, applier=applier)
        if gemini_home is not None and not gemini_home.is_absolute():
            raise ConfigError(f"gemini_home must be an absolute path, got {str(gemini_home)!r}")
        self._gemini_home = gemini_home

    def plan_item(
        self, item: CatalogItem, scope: ScopeRef, roots: Roots, opts: PlanOptions
    ) -> tuple[PlannedOp, ...]:
        ops = super().plan_item(item, scope, roots, opts)
        injected = roots.agent_dir(GEMINI_HOME_VARIABLE)
        homes = self._home_roots(injected)
        for op in ops:
            _refuse_gemini_config(op, (roots.home,), homes)
        if scope.scope != "project":
            return ops
        return tuple(replace(op, notes=(*op.notes, WORKSPACE_TRUST_NOTE)) for op in ops)

    def apply(self, op: PlannedOp) -> OpResult:
        _refuse_gemini_config(op, (), self._home_roots(None))
        return super().apply(op)

    def reload_hint(self, op: PlannedOp) -> ReloadHint:
        return ReloadHint(AGENT, RELOAD_KIND, RELOAD_MESSAGES[RELOAD_KIND])

    def mcp_entry(self, server: McpServerRecord, scope: ScopeRef, roots: Roots) -> NativeMcpEdit:
        """Describe the `settings.json` entry without reading or writing anything. The scope root
        is checked first, then the URL and the variable name; the name is not part of the entry."""
        scope_root = check_scope(scope, roots)
        url = vet_gateway_url(server.url)
        vet_token_env(server.token_env)
        text = json.dumps({HTTP_URL_KEY: url}, sort_keys=True, separators=(",", ":"))
        path = scope_root / GEMINI_DIR_NAME / SETTINGS_FILE_NAME
        return NativeMcpEdit(AGENT, path, ENTRY_KEY, text)

    def register_snippet(self, server: McpServerRecord) -> str:
        """The JSON a person pastes into Gemini's `settings.json`, then one line that says the
        Authorization header is theirs to add (PROPOSAL: the spec lists only `httpUrl`)."""
        url = vet_gateway_url(server.url)
        variable = vet_token_env(server.token_env)
        document = {SERVERS_KEY: {ENTRY_KEY: {HTTP_URL_KEY: url}}}
        body = json.dumps(document, indent=2, ensure_ascii=False)
        note = (
            "add the Authorization header yourself: interpolation of ${"
            + variable
            + "}-style values in Gemini settings is unverified"
        )
        return body + "\n" + note

    def _home_roots(self, injected: Path | None) -> tuple[Path, ...]:
        return tuple(path for path in (injected, self._gemini_home) if path is not None)


def gemini_factory(deps: AdapterDeps) -> AgentAdapter:
    """A factory for `registered(table, "gemini", gemini_factory)`. The package does not call it:
    `ADAPTER_FACTORIES` builds a plain `SkillsDirAdapter` for gemini, and `wiring.sync.adapters_of`
    registers a factory of its own, which builds a `GeminiAdapter` with `gemini_home`."""
    return GeminiAdapter(deps.runner, applier=deps.applier)

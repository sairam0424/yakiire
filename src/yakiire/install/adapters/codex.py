"""The Codex adapter: skills as real directories under `.agents/skills`, never a native plugin.

Codex reads `.agents/skills` (spec 2.3): a bare skill is one directory there and a plugin is
flattened into one directory per skill (`SkillsDirAdapter`). `--mode native` for a plugin is a
typed refusal (OD-S03-6: the output of `plugin add` is unverified, K-S03-14, so native stays out
of wave 2). The admin folder `/etc/codex/skills` is never a target: scopes are user and project
only, and a plan or an op that reaches it is refused.

The gateway is registered with `mcp add NAME --url URL --bearer-token-env-var VAR`: the argv holds
the NAME of the variable, never its value, and nothing here reads the environment. `mcp_entry`
only describes the command; `register_mcp` hands the argv to the injected runner.
"""

import json
from pathlib import Path
from typing import Final

from yakiire.install.adapters.base import DirectoryApplier, vet_gateway_url, vet_token_env
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.errors import install_error
from yakiire.install.roots import Roots, is_within
from yakiire.install.runner import CommandRunner, require_success, vet_name
from yakiire.install.seam import (
    CatalogItem,
    McpServerRecord,
    NativeMcpEdit,
    OpResult,
    PlannedOp,
    PlanOptions,
    ScopeRef,
)

AGENT: Final = "codex"
ADMIN_ROOT: Final = Path("/etc/codex")
CONFIG_DIR_NAME: Final = ".codex"
CONFIG_FILE_NAME: Final = "config.toml"


def mcp_add_argv(server: McpServerRecord) -> tuple[str, ...]:
    """`codex mcp add NAME --url URL --bearer-token-env-var VAR`, every value vetted first."""
    name = vet_name("server", server.name)
    url = vet_gateway_url(server.url)
    variable = vet_token_env(server.token_env)
    return ("codex", "mcp", "add", name, "--url", url, "--bearer-token-env-var", variable)


def _refuse_admin(op: PlannedOp) -> None:
    for path in (op.scope_root, *op.targets):
        if is_within(ADMIN_ROOT, path):
            raise install_error(
                "E_PATH_ESCAPE",
                "the Codex admin folder /etc/codex is never written",
                {"agent": AGENT, "reason": "admin_root"},
            )


class CodexAdapter(SkillsDirAdapter):
    """Codex: skills-dir only; the gateway entry is a CLI command, never a config edit."""

    def __init__(
        self,
        runner: CommandRunner,
        *,
        applier: DirectoryApplier | None = None,
        config_dir: Path | None = None,
    ) -> None:
        super().__init__(AGENT, runner, applier=applier)
        self._config_dir = config_dir

    def plan_item(
        self, item: CatalogItem, scope: ScopeRef, roots: Roots, opts: PlanOptions
    ) -> tuple[PlannedOp, ...]:
        if item.kind == "plugin" and opts.mode == "native":
            raise install_error(
                "E_MODE_UNSUPPORTED",
                "codex has no native plugin install in this release: use --mode skills-dir",
                {"agent": AGENT, "mode": "native", "decision": "OD-S03-6"},
            )
        ops = super().plan_item(item, scope, roots, opts)
        for op in ops:
            _refuse_admin(op)
        return ops

    def apply(self, op: PlannedOp) -> OpResult:
        _refuse_admin(op)
        return super().apply(op)

    def mcp_entry(self, server: McpServerRecord, scope: ScopeRef, roots: Roots) -> NativeMcpEdit:
        argv = mcp_add_argv(server)
        config = self._config_dir if self._config_dir is not None else roots.home / CONFIG_DIR_NAME
        entry = json.dumps({"argv": list(argv)}, sort_keys=True, separators=(",", ":"))
        return NativeMcpEdit(AGENT, config / CONFIG_FILE_NAME, argv[3], entry)

    def register_mcp(self, server: McpServerRecord, scope: ScopeRef, roots: Roots) -> NativeMcpEdit:
        """Run `mcp add` through the runner and return the edit it made."""
        edit = self.mcp_entry(server, scope, roots)
        result = self._runner.run(mcp_add_argv(server), cwd=roots.home)
        require_success(AGENT, result, what="mcp add")
        return edit

"""The Cursor adapter: skills as real directories under `.agents/skills`, detection that never
runs a generic binary, and the gateway entry in `<scope_root>/.cursor/mcp.json`.

Cursor reads `.agents/skills` (spec 2.4), so planning, applying, listing and the isolated
environment are the inherited `SkillsDirAdapter` ones; only the pieces below are Cursor's own.

Detection (spec 5.1): the agent binary is `cursor-agent`, and Cursor also installs an alias named
plain `agent`. That name is too generic to execute blind (any tool may ship an `agent`), so a
candidate named `cursor-agent` is probed as found on the PATH, and a candidate named `agent` is
probed only when its resolved path is a file called `cursor-agent` (the alias is a link to it).
A generic `agent` that resolves anywhere else is never executed and counts as not found
(PROPOSAL, reversible); `ignored_generic_binary` names it for `doctor`. The one process this
module causes is that `--version` probe, through the injected runner; nothing here reads the
process environment or the home, and no credential is ever written: the entry in `mcp.json` holds
only the NAME of the variable that carries it.
"""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from yakiire.install.adapters import AdapterDeps
from yakiire.install.adapters.base import (
    AgentAdapter,
    DirectoryApplier,
    vet_gateway_url,
    vet_token_env,
)
from yakiire.install.adapters.jsonmerge import ENTRY_KEY, yakiire_entry
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.capabilities import capabilities_for
from yakiire.install.detect import KILLED_RETURNCODES, NOT_FOUND, find_binary, parse_version
from yakiire.install.errors import InstallError
from yakiire.install.mcp.cursorfile import CURSOR_MCP_RELPATH, FileMergeResult, merge_mcp_file
from yakiire.install.mcp.scope import check_scope
from yakiire.install.roots import Roots, real
from yakiire.install.runner import CommandRunner
from yakiire.install.seam import (
    AgentDetection,
    McpServerRecord,
    NativeMcpEdit,
    PlannedOp,
    ReloadHint,
    ScopeRef,
)

AGENT: Final = "cursor"
CURSOR_BINARY: Final = "cursor-agent"
GENERIC_BINARY: Final = "agent"
RELOAD_MESSAGE: Final = "restart Cursor or run Developer: Reload Window to load the change"


class CursorAdapter(SkillsDirAdapter):
    """Cursor: skills-dir ops, a guarded `--version` probe and a merge into `.cursor/mcp.json`."""

    def __init__(self, runner: CommandRunner, *, applier: DirectoryApplier | None = None) -> None:
        super().__init__(AGENT, runner, applier=applier)

    def detect(self, env: Mapping[str, str]) -> AgentDetection:
        """`cursor-agent --version` (or the `agent` alias that resolves to it) on the PATH of
        `env`; an absent PATH key is an empty PATH, never the ambient one."""
        first_found: AgentDetection | None = None
        for name in capabilities_for(AGENT).detect_binaries:
            target = _executable_candidate(name, env)
            if target is None:
                continue
            detection = self._probe(target, env)
            if detection.version is not None:
                return detection
            first_found = first_found or detection
        return first_found or NOT_FOUND

    def ignored_generic_binary(self, env: Mapping[str, str]) -> Path | None:
        """The `agent` on the PATH that detection refuses to run, or None. Pure: it only looks."""
        found = find_binary(GENERIC_BINARY, env)
        if found is None or real(found).name == CURSOR_BINARY:
            return None
        return found

    def reload_hint(self, op: PlannedOp) -> ReloadHint:
        return ReloadHint(AGENT, capabilities_for(AGENT).reload, RELOAD_MESSAGE)

    def mcp_entry(self, server: McpServerRecord, scope: ScopeRef, roots: Roots) -> NativeMcpEdit:
        """Describe the `mcp.json` entry without reading or writing anything. The entry key is
        always `yakiire`; `server.name` does not choose it."""
        scope_root = check_scope(scope, roots)
        entry = yakiire_entry(server.url, server.token_env)
        text = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        path = scope_root.joinpath(*CURSOR_MCP_RELPATH.split("/"))
        return NativeMcpEdit(AGENT, path, ENTRY_KEY, text)

    def register_mcp(
        self,
        server: McpServerRecord,
        scope: ScopeRef,
        roots: Roots,
        *,
        dry_run: bool = False,
        force: bool = False,
    ) -> FileMergeResult:
        """Merge the gateway entry into the scope's `.cursor/mcp.json`. The scope root is checked
        first and the URL and variable name next, so a refusal touches nothing."""
        scope_root = check_scope(scope, roots)
        url = vet_gateway_url(server.url)
        token_env = vet_token_env(server.token_env)
        return merge_mcp_file(scope_root, url, token_env, force=force, dry_run=dry_run)

    def _probe(self, path: Path, env: Mapping[str, str]) -> AgentDetection:
        try:
            result = self._runner.run([str(path), "--version"], env=env)
        except InstallError as error:
            reason = str(error.details.get("reason", "failed"))
            return AgentDetection(True, path, None, False, reason)
        if result.returncode in KILLED_RETURNCODES:
            return AgentDetection(True, path, None, False, "killed")
        if result.returncode != 0:
            return AgentDetection(True, path, None, False, f"exit-{result.returncode}")
        version = parse_version(AGENT, result.stdout)
        return AgentDetection(True, path, version, True, None if version else "version-unparsed")


def _executable_candidate(name: str, env: Mapping[str, str]) -> Path | None:
    """What to execute for the binary `name`, or None when it must not be run: `cursor-agent` as
    found, any other name only as the resolved file when that file is `cursor-agent`."""
    found = find_binary(name, env)
    if found is None or name == CURSOR_BINARY:
        return found
    resolved = real(found)
    return resolved if resolved.name == CURSOR_BINARY else None


def cursor_factory(deps: AdapterDeps) -> AgentAdapter:
    """The factory for `registered(table, "cursor", cursor_factory)`. The shipped table builds a
    plain `SkillsDirAdapter` for Cursor, and the commands do not call this function:
    `yakiire.wiring.sync.adapters_of` registers a factory of its own that builds this class, and
    `yakiire.install.mcp.register` builds it directly."""
    return CursorAdapter(deps.runner, applier=deps.applier)

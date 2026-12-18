"""The OpenCode adapter: skills as real directories under `.agents/skills`, a printed MCP snippet.

OpenCode reads both `.agents/skills` and `.claude/skills` (spec 2.4); yakiire writes only the
shared `.agents/skills` folder. Two lines are live: V1 (major 1) and V2 (major 2), told apart by
the major of `opencode --version`. `disable-model-invocation` is honoured natively by V2 only; on
V1, or when the major is not 1 or 2 (a killed binary has no version), the field is ignored and
the plan carries `W_IGNORED_FIELD`. The MCP entry is the V1-shaped snippet, which V2 reads too,
and it is only printed: the config may be JSONC, so no file is ever edited, and the header holds
the NAME of the credential variable, never a value. Planning and writing files need no running
binary, so a killed one (exit 137 or SIGKILL) still gets a file-only install.
"""

import json
import re
from pathlib import Path
from typing import Final, Literal

from yakiire.install.adapters.base import DirectoryApplier, vet_gateway_url, vet_token_env
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.capabilities import DisableInvocation
from yakiire.install.roots import Roots
from yakiire.install.runner import CommandRunner, vet_name
from yakiire.install.seam import AgentDetection, McpServerRecord, NativeMcpEdit, ScopeRef

AGENT: Final = "opencode"
OpenCodeLine = Literal["v1", "v2"]
VERSION_RE: Final = re.compile(r"(\d{1,6})\.\d{1,6}\.\d{1,6}")
IGNORED_FIELD_NOTE: Final = "W_IGNORED_FIELD:disable-model-invocation"
DUPLICATE_SKILL_NOTE: Final = (
    "K-S03-17 is unverified: a skill reached through both .agents/skills and the .claude/skills "
    "link may be listed twice by OpenCode V1 or V2; duplicates are counted by realpath"
)
CONFIG_PARTS: Final = (".config", "opencode")
CONFIG_FILE_NAME: Final = "opencode.json"


def opencode_line(version: str | None) -> OpenCodeLine | None:
    """`v1` or `v2` by the major of the version, None for anything else."""
    match = None if version is None else VERSION_RE.fullmatch(version)
    if match is None:
        return None
    major = int(match.group(1))
    if major == 1:
        return "v1"
    return "v2" if major == 2 else None


def mcp_snippet(server: McpServerRecord) -> str:
    """The V1-shaped entry as canonical JSON; the header names the variable, never its value."""
    name = vet_name("server", server.name)
    header = "Bearer {env:" + vet_token_env(server.token_env) + "}"
    entry = {
        "mcp": {
            name: {
                "type": "remote",
                "url": vet_gateway_url(server.url),
                "oauth": False,
                "headers": {"Authorization": header},
            }
        }
    }
    return json.dumps(entry, sort_keys=True, separators=(",", ":"))


class OpenCodeAdapter(SkillsDirAdapter):
    """OpenCode: skills-dir only; the gateway entry is printed, never written."""

    def __init__(
        self,
        runner: CommandRunner,
        *,
        applier: DirectoryApplier | None = None,
        config_dir: Path | None = None,
    ) -> None:
        super().__init__(AGENT, runner, applier=applier)
        self._config_dir = config_dir

    def disable_model_invocation(self, detection: AgentDetection) -> DisableInvocation:
        """`native` on a V2 binary; `none` on V1 and when the major is not known."""
        return "native" if opencode_line(detection.version) == "v2" else "none"

    def degrade_notes(self, detection: AgentDetection, *, opts_out: bool) -> tuple[str, ...]:
        """`W_IGNORED_FIELD` for a skill that opts out of model invocation on a binary that
        ignores the field."""
        if opts_out and self.disable_model_invocation(detection) != "native":
            return (IGNORED_FIELD_NOTE,)
        return ()

    def mcp_entry(self, server: McpServerRecord, scope: ScopeRef, roots: Roots) -> NativeMcpEdit:
        config = (
            self._config_dir if self._config_dir is not None else roots.home.joinpath(*CONFIG_PARTS)
        )
        where = config if scope.scope == "user" else scope.scope_root
        name = vet_name("server", server.name)
        return NativeMcpEdit(AGENT, where / CONFIG_FILE_NAME, name, mcp_snippet(server))

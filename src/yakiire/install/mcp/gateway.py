"""The gateway settings seam: what every network command reads before it builds a client.

`McpSettings` is a read-only protocol, so a frozen dataclass such as `layers.McpConfig` satisfies
it and a command can never write back into the configuration. The two checks below are the first
gates of every network command; both raise before any client exists. A refusal never echoes the
URL or any other configured value.
"""

from typing import Protocol

from yakiire.install.adapters.base import vet_gateway_url
from yakiire.install.errors import install_error
from yakiire.install.seam import GatewayClient, GatewayClientFactory, ToolInfo, ToolResult

__all__ = [
    "GatewayClient",
    "GatewayClientFactory",
    "McpSettings",
    "ToolInfo",
    "ToolResult",
    "check_direct",
    "require_gateway_url",
]


class McpSettings(Protocol):
    """The four gateway settings (spec 4.4), read-only: `layers.McpConfig` satisfies it."""

    @property
    def gateway_url(self) -> str | None: ...

    @property
    def token_env(self) -> str | None: ...

    @property
    def token_file(self) -> str | None: ...

    @property
    def allow_direct(self) -> bool: ...


def require_gateway_url(settings: McpSettings) -> str:
    """The vetted gateway URL, or `E_GATEWAY_NOT_CONFIGURED` (exit 2) when none is set. A URL that
    is set but not a plain http(s) address is `E_URL_SCHEME`; neither message holds the URL."""
    url = settings.gateway_url
    if url is None:
        raise install_error(
            "E_GATEWAY_NOT_CONFIGURED",
            "no gateway URL is configured: it is read from the company settings of the marketplace",
            {"reason": "no_gateway_url"},
        )
    return vet_gateway_url(url)


def check_direct(settings: McpSettings, direct: bool) -> None:
    """`--direct` talks to a server without the gateway, so it needs `allow_direct` (a refusal is
    `E_GATEWAY_DENIED`, exit 3). In wave 2 the flag has no other behaviour."""
    if direct and not settings.allow_direct:
        raise install_error(
            "E_GATEWAY_DENIED",
            "--direct is not allowed: set mcp.allow_direct in the configuration",
            {"reason": "direct_not_allowed"},
        )

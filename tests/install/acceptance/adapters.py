"""Manifest of the adapters lane (the `mcp` group over a fake GatewayClient)."""

from typing import Final

OWNED: Final[dict[str, int]] = {
    "19/fake-client": 15,
    "19/in-memory-server": 15,
    "20/fake-client": 15,
    "20/real-socket": 15,
    "26/token-file": 15,
    "26/wire-header": 15,
}
PENDING: Final = frozenset({"19/fake-client", "20/fake-client", "26/token-file"})

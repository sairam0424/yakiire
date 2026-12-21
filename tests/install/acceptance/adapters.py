"""Manifest of the adapters lane (the `mcp` group over a fake GatewayClient).

`LANDED` holds the parts whose tests exist: the fake-client legs of AT-S03-19 and AT-S03-20 and the
token-file leg of AT-S03-26 (tests/install/mcp/test_acceptance_mcp.py). The other three parts stay
pending; `deferred.BUILD_RISKS` says why each of them cannot be built in wave 2.
"""

from typing import Final

OWNED: Final[dict[str, int]] = {
    "19/fake-client": 15,
    "19/in-memory-server": 15,
    "20/fake-client": 15,
    "20/real-socket": 15,
    "26/token-file": 15,
    "26/wire-header": 15,
}
LANDED: Final = frozenset({"19/fake-client", "20/fake-client", "26/token-file"})
PENDING: Final = frozenset(OWNED) - LANDED

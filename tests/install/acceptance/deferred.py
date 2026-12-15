"""Parts deferred out of wave 2, and the risks the owning steps must know about.

`DEFERRED` is empty: a part leaves the build only by an explicit owner decision, and none has
been taken. The four parts the builder proposed to defer stay PENDING in their lane manifests.
`BUILD_RISKS` keeps, for each of them, why it may not be buildable as the spec words it, so the
owning step sees it. A risk note is not a deferral: the part keeps its PENDING row and, when its
step lands, its tests.

`REQUIRES_CLAUDE` lists the parts whose tests need the real `claude` binary: they carry the
`requires_claude` marker and only a human runs them (OD-W2-14).
"""

from typing import Final

DEFERRED: Final[dict[str, str]] = {}

BUILD_RISKS: Final[dict[str, str]] = {
    "14/BAN-10": (
        "plan step 6 covers AT-S03-14 minus the BAN-10 clause; the warn path prints "
        "W_MCP_SURFACE, which needs the CLI of step 19 (proposed owner step, unconfirmed)"
    ),
    "19/in-memory-server": (
        "an in-memory MCPServer needs the `mcp` package, which pyproject does not list; the "
        "fake-client part covers the rest of AT-S03-19"
    ),
    "20/real-socket": (
        "a real unreachable gateway needs a network client in src, which the offline guard "
        "forbids; the fake client raises the transport error instead"
    ),
    "26/wire-header": (
        "the Authorization header on the wire needs a real HTTP client and server; the fake "
        "client records the token it was given instead"
    ),
}
REQUIRES_CLAUDE: Final = frozenset({"21"})

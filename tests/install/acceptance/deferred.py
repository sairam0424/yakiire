"""Parts deferred out of wave 2, and the risks the owning steps must know about.

`DEFERRED` holds the parts the owner deferred on 29 December 2026: a part leaves the build only by
an explicit owner decision. `BUILD_RISKS` says, for each of them, why it may not be buildable as the
spec words it; the reason of a deferred part is the decision and that note. A deferred part has no
test and no PENDING row.

`REQUIRES_CLAUDE` lists the parts whose tests need the real `claude` binary: they carry the
`requires_claude` marker and only a human runs them (OD-W2-14).
"""

from typing import Final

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
    "32": (
        "AT-S03-32 ends with the candidate tree installed by a sync run; a sync applies only a "
        "tree that the install gate scanned, and wave 2 adds no gate step for a candidate tree"
    ),
}
DEFERRED: Final[dict[str, str]] = {
    part: f"deferred by the owner on 29 December 2026; {risk}" for part, risk in BUILD_RISKS.items()
}
REQUIRES_CLAUDE: Final = frozenset({"21"})

K_REQUIRES_CLAUDE: Final = frozenset({"K-S03-1", "K-S03-2"})
"""The K-S03 probes whose tests need the real `claude` binary (human-run, OD-W2-14). They are
owned by the write lane (`write.K_OWNED`) and carry the `requires_claude` marker."""

K_OPEN: Final[dict[str, str]] = {
    "K-S03-3": "needs a Cursor run (small spend); the doctor duplicate check stays realpath-based",
    "K-S03-4": "Gemini is not installed here; step 17 prints the workspace-trust caveat as a note",
    "K-S03-5": "needs a Codex run; the estimator counts the newline and labels it unconfirmed",
    "K-S03-6": "needs a runnable OpenCode V1 and V2; the reload hint stays restart (conservative)",
    "K-S03-7": "needs a local Claude run with --debug; the Claude estimate is labelled unconfirmed",
    "K-S03-8": "needs the `mcp` package, which pyproject does not list (see BUILD_RISKS 19)",
    "K-S03-10": "header interpolation is unverified; tests only prove no token is written anywhere",
    "K-S03-14": "needs a local Codex run; the `plugin add/list --json` shapes stay unverified",
    "K-S03-15": "needs a real launchd or systemd; the unit keys are standard and untried",
    "K-S03-16": "needs a Cursor run (small spend); isolate_env for Cursor is labelled unverified",
    "K-S03-17": "needs a runnable OpenCode; stays a documented unknown with a doctor note",
    "K-S03-18": "needs a local Claude model call; experiment arms skip native rows",
}
"""Known unknowns of the S03 spec table that wave 2 leaves open on purpose: item -> why. No
test resolves them, so none may be named `test_k_s03_NN_...`; the reason must stay non-empty."""

K_OWNER: Final[dict[str, str]] = {
    "K-S03-9": "owner picks how plugin dependency version ranges are handled",
    "K-S03-12": "owner reads the Cursor admin docs for a scriptable company layer",
    "K-S03-13": "owner decides the persona contents and group mapping (D-S03-6, D-S03-7)",
}
"""Known unknowns that wait for an owner decision: item -> the decision."""

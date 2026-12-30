"""Token rows of lane s03 (the installer commands): the `Entry` of each NEW paragraph.

`loader.wave2_tokens` hands these rows to `test_docs_ledger.py`. The rows of a paragraph that
already has an `Entry` in the older ledger files (the `doctor` paragraphs) are edited there.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from tests.contracts.test_docs_ledger_checks import (
    cmd,
    code,
    external,
    literal,
    of,
    opt,
    path,
    val,
)
from tests.contracts.test_docs_ledger_support import Entry
from yakiire.core.doctor import REGISTRY, UNBUILT_MODULES
from yakiire.install.doctor_checks import CHECK_IDS

_GROUPS: Final = ("install", "plugin", "skill", "agent", "config", "persona")
_ALL: Final = (*_GROUPS, "sync", "mcp")
_MODULES: Final = frozenset(REGISTRY) | frozenset(UNBUILT_MODULES)
_READERS: Final = (
    "plugin list",
    "skill list",
    "agent list",
    "config show",
    "config path",
    "persona list",
)
_CODEX_COMMAND: Final = "the command of Codex that mcp register starts, or prints with --dry-run"
# the entry name that decides whether that command starts
_CODEX_NAMES: Final = ("yakiire",)
_GIT_STARTED: Final = "the command of git that a change in project scope starts"
_MARKERS: Final = ("# BEGIN yakiire managed entries", "# END yakiire managed entries")
# the commands that write lock.json
_WRITERS: Final = (
    "install",
    "plugin add",
    "plugin remove",
    "skill add",
    "skill remove",
    "agent run",
)
# the program names the adapters ask for a version
_PROGRAMS: Final = ("claude", "codex", "opencode", "gemini", "cursor-agent", "agent")

README_TOKENS: Final[tuple[Entry, ...]] = (
    Entry("| `yakiire install` | Instal", (cmd("", "yakiire install"),)),
    Entry("| `yakiire plugin` | Add, re", (cmd("", "yakiire plugin"),)),
    Entry("| `yakiire skill` | Add, rem", (cmd("", "yakiire skill"),)),
    Entry("| `yakiire agent` | List the", (cmd("", "yakiire agent"),)),
    Entry("| `yakiire config` | Show, c", (cmd("", "yakiire config"),)),
    Entry("| `yakiire persona` | List,", (cmd("", "yakiire persona"),)),
    Entry("| `yakiire sync` | Refresh t", (cmd("", "yakiire sync"),)),
    Entry("| `yakiire mcp` | Call, list", (cmd("", "yakiire mcp"),)),
    Entry(
        "`skills.lock` is not `lock.j",
        (code("skills.lock", "lock.json"), cmd("", "yakiire lock", "install --frozen")),
    ),
    Entry(
        "- **Also not built:** a gate",
        (
            cmd("", "mcp call", "agent run", "lock add", "lock verify --rescan"),
            cmd("mcp", "list", "search"),
            of(frozenset(UNBUILT_MODULES), "gateway", "papercut", "scan"),
        ),
    ),
    Entry(
        "The installer commands are `",
        (
            cmd("", *_GROUPS, "yakiire sync", "persona set", "persona unset", "agent run"),
            cmd("", *_READERS),
            opt("agent run", "--no-exec"),
            val(
                "plugin add",
                "--mode auto",
                "--mode native",
                "--mode skills-dir",
                allowed=("auto", "native", "skills-dir"),
            ),
            code("local.yaml", "user.yaml", ".claude/skills"),
        ),
    ),
    Entry(
        "In project scope (`--scope p",
        (
            val("install", "--scope project", allowed=("user", "project")),
            opt("install", "--dry-run"),
            cmd("", "install", "plugin", "skill", "agent run", "sync"),
            external(_GIT_STARTED, "git rev-parse"),
            code(*_MARKERS, ".yakiire/apply.lock", ".yakiire/install.lock"),
            path(
                ".git/info/exclude",
                ".agents/skills/<name>/",
                ".claude/skills/<name>",
                ".yakiire/tmp/",
                ".yakiire/removed/",
            ),
            cmd("", "skill remove", "plugin remove", "install --prune"),
            cmd("", *_WRITERS),
            code("lock.json", ".yakiire/lock.json"),
            literal("the ignore file: yours is not changed, the kept copies get one", ".gitignore"),
            literal("the only line of the ignore file of the kept copies", "*"),
        ),
    ),
    Entry(
        "`install`, `plugin add`, `pl",
        (
            cmd("", *_WRITERS, "install --frozen", "sync"),
            opt("install", "--frozen", "--dry-run"),
            code("lock.json", ".yakiire/lock.json", "E_FROZEN_MISMATCH"),
        ),
    ),
    Entry(
        "`install`, the `plugin` and",
        (
            cmd("", "install", "plugin", "skill", "agent detect", "agent run", "sync"),
            code("PATH", *_PROGRAMS, "--version"),
        ),
    ),
    Entry(
        "`sync` creates the database",
        (
            cmd("", "sync", "sync status", "mcp call", "mcp register"),
            cmd("mcp", "list", "search"),
            code("local.yaml", "config.yaml", ".cursor/mcp.json"),
            opt("mcp register", "--dry-run"),
            val("mcp register", "--scope project", allowed=("user", "project")),
            external(_CODEX_COMMAND, "codex mcp add"),
            code(*_CODEX_NAMES),
        ),
    ),
)

SECURITY_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "- **The installer commands.*",
        (
            cmd("", *_ALL[:-1], "sync --background", "yakiire sync"),
            cmd("", "plugin add", "plugin remove", "skill add", "skill remove", "agent run"),
            cmd("", "persona set", "persona unset", *_READERS, "mcp call", "mcp register"),
            cmd("mcp", "list", "search"),
            opt("install", "--no-scan", "--yes"),
            code("local.yaml", "user.yaml", "config.yaml", ".cursor/mcp.json", "claude plugin"),
            opt("mcp register", "--dry-run"),
            val("mcp register", "--scope project", allowed=("user", "project")),
            external(_CODEX_COMMAND, "codex mcp add"),
            code(*_CODEX_NAMES),
            code(*_MARKERS),
            path(
                "apply.lock",
                "install.lock",
                ".yakiire",
                "~/.yakiire",
                "<project>/.yakiire",
                ".yakiire/tmp/",
                ".git/info/exclude",
                "info",
            ),
            path("lock.json", "<project>/.yakiire/lock.json"),
        ),
    ),
    Entry(
        "- **`lock.json`.** `install`",
        (
            cmd("", *_WRITERS),
            code("lock.json", ".yakiire/lock.json", ".yakiire"),
            literal("the shape of an address that names its scheme", "scheme://"),
        ),
    ),
)

CHANGELOG_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "- `lock.json` is written by",
        (
            cmd("", *_WRITERS, "install --frozen"),
            code("lock.json", ".yakiire/lock.json", "E_FROZEN_MISMATCH"),
        ),
    ),
    Entry(
        "- `yakiire install`, `plugin",
        (
            cmd("", "yakiire install", *_ALL[1:], "yakiire sync"),
            cmd("", "install", "agent run", "agent detect", *_READERS, "mcp call"),
            cmd("mcp", "list", "search"),
            code("local.yaml", "claude plugin"),
        ),
    ),
    Entry(
        "- `yakiire mcp register --ag",
        (
            cmd("", "yakiire mcp register --agent codex", args=("codex",)),
            external(_CODEX_COMMAND, "codex mcp add"),
            code(*_CODEX_NAMES),
            opt("mcp register", "--dry-run"),
            val("mcp register", "--scope project", allowed=("user", "project")),
        ),
    ),
    Entry(
        "- `yakiire doctor` also runs",
        (
            cmd("", "yakiire doctor"),
            of(_MODULES, "install", "telemetry"),
            of(frozenset(CHECK_IDS), "agents-detected"),
        ),
    ),
)

TOKENS: Final[Mapping[str, tuple[Entry, ...]]] = MappingProxyType(
    {"README.md": README_TOKENS, "SECURITY.md": SECURITY_TOKENS, "CHANGELOG.md": CHANGELOG_TOKENS}
)

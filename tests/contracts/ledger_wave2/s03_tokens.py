"""Token rows of lane s03 (the installer commands): the `Entry` of each NEW paragraph.

`loader.wave2_tokens` hands these rows to `test_docs_ledger.py`. The rows of a paragraph that
already has an `Entry` in the older ledger files (the `doctor` paragraphs) are edited there.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from tests.contracts.test_docs_ledger_checks import cmd, code, of
from tests.contracts.test_docs_ledger_support import Entry
from yakiire.core.doctor import REGISTRY, UNBUILT_MODULES

_GROUPS: Final = ("install", "plugin", "skill", "agent", "config", "persona")
_ALL: Final = (*_GROUPS, "sync", "mcp")
_MODULES: Final = frozenset(REGISTRY) | frozenset(UNBUILT_MODULES)
_NOT_WIRED: Final = "not wired in this build"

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
        "The installer commands are n",
        (
            cmd("", *_ALL, "sync status"),
            code(_NOT_WIRED, "config.yaml"),
        ),
    ),
)

SECURITY_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "- **The installer commands.*",
        (
            cmd("", *_ALL, "sync --background", "yakiire sync"),
            code("config.yaml"),
        ),
    ),
)

CHANGELOG_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "- `yakiire install`, `plugin",
        (cmd("", "yakiire install", *_ALL[1:]), code(_NOT_WIRED)),
    ),
    Entry(
        "- `yakiire doctor` also runs",
        (
            cmd("", "yakiire doctor"),
            of(_MODULES, "install", "telemetry", "gateway", "papercut", "scan"),
        ),
    ),
)

TOKENS: Final[Mapping[str, tuple[Entry, ...]]] = MappingProxyType(
    {"README.md": README_TOKENS, "SECURITY.md": SECURITY_TOKENS, "CHANGELOG.md": CHANGELOG_TOKENS}
)

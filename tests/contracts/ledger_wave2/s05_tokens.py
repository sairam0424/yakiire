"""Token rows of lane s05 (the telemetry pipeline): the `Entry` of each NEW paragraph.

`loader.wave2_tokens` hands these rows to `test_docs_ledger.py`. The row of a paragraph that
already has an `Entry` in the older ledger files is edited there, not here.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from tests.contracts.test_docs_ledger_checks import cmd, code, of, opt
from tests.contracts.test_docs_ledger_support import Entry
from yakiire.telemetry import cli_dash_serve, cli_serve
from yakiire.telemetry.inv_write import RETENTION_DAYS
from yakiire.telemetry.measures import MIN_GROUP
from yakiire.telemetry.receiver_guard import BIND_ADDRESS

_PIPELINE: Final = ("ingest", "rollup", "measures", "leaders", "doctor", "prune", "otel-env")
_RECEIVER_AT: Final = f"{BIND_ADDRESS}:{cli_serve.DEFAULT_PORT}"
_DASHBOARD_AT: Final = f"{BIND_ADDRESS}:{cli_dash_serve.DEFAULT_PORT}"


def _kept(kind: str, shown: str) -> Entry:
    """A row of the retention table: its number is the one of `RETENTION_DAYS[kind]`."""
    return Entry(shown, (of((str(RETENTION_DAYS[kind]),), str(RETENTION_DAYS[kind])),))


CHANGELOG_TOKENS: Final[tuple[Entry, ...]] = (
    Entry("- The hook also treats `EVAL", (code("EVAL_YAKIIRE=1"),)),
    Entry(
        "- The telemetry pipeline und",
        (
            cmd("", "yakiire telemetry"),
            cmd("telemetry", *_PIPELINE, "token create", "serve"),
        ),
    ),
    Entry(
        "- The `yakiire dash` group:",
        (cmd("", "yakiire dash", "yakiire dash build", "yakiire dash serve"),),
    ),
    Entry("- `telemetry serve` and `das", (cmd("", "telemetry serve", "dash serve"),)),
)

README_TOKENS: Final[tuple[Entry, ...]] = (
    Entry("| `yakiire dash` | A local d", (cmd("", "yakiire dash"),)),
    Entry("- The hook also treats `EVAL", (code("EVAL_YAKIIRE=1", "YAKIIRE_EVAL=1"),)),
    Entry(
        "The pipeline is experimental",
        (
            cmd("", "yakiire telemetry", "yakiire dash", "telemetry serve", "dash serve"),
            cmd("telemetry", *_PIPELINE, "token", "serve"),
            cmd("dash", "build", "serve"),
            of((_RECEIVER_AT,), "127.0.0.1:4318"),
            of((_DASHBOARD_AT,), "127.0.0.1:8767"),
            opt("telemetry serve", "--port"),
        ),
    ),
    Entry(
        "`enable` and `disable` are t",
        (
            cmd("telemetry", "enable", "disable", "serve", "otel-env"),
            cmd("", "telemetry serve --spool-dir", "telemetry serve", "telemetry ingest"),
            code("DO_NOT_TRACK=1"),
        ),
    ),
    Entry(
        "The dashboard and the read A",
        (
            cmd("telemetry", "serve --api", "measures", "leaders"),
            cmd("", "telemetry prune"),
            of((str(MIN_GROUP),), "3"),
            of((f"<{MIN_GROUP}",), "<3"),
        ),
    ),
    _kept("tool", "| tool events | `14` days |"),
    _kept("event", "| other events | `90` days |"),
    Entry(
        "| API requests | `90` days,",
        (
            of((str(RETENTION_DAYS["api"]),), "90"),
            of((str(RETENTION_DAYS["built"]),), "3"),
        ),
    ),
    _kept("batch", "| batches | `90` days, when"),
    _kept("invocation", "| skill invocations | `400`"),
)

SECURITY_TOKENS: Final[tuple[Entry, ...]] = (
    Entry(
        "- **The telemetry and dash s",
        (
            cmd("", "telemetry serve", "dash serve"),
            cmd("telemetry", "serve"),
            opt("telemetry serve", "--no-token", "--api"),
            code("Origin"),
        ),
    ),
    Entry(
        "- **What `disable` does not",
        (
            cmd("telemetry", "disable", "prune", "enable", "serve"),
            cmd("", "telemetry serve", "telemetry ingest"),
        ),
    ),
)

TOKENS: Final[Mapping[str, tuple[Entry, ...]]] = MappingProxyType(
    {
        "CHANGELOG.md": CHANGELOG_TOKENS,
        "README.md": README_TOKENS,
        "SECURITY.md": SECURITY_TOKENS,
    }
)

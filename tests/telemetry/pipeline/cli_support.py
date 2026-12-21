"""Helpers of the pipeline CLI tests (S05 M3, unit U8): run the unregistered app, build homes.

`run` drives `yakiire.telemetry.cli_pipeline.pipeline_app` directly, with stdout and stderr kept
apart. `home_with_identity` builds a state folder through the shipped `telemetry init` and writes
the identity the test names; `t5_home` is the T5 database plus a pseudonym key. `forbid_sockets`
makes any connect or name lookup raise, so a command that reached for the network fails loudly.
Every CLI test module calls `support.isolate` and `forbid_sockets` from its own autouse fixture
(no conftest exists anywhere).
"""

from __future__ import annotations

import json
import socket
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, NoReturn

import pytest
from typer.testing import CliRunner, Result

from tests.telemetry.pipeline import support, t5_support
from yakiire.telemetry.cli_pipeline import pipeline_app

NETWORK_FORBIDDEN: Final[str] = "network is forbidden in the pipeline CLI tests"
IDENTITY_PATH_PARTS: Final[tuple[str, str]] = ("telemetry", "identity.json")

runner = CliRunner()

# A help or usage text read by a test must not depend on the machine: CI forces colour, and Rich
# then splits an option such as --format between escape codes. Unset the variables that force it.
PLAIN_HELP_ENV: Final[dict[str, str | None]] = {
    "COLUMNS": "200",
    "NO_COLOR": "1",
    "TERM": "dumb",
    "CI": None,
    "GITHUB_ACTIONS": None,
    "FORCE_COLOR": None,
    "PY_COLORS": None,
    "TERMINAL_WIDTH": None,
}


def run(*args: str, env: Mapping[str, str | None] | None = None) -> Result:
    """Invoke `pipeline_app` with `args`; `result.stdout` and `result.stderr` are separate.

    The terminal is plain by default (`PLAIN_HELP_ENV`); `env` is merged over it.
    """
    return runner.invoke(pipeline_app, list(args), env={**PLAIN_HELP_ENV, **(env or {})})


def identity_path(home: Path) -> Path:
    return home.joinpath(*IDENTITY_PATH_PARTS)


def home_with_identity(root: Path, user_ref: str, team: str | None = None, **extra: Any) -> Path:
    """A state folder made by `telemetry init`, enabled for `user_ref` (and `team` when given).

    `extra` fields are written into `identity.json` as they are (for example a stray `endpoint`).
    """
    home = support.make_home(root)
    support.set_user(home, user_ref)
    path = identity_path(home)
    identity = json.loads(path.read_text())
    fields: dict[str, Any] = {**identity, **extra}
    if team is not None:
        fields["team"] = team
    path.write_text(json.dumps(fields))
    return home


def t5_home(root: Path) -> Path:
    """A state folder with the T5 database and a pseudonym key."""
    return t5_support.make_t5_home(root)


def _forbid(*_args: Any, **_kwargs: Any) -> NoReturn:
    raise AssertionError(NETWORK_FORBIDDEN)


def forbid_sockets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make `socket.socket.connect` and `socket.getaddrinfo` raise `AssertionError`."""
    monkeypatch.setattr(socket.socket, "connect", _forbid)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid)


def tree(root: Path) -> list[str]:
    """Every path under `root`, relative and sorted: a listing to compare before and after."""
    return sorted(str(path.relative_to(root)) for path in root.rglob("*"))

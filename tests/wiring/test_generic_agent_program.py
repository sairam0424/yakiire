"""The install engine builds the adapters `sync` builds: a program named `agent` that is not
`cursor-agent` is not run, and claude is given the folder of published plugins. Every program here
is a fake that writes down its calls."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import ExitStack
from functools import partial
from pathlib import Path
from typing import Final, cast

import pytest

from tests.wiring.support import World, build_world
from yakiire.install.adapters.base import DirectoryApplier
from yakiire.install.adapters.cursor import CursorAdapter
from yakiire.install.cli_ask import gate_choice
from yakiire.install.cli_deps import EngineParts
from yakiire.install.detect import NOT_FOUND
from yakiire.install.native_source import marketplace_folder
from yakiire.wiring.context import roots_for
from yakiire.wiring.engine import engine_for

CURSOR_VERSION: Final = "2026.01.01-abc123"


def _program(path: Path, calls: Path) -> Path:
    """A fake at `path` that logs its name and arguments and prints a Cursor version."""
    path.write_text(
        f'#!/bin/sh\necho "${{0##*/}} $*" >> "{calls}"\necho "{CURSOR_VERSION}"\n',
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


@pytest.fixture
def world(tmp_path: Path) -> World:
    return build_world(tmp_path)


def _calls(world: World) -> Path:
    return world.base / "agent-calls.txt"


@pytest.fixture
def parts(world: World) -> Iterator[EngineParts]:
    _program(world.claude.with_name("agent"), _calls(world))
    build = partial(engine_for, world.ambient, warn=lambda _: None)
    roots = roots_for(world.ambient, world.temp_home, world.work)
    with ExitStack() as resources:
        choice = gate_choice(yes=True, no_scan=False, prompt=None)
        yield build(roots, choice, resources=resources)


def test_the_engine_does_not_run_another_program_named_agent(
    world: World, parts: EngineParts
) -> None:
    assert parts.install_deps.hosts["cursor"] == NOT_FOUND
    assert not _calls(world).exists()


def test_the_engine_uses_the_adapters_of_sync(world: World, parts: EngineParts) -> None:
    unused = cast("DirectoryApplier", object())  # building the adapters applies nothing
    built = parts.install_deps.adapters_for(unused)
    claude = vars(built["claude-code"])
    published = world.temp_home / ".yakiire" / "native" / "claude"

    assert isinstance(built["cursor"], CursorAdapter)
    assert claude["_current"]("acme") == marketplace_folder(published, "acme")

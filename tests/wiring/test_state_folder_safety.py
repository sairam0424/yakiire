"""`sync` and `install` over a state folder that is open to others or is a link: a usage error
before anything in it is read, made or changed."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner, Result

from tests.install.support.sync_fakes import FakeRemote
from tests.wiring.support import World, build_world
from yakiire.wiring.apps import wired_apps
from yakiire.wiring.sync import sync_app_for

LOCAL: Final = (
    "version: 1\nmarketplace: {name: acme, url: 'https://example.com/acme.git', max_tier: domain}\n"
)
UNPARSABLE: Final = "version: [\n"
OPEN_MODE: Final = 0o777
USAGE: Final = 2
SHA: Final = "1" * 40


def _snapshot(folder: Path) -> tuple[int, tuple[str, ...]]:
    """The mode of `folder` (a link followed) and every path under it."""
    names = sorted(str(path.relative_to(folder)) for path in folder.rglob("*"))
    return stat.S_IMODE(folder.stat().st_mode), tuple(names)


@dataclass(frozen=True)
class Unsafe:
    state: Path
    reason: str


def _make_unsafe(state: Path, kind: str, local: str) -> Unsafe:
    """`state` as a world-writable folder, or as a link to a private one, holding `local.yaml`."""
    if kind == "open":
        state.mkdir(mode=0o700)
        (state / "local.yaml").write_text(local, encoding="utf-8")
        state.chmod(OPEN_MODE)
        return Unsafe(state, "home_mode_open")
    target = state.with_name("elsewhere")
    target.mkdir(mode=0o700)
    (target / "local.yaml").write_text(local, encoding="utf-8")
    state.symlink_to(target)
    return Unsafe(state, "home_is_symlink")


def _refused_twice(world: World, unsafe: Unsafe, runs: Iterator[Result]) -> None:
    """Both lazy `runs` are usage errors that leave the folder as it was."""
    before = _snapshot(unsafe.state)
    linked = unsafe.state.is_symlink()
    for result in runs:
        assert result.exit_code == USAGE, result.output
        assert unsafe.reason in result.output, result.output
        assert _snapshot(unsafe.state) == before
        assert unsafe.state.is_symlink() is linked
    assert not world.record.exists()  # the fake `claude` was never started


@pytest.mark.parametrize("local", [LOCAL, UNPARSABLE], ids=["local-yaml", "unparsable"])
@pytest.mark.parametrize("kind", ["open", "linked"])
def test_sync_refuses_an_unsafe_state_folder_before_it_reads_or_fetches(
    tmp_path: Path, kind: str, local: str
) -> None:
    world = build_world(tmp_path)
    unsafe = _make_unsafe(Path(world.ambient.environ["YAKIIRE_HOME"]), kind, local)
    remote = FakeRemote({"release": SHA}, {})
    app = sync_app_for(world.ambient, transport=remote)

    _refused_twice(world, unsafe, (CliRunner().invoke(app, []) for _ in range(2)))

    assert remote.calls == []


@pytest.mark.parametrize("local", [LOCAL, UNPARSABLE], ids=["local-yaml", "unparsable"])
@pytest.mark.parametrize("kind", ["open", "linked"])
def test_install_refuses_an_unsafe_state_folder_before_it_reads_it(
    tmp_path: Path, kind: str, local: str
) -> None:
    world = build_world(tmp_path)
    unsafe = _make_unsafe(world.temp_home / ".yakiire", kind, local)
    args = ["skill:greet", "--agent", "claude-code", "--yes", "--home", str(world.temp_home)]

    with ExitStack() as resources:
        app = wired_apps(world.ambient, resources=resources).install
        _refused_twice(world, unsafe, (CliRunner().invoke(app, args) for _ in range(2)))


def test_sync_makes_a_missing_state_folder_private(tmp_path: Path) -> None:
    world = build_world(tmp_path)
    state = Path(world.ambient.environ["YAKIIRE_HOME"])
    previous = os.umask(0o022)
    try:
        result = CliRunner().invoke(sync_app_for(world.ambient), [])
    finally:
        os.umask(previous)

    assert result.exit_code == 0, result.output
    assert "no marketplaces recorded" in result.output
    assert stat.S_IMODE(state.lstat().st_mode) == 0o700

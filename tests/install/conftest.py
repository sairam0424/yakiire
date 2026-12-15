"""Every installer test runs in a temp world; the write audit fails the session at teardown."""

from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld, apply_world, build_world, verify_world


@pytest.fixture(autouse=True)
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TempWorld:
    """Build the temp world, apply it, and assert the process sees nothing else."""
    built = build_world(tmp_path)
    apply_world(monkeypatch, built)
    verify_world(built)
    return built


@pytest.fixture(scope="session", autouse=True)
def write_audit(tmp_path_factory: pytest.TempPathFactory) -> Iterator[WriteAudit]:
    """The sink FsJail reports to; any write outside the base temp dir fails the session."""
    sink = WriteAudit(root=tmp_path_factory.getbasetemp().resolve())
    yield sink
    outside = sink.outside()
    assert not outside, f"writes outside the temp tree: {[str(path) for path in outside]}"

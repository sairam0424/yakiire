"""The two fixtures of the temp-root harness, bound by every installer test module.

`conftest.py` is a judge file (`tests/contracts/guards_b.JUDGE_FILE_NAMES`) and the guards refuse
one that is added, so the fixtures are not collected from a folder file. Each
`tests/install/test_*.py` binds them with the three lines below, and `test_harness_isolation`
fails a module that does not:

    world = fixtures.world
    write_audit = fixtures.write_audit
    pytestmark = pytest.mark.usefixtures("world", "write_audit")
"""

from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.install.skillstore import home_canary as canary
from tests.install.skillstore.ambient_guard import guard_ambient
from tests.install.support.audit import WriteAudit
from tests.install.support.env import TempWorld, apply_world, build_world, verify_world


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TempWorld:
    """Build the temp world, apply it, and assert the process sees nothing else."""
    built = build_world(tmp_path)
    apply_world(monkeypatch, built)
    verify_world(built)
    guard_ambient(monkeypatch)
    return built


@pytest.fixture(scope="session")
def write_audit(tmp_path_factory: pytest.TempPathFactory) -> Iterator[WriteAudit]:
    """The sink FsJail reports to; any write outside the base temp dir fails the session."""
    real_home = Path.home()  # session fixtures run before the function-scoped world patches HOME
    before = canary.snapshot(real_home)
    sink = WriteAudit(root=tmp_path_factory.getbasetemp().resolve())
    yield sink
    outside = sink.outside()
    assert not outside, f"writes outside the temp tree: {[str(path) for path in outside]}"
    canary.assert_unchanged(before, canary.snapshot(real_home))

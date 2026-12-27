"""`apply_locks.py` is held to the destructive-verb rule of the apply path.

The module was moved out of `apply.py`, which `test_apply_destructive_static.py` scans, so the move
took this code out of that scan. This scans it with the same scanner.
"""

import pytest

from tests.install.support import fixtures
from tests.install.test_apply_destructive_static import INSTALL_ROOT, destructive_verbs

world = fixtures.world
pytestmark = pytest.mark.usefixtures("world")


def test_apply_locks_calls_no_destructive_verb_outside_the_jail_and_the_store() -> None:
    source = (INSTALL_ROOT / "apply_locks.py").read_text(encoding="utf-8")
    assert destructive_verbs(source) == [], "apply_locks.py must go through FsJail or skillstore"

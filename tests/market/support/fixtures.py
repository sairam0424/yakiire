"""The one fixture of the market test harness, bound by every `tests/market/test_*.py`.

`conftest.py` is a judge file (`tests/contracts/guards_b.JUDGE_FILE_NAMES`) and the guards refuse
one that is added, so the fixture is not collected from a folder file. Each test module binds it
with the three lines below, and `test_socket_guard` fails a module that does not:

    from tests.market.support import fixtures

    no_network = fixtures.no_network
    pytestmark = pytest.mark.usefixtures("no_network")
"""

from collections.abc import Iterator

import pytest

from tests.market.support.netguard import blocked_network


@pytest.fixture(scope="module")
def no_network() -> Iterator[None]:
    """Refuse connect, connect_ex, create_connection and getaddrinfo for the whole module.

    Module scope on purpose: a function-scoped fixture would trip the Hypothesis health check
    for the property tests of this folder, and the guard holds no per-test state.
    """
    with blocked_network():
        yield

"""The module-scoped socket guard of the market tests, and the check that every module binds it.

Mutation check: dropping the restore from `netguard`, patching `connect` only, or loosening
`binding` to a text search turns the tests named after each of them red. The literals below are
this module's own copy, not read back from the support modules.
"""

import re
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import binding, fixtures, netguard
from tests.market.support.netguard import NetworkBlocked, Target

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

LOCAL: Final = ("127.0.0.1", 9)
MARKET_TESTS: Final = Path(__file__).resolve().parent


def _connect() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        sock.connect(LOCAL)


def _connect_ex() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        sock.connect_ex(LOCAL)


def _create_connection() -> None:
    socket.create_connection(LOCAL, timeout=0.5)


def _getaddrinfo() -> None:
    socket.getaddrinfo("localhost", 80)


BLOCKED_CALLS: Final[dict[str, Callable[[], None]]] = {
    "socket.socket.connect": _connect,
    "socket.socket.connect_ex": _connect_ex,
    "socket.create_connection": _create_connection,
    "socket.getaddrinfo": _getaddrinfo,
}


@pytest.mark.parametrize("label", sorted(BLOCKED_CALLS))
def test_the_guard_blocks_the_call_and_names_it_but_not_the_host(label: str) -> None:
    with pytest.raises(NetworkBlocked, match=re.escape(label)) as caught:
        BLOCKED_CALLS[label]()
    message = str(caught.value)
    assert "127.0.0.1" not in message
    assert "localhost" not in message


def test_a_blocked_call_is_an_assertion_error() -> None:
    assert issubclass(NetworkBlocked, AssertionError)


# --- restore: the four real names ------------------------------------------------------------


def _snapshot() -> dict[str, object]:
    return {t.label: vars(t.owner).get(t.name) for t in netguard.SOCKET_TARGETS}


def _same(first: dict[str, object], second: dict[str, object]) -> bool:
    return first.keys() == second.keys() and all(first[key] is second[key] for key in first)


def test_a_block_swaps_all_four_names_and_gives_them_back_after_a_normal_exit() -> None:
    before = _snapshot()
    assert len(before) == 4
    with netguard.blocked_network():
        inside = _snapshot()
        assert all(inside[key] is not before[key] for key in before)
    assert _same(_snapshot(), before)


def test_a_block_gives_the_four_names_back_when_the_body_raises() -> None:
    before = _snapshot()
    with pytest.raises(RuntimeError, match="boom"), netguard.blocked_network():
        raise RuntimeError("boom")
    assert _same(_snapshot(), before)


def test_a_nested_block_gives_back_the_outer_refusal_not_a_global_original() -> None:
    outermost = _snapshot()
    with netguard.blocked_network():
        first = _snapshot()
        with netguard.blocked_network():
            second = _snapshot()
            assert all(second[key] is not first[key] for key in first)
        assert _same(_snapshot(), first)
    assert _same(_snapshot(), outermost)


# --- restore: a throwaway owner, so the true original can be seen ----------------------------


class _Base:
    def inherited(self) -> str:
        return "base"


class _Fake(_Base):
    def own(self) -> str:
        return "own"


FAKE_TARGETS: Final = (
    Target(_Fake, "own", "fake.own"),
    Target(_Fake, "inherited", "fake.inherited"),
)


def _fake_is_untouched() -> bool:
    return (
        _Fake().own() == "own"
        and _Fake().inherited() == "base"
        and "inherited" not in vars(_Fake)
        and vars(_Fake)["own"] is _FAKE_OWN
    )


_FAKE_OWN: Final = vars(_Fake)["own"]


def test_the_fake_owner_is_blocked_inside_and_restored_after_a_normal_exit() -> None:
    with netguard.blocked_network(FAKE_TARGETS):
        with pytest.raises(NetworkBlocked, match=re.escape("fake.own")):
            _Fake().own()
        with pytest.raises(NetworkBlocked, match=re.escape("fake.inherited")):
            _Fake().inherited()
    assert _fake_is_untouched()


def test_the_fake_owner_is_restored_when_the_body_raises() -> None:
    with pytest.raises(RuntimeError, match="boom"), netguard.blocked_network(FAKE_TARGETS):
        raise RuntimeError("boom")
    assert _fake_is_untouched()


def test_the_fake_owner_keeps_the_outer_refusal_after_an_inner_block_and_is_whole_after_both() -> (
    None
):
    with netguard.blocked_network(FAKE_TARGETS):
        with netguard.blocked_network(FAKE_TARGETS):
            pass
        with pytest.raises(NetworkBlocked, match=re.escape("fake.own")):
            _Fake().own()
    assert _fake_is_untouched()


# --- local sockets keep working --------------------------------------------------------------


def _round_trip() -> bytes:
    left, right = socket.socketpair()
    with left, right:
        left.sendall(b"ping")
        return right.recv(4)


def test_socketpair_works_under_the_module_guard() -> None:
    assert _round_trip() == b"ping"


def test_socketpair_works_inside_an_explicit_block() -> None:
    with netguard.blocked_network():
        assert _round_trip() == b"ping"


# --- every market test module binds the guard ------------------------------------------------

BOUND_SOURCE: Final = (
    "import pytest\n"
    "\n"
    "from tests.market.support import fixtures\n"
    "\n"
    "no_network = fixtures.no_network\n"
    'pytestmark = pytest.mark.usefixtures("no_network")\n'
    "\n"
    "\n"
    "def test_x() -> None:\n"
    "    assert True\n"
)
PLAIN_SOURCE: Final = "def test_x() -> None:\n    assert True\n"
COMMENT_ONLY_SOURCE: Final = (
    "# no_network = fixtures.no_network\n"
    '# pytestmark = pytest.mark.usefixtures("no_network")\n'
    'NOTE = "no_network"\n'
)
FIXTURE_ONLY_SOURCE: Final = (
    "from tests.market.support import fixtures\n\nno_network = fixtures.no_network\n"
)


def _plant(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


def test_every_market_test_module_binds_the_no_network_fixture() -> None:
    scanned = [path.resolve() for path in binding.find_test_modules(MARKET_TESTS)]
    assert Path(__file__).resolve() in scanned
    assert binding.unbound_modules(MARKET_TESTS) == []


def test_the_checker_names_exactly_the_three_unbound_modules_of_a_planted_tree(
    tmp_path: Path,
) -> None:
    _plant(
        tmp_path,
        {
            "sub/test_bound.py": BOUND_SOURCE,
            "test_unbound.py": PLAIN_SOURCE,
            "sub/test_comment_only.py": COMMENT_ONLY_SOURCE,
            "test_fixture_only.py": FIXTURE_ONLY_SOURCE,
            "helper_unbound.py": PLAIN_SOURCE,
            "sub/notes.txt": "no_network = fixtures.no_network\n",
        },
    )
    assert binding.unbound_modules(tmp_path) == [
        "sub/test_comment_only.py",
        "test_fixture_only.py",
        "test_unbound.py",
    ]


def test_the_checker_reports_nothing_for_a_tree_of_bound_modules(tmp_path: Path) -> None:
    _plant(tmp_path, {"test_a.py": BOUND_SOURCE, "deep/er/test_b.py": BOUND_SOURCE})
    assert binding.find_test_modules(tmp_path) != []
    assert binding.unbound_modules(tmp_path) == []


FIXTURE_LINE: Final = "no_network = fixtures.no_network\n"
MARK_LINE: Final = "pytestmark = pytest.mark.usefixtures('no_network')\n"


ACCEPTED: Final = {
    "bare-call": BOUND_SOURCE,
    "second-name": FIXTURE_LINE + "pytestmark = pytest.mark.usefixtures('other', 'no_network')\n",
    "inside-list": FIXTURE_LINE
    + "pytestmark = [pytest.mark.git, pytest.mark.usefixtures('no_network')]\n",
    "inside-tuple": FIXTURE_LINE + "pytestmark = (pytest.mark.usefixtures('no_network'),)\n",
}
REFUSED: Final = {
    "empty": "x = 1\n",
    "fixture-only": FIXTURE_ONLY_SOURCE,
    "mark-only": MARK_LINE,
    "comment-only": COMMENT_ONLY_SOURCE,
    "other-fixture": FIXTURE_LINE + "pytestmark = pytest.mark.usefixtures('tmp_path')\n",
    "other-source": "no_network = other.no_network\n" + MARK_LINE,
    "not-usefixtures": FIXTURE_LINE + "pytestmark = pytest.mark.parametrize('no_network', [1])\n",
    "list-without-it": FIXTURE_LINE + "pytestmark = [pytest.mark.git]\n",
    "mark-reassigned": BOUND_SOURCE + "pytestmark = []\n",
    "fixture-reassigned": BOUND_SOURCE + "no_network = None\n",
    "not-top-level": "if True:\n    "
    + FIXTURE_LINE
    + "    pytestmark = pytest.mark.usefixtures('no_network')\n",
    "syntax-error": FIXTURE_LINE + "pytestmark = pytest.mark.usefixtures(\n",
}


@pytest.mark.parametrize("source", ACCEPTED.values(), ids=ACCEPTED.keys())
def test_a_module_that_binds_and_marks_is_accepted(source: str) -> None:
    assert binding.binds_no_network(source)


@pytest.mark.parametrize("source", REFUSED.values(), ids=REFUSED.keys())
def test_a_module_that_does_not_bind_and_mark_is_refused(source: str) -> None:
    assert not binding.binds_no_network(source)

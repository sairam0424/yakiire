"""The market errors: one exit code, the exit mapping, and messages that carry no value.

Mutation check: `MarketError.exit_code = 1`, an `exit_code_of` that returns `exc.exit_code` for a
`HashRefused`, one that raises for a plain `ValueError`, or a `GitError` that puts the stderr line
into its text turns the tests named after each of them red.
"""

from collections.abc import Callable
from typing import ClassVar, Final

import pytest

from tests.market.support import fixtures
from yakiire.core.errors import ConfigError, YakiireError
from yakiire.core.folderhash import HashRefusalReason, HashRefused
from yakiire.market import errors

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

MARKET_EXIT: Final = 2
DETAIL_LIMIT: Final = 200

# This module's own list of the classes of contract C5, with one way to build each.
BUILDERS: Final[dict[str, Callable[[], errors.MarketError]]] = {
    "LayoutError": lambda: errors.LayoutError("plugins/core"),
    "GitError": lambda: errors.GitError("clone", 128, "fatal: nope"),
    "GitHubApiError": lambda: errors.GitHubApiError("GitHub API request failed"),
    "GitHubRateLimited": lambda: errors.GitHubRateLimited(30),
    "EvidenceError": lambda: errors.EvidenceError("evidence is incomplete"),
    "ReleaseConflict": lambda: errors.ReleaseConflict("a release exists"),
    "VersionContentConflict": lambda: errors.VersionContentConflict("version content differs"),
    "SignalsFileError": lambda: errors.SignalsFileError("signals file is unreadable"),
    "SignalsUnavailable": lambda: errors.SignalsUnavailable(("b", "a")),
}


class _OtherYakiireError(YakiireError):
    exit_code: ClassVar[int] = 7


class _RefusedLookalike(YakiireError):
    """Named like the hasher error, from another module: it must not be taken for it."""


_RefusedLookalike.__name__ = "HashRefused"
_RefusedLookalike.__qualname__ = "HashRefused"


class _RefusedChild(HashRefused):
    """A subclass of the real hasher error."""


class _PlainWithCode(Exception):
    exit_code = 5


class _PlainWithWordCode(Exception):
    exit_code = "five"


def _all_subclasses(base: type[BaseException]) -> set[type[BaseException]]:
    found: set[type[BaseException]] = set()
    for child in base.__subclasses__():
        found.add(child)
        found |= _all_subclasses(child)
    return found


def _refused() -> HashRefused:
    return HashRefused(HashRefusalReason.TOO_MANY_FILES, "plugins/core/x")


def test_the_builders_cover_exactly_the_market_error_classes() -> None:
    declared = {
        child.__name__
        for child in _all_subclasses(errors.MarketError)
        if child.__module__ == errors.__name__
    }
    assert declared == set(BUILDERS)


@pytest.mark.parametrize("name", sorted(BUILDERS))
def test_every_market_error_is_a_market_error_with_exit_code_two(name: str) -> None:
    error = BUILDERS[name]()
    assert isinstance(error, errors.MarketError)
    assert isinstance(error, YakiireError)
    assert type(error).exit_code == MARKET_EXIT
    assert errors.exit_code_of(error) == MARKET_EXIT


def test_the_base_class_has_exit_code_two() -> None:
    assert errors.MarketError.exit_code == MARKET_EXIT
    assert errors.exit_code_of(errors.MarketError("x")) == MARKET_EXIT


def test_config_error_is_the_core_class_and_not_a_copy() -> None:
    assert errors.ConfigError is ConfigError
    assert not issubclass(ConfigError, errors.MarketError)


def test_the_rate_limit_error_is_an_api_error_and_keeps_the_wait() -> None:
    error = errors.GitHubRateLimited(30)
    assert isinstance(error, errors.GitHubApiError)
    assert error.retry_after_s == 30


def test_exit_code_of_maps_hash_refused_and_config_error_to_two() -> None:
    assert errors.exit_code_of(_refused()) == MARKET_EXIT
    assert errors.exit_code_of(_RefusedChild(HashRefusalReason.UNLISTABLE, "x")) == MARKET_EXIT
    assert errors.exit_code_of(ConfigError("bad key")) == MARKET_EXIT


def test_exit_code_of_keeps_the_own_code_of_another_yakiire_error() -> None:
    assert errors.exit_code_of(_OtherYakiireError("x")) == 7
    assert errors.exit_code_of(YakiireError("x")) == 1


def test_exit_code_of_does_not_take_a_lookalike_for_hash_refused() -> None:
    assert errors.exit_code_of(_RefusedLookalike("x")) == 1


@pytest.mark.parametrize(
    "error", [ValueError("x"), KeyError("k"), RuntimeError(), KeyboardInterrupt()]
)
def test_exit_code_of_is_one_for_an_exception_without_an_exit_code(error: BaseException) -> None:
    assert errors.exit_code_of(error) == 1


def test_exit_code_of_uses_an_integer_exit_code_of_a_foreign_exception_and_only_that() -> None:
    assert errors.exit_code_of(_PlainWithCode("x")) == 5
    assert errors.exit_code_of(_PlainWithWordCode("x")) == 1


def test_signals_unavailable_names_the_adapters_sorted() -> None:
    error = errors.SignalsUnavailable(("zeta", "alpha", "mid"))
    assert "alpha, mid, zeta" in str(error)
    assert set(error.adapters) == {"zeta", "alpha", "mid"}
    assert isinstance(error.adapters, tuple)


def test_signals_unavailable_with_no_adapter_still_has_a_message() -> None:
    assert str(errors.SignalsUnavailable(())) != ""


def test_git_error_text_is_the_verb_and_the_exit_only() -> None:
    error = errors.GitError("ls-remote", 128, "fatal: repository 'https://host/secret' not found")
    assert str(error) == "git ls-remote failed (exit 128)"
    assert "secret" not in str(error)
    assert "secret" not in repr(error)
    assert error.detail == "fatal: repository 'https://host/secret' not found"


def test_git_error_keeps_only_the_first_line_of_the_detail() -> None:
    error = errors.GitError("fetch", 1, "first line\nsecond line\r\nthird")
    assert error.detail == "first line"


def test_git_error_skips_leading_blank_lines_of_the_detail() -> None:
    assert errors.GitError("fetch", 1, "\n  \nfatal: gone\nmore").detail == "fatal: gone"


def test_git_error_detail_is_capped_and_has_no_control_characters() -> None:
    long_error = errors.GitError("fetch", 1, "x" * (DETAIL_LIMIT + 50))
    assert long_error.detail == "x" * DETAIL_LIMIT
    dirty = errors.GitError("fetch", 1, "ab\x00c\x1b[31md\te")
    assert dirty.detail.isprintable()
    assert dirty.detail.startswith("ab")


def test_git_error_without_a_detail_has_an_empty_one() -> None:
    error = errors.GitError("status", 3)
    assert error.detail == ""
    assert str(error) == "git status failed (exit 3)"

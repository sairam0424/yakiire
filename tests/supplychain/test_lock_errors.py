"""Wave 2 / S12-C, unit 1: the thirteen new errors and `describe`, the one way to report any error.

What is pinned:

- the thirteen classes of contract section 2, each with its stable `reason`, exit code 2, a fixed
  summary as the default message, a message that never holds the offending value (only its length)
  and a place that is made printable once;
- the closed table of reasons (`lock_cli_support.REASONS`) is exactly the reasons of the thirteen
  classes, of the seven existing engine errors the commands print, and `unsafe_home`;
- `describe` of `HomeUnsafe` is reason `unsafe_home` with the library reason as the detail (wave 1
  prints the library reason itself; the divergence is deliberate and pinned here); of any other
  typed error it passes the error's own reason and exit code through; of anything that is not a
  `YakiireError` it says `internal error (TypeName)` and not a word of the exception's own text;
- the module imports only the standard library and the error and terminal modules at the top level
  and loads `homecheck` only inside `describe`.
"""

import ast
import re
import sys
import traceback
from pathlib import Path
from typing import ClassVar, Final

import pytest

import yakiire.supplychain.lock_errors as lock_errors
from tests.supplychain.lock_cli_support import REASONS, SRC_PACKAGE
from yakiire.core.errors import YakiireError
from yakiire.supplychain.errors import (
    ApprovalRequiresTerminal,
    LedgerTampered,
    LockCorrupt,
    LockVersionUnsupported,
    PolicyError,
    StoreError,
    SupplychainError,
)
from yakiire.supplychain.homecheck import HOME_REASONS, HomeUnsafe
from yakiire.supplychain.lock_errors import ErrorReport, FeedRejected, describe
from yakiire.supplychain.lockfile import LockBusy
from yakiire.supplychain.revocation import FeedError

# class name -> reason; written here, not derived from the module
NEW_CLASSES: Final = {
    "ApprovalChallengeFailed": "approval_challenge_failed",
    "LockWriteFailed": "lock_write_failed",
    "LedgerWriteFailed": "ledger_write_failed",
    "BadText": "bad_text",
    "BadUsage": "bad_usage",
    "UnknownKey": "unknown_key",
    "HashMismatch": "hash_mismatch",
    "ResolverUnavailable": "resolver_unavailable",
    "RescanUnavailable": "rescan_unavailable",
    "DiffHexUnavailable": "diff_hex_unavailable",
    "PluginUnsupported": "plugin_unsupported",
    "SourcePathUnsupported": "source_path_unsupported",
    "FeedRejected": "feed_rejected",
}
ENGINE_ERRORS: Final = (
    ApprovalRequiresTerminal,
    LockCorrupt,
    LockVersionUnsupported,
    LockBusy,
    LedgerTampered,
    StoreError,
    PolicyError,
)
WHERE: Final = "option --note"
PROBLEM: Final = "holds a control character"
OFFENDING: Final = "secret-SENTINEL-4f2a"
ALLOWED_TOP_LEVEL: Final = frozenset(
    {
        "yakiire.core.errors",
        "yakiire.core.terminal",
        "yakiire.security.errors",
        "yakiire.supplychain.errors",
    }
)


def _cls(name: str) -> type[SupplychainError]:
    cls = getattr(lock_errors, name)
    assert isinstance(cls, type)
    assert issubclass(cls, SupplychainError)
    return cls


def test_the_module_defines_exactly_the_thirteen_classes() -> None:
    defined = {
        name
        for name, value in vars(lock_errors).items()
        if isinstance(value, type)
        and value.__module__ == lock_errors.__name__
        and issubclass(value, SupplychainError)
    }
    assert defined == set(NEW_CLASSES)
    assert set(NEW_CLASSES) <= set(lock_errors.__all__)


@pytest.mark.parametrize(("name", "reason"), list(NEW_CLASSES.items()))
def test_every_class_has_its_reason_exit_code_and_summary(name: str, reason: str) -> None:
    cls = _cls(name)
    assert cls.reason == reason
    assert re.fullmatch(r"[a-z]+(_[a-z]+)*", cls.reason)
    assert cls.exit_code == 2
    assert type(cls.exit_code) is int
    assert cls.summary
    assert str(cls()) == cls.summary


def test_the_reasons_are_distinct_and_do_not_reuse_an_engine_reason() -> None:
    reasons = [_cls(name).reason for name in NEW_CLASSES]
    assert len(set(reasons)) == len(reasons)
    assert not set(reasons) & {engine.reason for engine in ENGINE_ERRORS}


@pytest.mark.parametrize("name", list(NEW_CLASSES))
def test_the_offending_value_is_kept_nowhere(name: str) -> None:
    cls = _cls(name)
    error = cls(WHERE, PROBLEM, offending=OFFENDING)
    text = "".join(traceback.format_exception(type(error), error, error.__traceback__))
    for place in (str(error), repr(error), str(error.args), repr(vars(error)), text):
        assert OFFENDING not in place
    assert f"{len(OFFENDING)} characters" in str(error)
    assert str(error).startswith(f"{WHERE}: {PROBLEM}")


@pytest.mark.parametrize("name", list(NEW_CLASSES))
def test_the_place_is_made_printable_once(name: str) -> None:
    error = _cls(name)("a\x1b[2Jb", "problem")
    assert "\x1b" not in str(error)
    assert str(error).startswith("a\\x1b[2Jb: ")
    assert "\\\\x1b" not in str(error)


def test_the_closed_reason_table_is_these_classes_the_engine_errors_and_unsafe_home() -> None:
    new = {reason for reason in NEW_CLASSES.values()}
    engine = {error.reason for error in ENGINE_ERRORS}
    unsafe = describe(HomeUnsafe("home_missing", "/nowhere")).reason
    assert unsafe == "unsafe_home"
    assert new | engine | {unsafe} == set(REASONS)
    assert len(REASONS) == len(set(REASONS)) == 21


def test_feed_rejected_keeps_a_library_reason_slug_as_its_detail() -> None:
    assert FeedRejected(detail=FeedError.reason).detail == "revocation_feed_invalid"
    assert FeedRejected().detail == ""
    assert FeedRejected(detail="Bad Value\x1b[0m").detail == ""
    assert FeedRejected(detail="x" * 200).detail == ""
    assert FeedRejected(detail="revocation_feed_invalid").detail not in str(FeedRejected())


@pytest.mark.parametrize("home_reason", HOME_REASONS)
def test_a_home_refusal_is_unsafe_home_with_the_library_reason_as_the_detail(
    home_reason: str,
) -> None:
    error = HomeUnsafe(home_reason, "/some/home")
    report = describe(error)
    assert report == ErrorReport(2, "unsafe_home", home_reason, f"{home_reason}: /some/home")
    assert report.reason != error.reason
    assert report.detail == error.reason


def test_a_home_path_is_not_escaped_a_second_time() -> None:
    report = describe(HomeUnsafe("home_mode_open", "/tmp/a\x1b[2Jb"))
    assert "\x1b" not in report.message
    assert report.message == "home_mode_open: /tmp/a\\x1b[2Jb"


@pytest.mark.parametrize(
    "error",
    [
        ApprovalRequiresTerminal(),
        LockCorrupt("skills.lock", "line 3 is not valid"),
        LockVersionUnsupported(),
        LockBusy(),
        LedgerTampered(),
        StoreError("store", "cannot be opened"),
        PolicyError("policy", "unknown key"),
        FeedError("feed", "bad entry"),
        *[_cls(name)("where", "problem") for name in NEW_CLASSES],
    ],
    ids=lambda error: type(error).__name__,
)
def test_a_typed_error_passes_its_own_reason_and_exit_code_through(
    error: SupplychainError,
) -> None:
    report = describe(error)
    assert report.reason == error.reason
    assert report.exit_code == error.exit_code == 2
    assert report.message == str(error)
    assert report.detail is None


def test_a_feed_rejection_carries_the_library_reason_as_the_detail() -> None:
    report = describe(FeedRejected("feed", "bad entry", detail="revocation_feed_invalid"))
    assert (report.reason, report.detail) == ("feed_rejected", "revocation_feed_invalid")


def test_another_yakiire_error_keeps_its_exit_code_and_gets_the_generic_reason() -> None:
    class Odd(YakiireError):
        exit_code: ClassVar[int] = 7

    report = describe(Odd("bad\x1b[0m value"))
    assert report == ErrorReport(7, "error", None, "bad\\x1b[0m value")


def test_a_reason_that_is_not_a_slug_is_not_printed() -> None:
    class Hostile(YakiireError):
        exit_code: ClassVar[int] = 2
        reason: ClassVar[str] = "Bad\x1b[2J reason"

    assert describe(Hostile("x")).reason == "error"


@pytest.mark.parametrize(
    "error",
    [
        ValueError(f"line {OFFENDING}"),
        KeyError(OFFENDING),
        OSError(2, OFFENDING, "/private/path/" + OFFENDING),
        TypeError(OFFENDING),
    ],
    ids=lambda error: type(error).__name__,
)
def test_a_defect_is_an_internal_error_with_no_text_of_its_own(error: Exception) -> None:
    report = describe(error)
    assert report.exit_code == 2
    assert report.reason == "internal_error"
    assert report.detail is None
    assert report.message == f"internal error ({type(error).__name__})"
    assert OFFENDING not in repr(report)


def test_the_module_imports_only_the_error_and_terminal_modules_at_the_top() -> None:
    tree = ast.parse((SRC_PACKAGE / "lock_errors.py").read_text(encoding="utf-8"))
    top: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            top.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            top.add(node.module or "")
    assert {name for name in top if name.split(".")[0] not in sys.stdlib_module_names} == (
        ALLOWED_TOP_LEVEL
    )
    nested = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module not in top
    }
    assert nested == {"yakiire.supplychain.homecheck"}


def test_the_module_file_is_where_the_support_module_looks(tmp_path: Path) -> None:
    assert (SRC_PACKAGE / "lock_errors.py").is_file()
    assert Path(lock_errors.__file__ or "").resolve() == (SRC_PACKAGE / "lock_errors.py").resolve()

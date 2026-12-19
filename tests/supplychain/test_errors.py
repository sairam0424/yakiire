"""S12 step 2: the typed errors of the supply-chain package (S12 4.4, D-S12-28).

What is pinned for every error: it is a `SecurityError` and a `YakiireError`; it carries the stable
`reason` string and the exit code the spec gives (2, the universal usage or configuration error,
for every error, `ApprovalRequiresTerminal` included: S12 5.8 says the approve commands exit 2 with
reason `approval_requires_terminal`; the exit 3 `security_refusal` is the unanswered `ask` of the
gate, not an error class); its message is the place
(a field path, a line number) and a short problem, and never the offending content: a value handed
as `offending` is withheld (only its length shows) and appears nowhere in `str`, `repr`, `args`,
the attributes or a formatted traceback; terminal escape sequences in the place are made printable.

`VerifierUnavailable` belongs to wave 3 and is not here.

The module under test is imported inside the test bodies, so that each test fails on its own while
the module is absent.
"""

import importlib
import re
import traceback
from typing import Any, Final

import pytest

# name -> (reason, exit code)
ERRORS: Final = {
    "PolicyError": ("policy_invalid", 2),
    "LockCorrupt": ("lock_corrupt", 2),
    "LockVersionUnsupported": ("lock_version_unsupported", 2),
    "LedgerTampered": ("ledger_tampered", 2),
    "ApprovalRequiresTerminal": ("approval_requires_terminal", 2),
    "StoreError": ("store_error", 2),
}
NAMES: Final = tuple(ERRORS)
WHERE: Final = "policy forbidden_indicators[1]"
PROBLEM: Final = "unknown indicator kind"
OFFENDING: Final = "line-content-SENTINEL-9c1d"


def _error_class(name: str) -> Any:
    return getattr(importlib.import_module("yakiire.supplychain.errors"), name)


def test_the_module_holds_exactly_the_six_errors_and_their_base() -> None:
    errors = importlib.import_module("yakiire.supplychain.errors")
    assert sorted(errors.__all__) == sorted([*NAMES, "SupplychainError"])


@pytest.mark.parametrize("name", NAMES)
def test_every_error_is_a_security_error_and_a_yakiire_error(name: str) -> None:
    from yakiire.core.errors import YakiireError
    from yakiire.security.errors import SecurityError

    cls = _error_class(name)
    assert issubclass(cls, SecurityError)
    assert issubclass(cls, YakiireError)


@pytest.mark.parametrize("name", NAMES)
def test_every_error_carries_the_reason_and_the_exit_code_of_the_spec(name: str) -> None:
    reason, exit_code = ERRORS[name]
    cls = _error_class(name)
    assert cls.reason == reason
    assert re.fullmatch(r"[a-z]+(_[a-z]+)*", cls.reason)
    assert cls.exit_code == exit_code
    assert type(cls.exit_code) is int


def test_the_reasons_are_distinct() -> None:
    assert len({_error_class(name).reason for name in NAMES}) == len(NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_an_error_is_raised_and_caught_as_the_security_error_base(name: str) -> None:
    from yakiire.security.errors import SecurityError

    cls = _error_class(name)
    with pytest.raises(SecurityError) as caught:
        raise cls(WHERE, PROBLEM)
    assert type(caught.value) is cls


@pytest.mark.parametrize("name", NAMES)
def test_the_message_is_the_place_and_the_problem(name: str) -> None:
    cls = _error_class(name)
    assert str(cls(WHERE, PROBLEM)) == f"{WHERE}: {PROBLEM}"
    assert str(cls("", PROBLEM)) == PROBLEM


@pytest.mark.parametrize("name", NAMES)
def test_without_arguments_the_message_is_the_default_sentence(name: str) -> None:
    text = str(_error_class(name)())
    assert text != ""
    assert "\n" not in text
    assert not text.startswith(":")


def test_the_terminal_error_says_what_it_needs() -> None:
    assert "terminal" in str(_error_class("ApprovalRequiresTerminal")())


@pytest.mark.parametrize("name", NAMES)
def test_the_offending_content_is_withheld_everywhere(name: str) -> None:
    err = _error_class(name)(WHERE, PROBLEM, offending=OFFENDING)
    text = str(err)
    assert text.startswith(f"{WHERE}: {PROBLEM}")
    assert "withheld" in text
    assert str(len(OFFENDING)) in text
    assert OFFENDING not in text
    assert OFFENDING not in repr(err)
    assert OFFENDING not in "".join(traceback.format_exception(err))
    held = [*err.args, *vars(err).values()]
    assert all(OFFENDING not in repr(value) for value in held)


@pytest.mark.parametrize("name", NAMES)
def test_a_terminal_escape_in_the_place_is_made_printable(name: str) -> None:
    text = str(_error_class(name)("policy \x1b[31mred\x1b[0m key", PROBLEM))
    assert "\x1b" not in text
    assert PROBLEM in text

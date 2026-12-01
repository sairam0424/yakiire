"""The scanner's typed errors: all are YakiireErrors, exit 2, and carry only printable names."""

import pytest

from yakiire.core.errors import YakiireError
from yakiire.security.errors import ScanInputError, ScanInternalError, SecurityError


@pytest.mark.parametrize("error_type", [SecurityError, ScanInputError, ScanInternalError])
def test_every_security_error_is_a_yakiire_error_with_the_usage_exit_code(
    error_type: type[SecurityError],
) -> None:
    assert issubclass(error_type, YakiireError)
    assert issubclass(error_type, SecurityError)
    assert error_type.exit_code == 2


def test_the_input_error_is_not_the_internal_error() -> None:
    assert not issubclass(ScanInputError, ScanInternalError)
    assert not issubclass(ScanInternalError, ScanInputError)


def test_an_input_error_carries_its_message() -> None:
    assert str(ScanInputError("not a directory: skills/x")) == "not a directory: skills/x"


def test_an_internal_error_names_the_rule_and_the_file_and_keeps_the_cause() -> None:
    try:
        try:
            raise ValueError("boom")
        except ValueError as cause:
            raise ScanInternalError("SCAN-NET-001", "scripts/a.sh", "ValueError") from cause
    except ScanInternalError as error:
        assert error.rule_id == "SCAN-NET-001"
        assert error.file == "scripts/a.sh"
        assert str(error) == "internal error in SCAN-NET-001 on scripts/a.sh: ValueError"
        assert isinstance(error.__cause__, ValueError)
    else:
        pytest.fail("the error was not raised")


def test_the_detail_is_optional() -> None:
    assert (
        str(ScanInternalError("SCAN-NET-001", "a.sh")) == "internal error in SCAN-NET-001 on a.sh"
    )


def test_a_file_name_with_control_codes_is_escaped_in_the_message() -> None:
    hostile = "evil\x1b[2J\nname\u202e.sh"
    for error in (ScanInternalError("SCAN-NET-001", hostile), ScanInputError(hostile)):
        shown = str(error)
        assert "\x1b" not in shown and "\n" not in shown and "\u202e" not in shown
        assert "\\x1b" in shown and "\\n" in shown and "\\u202e" in shown

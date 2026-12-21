"""The error family of the installer: one base class, five exit classes, one pinned table."""

import ast
import inspect
import signal
from collections.abc import Iterator
from typing import Final, cast

import pytest

import yakiire.cli as cli
from tests.install.support import fixtures
from yakiire.core.errors import YakiireError
from yakiire.install import errors as errors_module
from yakiire.install import exitmap
from yakiire.install.errors import (
    STATUS_CLASSES,
    InstallDriftError,
    InstallError,
    InstallFailure,
    InstallPartialFailure,
    InstallPolicyRefusal,
    InstallUsageError,
    install_error,
)

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

# Independent pins: spec 4.4 lists these 29 codes; plan S03 step 1 and OD-W2-36/37 add two; S10
# adds seven gateway codes. A code added to or dropped from the table turns a test red.
PINNED: Final[dict[str, int]] = {
    "E_CONFIG_PARSE": 2,
    "E_CONFIG_UNKNOWN_KEY": 2,
    "E_CONFIG_REMOVAL_KEY": 2,
    "E_CONFIG_FORBIDDEN_KEY": 2,
    "E_VERSION_CONFLICT": 2,
    "E_UNKNOWN_PLUGIN": 2,
    "E_UNKNOWN_SKILL": 2,
    "E_APPROVAL_MISMATCH": 2,
    "E_UNKNOWN_PERSONA": 2,
    "E_UNKNOWN_GROUP": 2,
    "E_AMBIGUOUS_REF": 2,
    "E_NAME_COLLISION": 1,
    "E_SKILL_INVALID": 1,
    "E_SYMLINK_IN_SKILL": 1,
    "E_SKILL_TOO_LARGE": 1,
    "E_MCP_IN_PLUGIN": 3,
    "E_PATH_ESCAPE": 1,
    "E_TARGET_NOT_MANAGED": 1,
    "E_LOCAL_MODIFICATION": 1,
    "E_REQUIRED_BY_LAYER": 3,
    "E_URL_SCHEME": 2,
    "E_UNENFORCED_CONTROL": 3,
    "E_AGENT_CMD_FAILED": 1,
    "E_MARKETPLACE_INVALID": 2,
    "E_FROZEN_MISMATCH": 5,
    "E_SECURITY_GATE": 3,
    "E_GATEWAY_NOT_CONFIGURED": 2,
    "E_GATEWAY_DENIED": 3,
    "E_GATEWAY_TRANSPORT": 4,
    "E_CROSS_DEVICE": 1,
    "E_MODE_UNSUPPORTED": 2,
    "E_GATEWAY_BAD_ARGS": 2,
    "E_GATEWAY_TOO_LARGE": 1,
    "E_GATEWAY_RATE_LIMITED": 3,
    "E_GATEWAY_UPSTREAM": 4,
    "E_GATEWAY_TIMEOUT": 4,
    "E_GATEWAY_UNSUPPORTED": 4,
    "E_GATEWAY_INTERNAL": 4,
}
CLASS_OF_STATUS: Final[dict[int, type[InstallError]]] = {
    1: InstallFailure,
    2: InstallUsageError,
    3: InstallPolicyRefusal,
    4: InstallPartialFailure,
    5: InstallDriftError,
}


@pytest.fixture
def keep_sigpipe() -> Iterator[None]:
    """`cli.main()` resets SIGPIPE; put the handler back so the test run is unchanged."""
    saved = signal.getsignal(signal.SIGPIPE)
    yield
    signal.signal(signal.SIGPIPE, saved)


def test_the_table_holds_exactly_the_pinned_codes() -> None:
    assert dict(exitmap.EXIT_BY_CODE) == PINNED


@pytest.mark.parametrize(("code", "status"), sorted(PINNED.items()))
def test_every_code_has_its_pinned_status_and_class(code: str, status: int) -> None:
    error = install_error(code, "something went wrong", {"path": "x"})
    assert exitmap.exit_status(code) == status
    assert type(error) is CLASS_OF_STATUS[status]
    assert error.exit_code == status
    assert error.code == code


@pytest.mark.parametrize("status", [1, 2, 3, 4, 5])
def test_each_exit_class_is_an_install_error_and_a_yakiire_error(status: int) -> None:
    cls = STATUS_CLASSES[status]
    assert cls is CLASS_OF_STATUS[status]
    assert issubclass(cls, InstallError)
    assert issubclass(cls, YakiireError)
    assert cls.exit_code == status


def test_the_five_classes_are_the_only_statuses() -> None:
    assert exitmap.EXIT_STATUSES == (1, 2, 3, 4, 5)
    assert set(STATUS_CLASSES) == {1, 2, 3, 4, 5}
    assert set(PINNED.values()) == {1, 2, 3, 4, 5}


def test_the_message_carries_the_code_and_the_details_are_a_read_only_copy() -> None:
    source = {"file": "skills.lock"}
    error = install_error("E_FROZEN_MISMATCH", "the lock differs", source)
    source["file"] = "changed"
    assert str(error) == "E_FROZEN_MISMATCH: the lock differs"
    assert error.message == "the lock differs"
    assert error.details["file"] == "skills.lock"
    with pytest.raises(TypeError):
        cast(dict[str, object], error.details)["file"] = "other"


def test_details_default_to_empty() -> None:
    assert dict(install_error("E_UNKNOWN_SKILL", "no such skill").details) == {}


def test_an_unknown_code_is_a_bug_of_the_caller() -> None:
    with pytest.raises(ValueError, match="E_NOT_A_CODE"):
        install_error("E_NOT_A_CODE", "x")
    with pytest.raises(ValueError, match="E_NOT_A_CODE"):
        exitmap.exit_status("E_NOT_A_CODE")


def test_a_class_built_by_hand_refuses_a_code_of_another_status() -> None:
    with pytest.raises(ValueError, match="install_error"):
        InstallDriftError("E_UNKNOWN_SKILL", "x")
    with pytest.raises(ValueError, match="install_error"):
        InstallError("E_FROZEN_MISMATCH", "x")
    assert InstallError("E_LOCAL_MODIFICATION", "x").exit_code == 1


def test_spec_codes_are_a_subset_and_the_rest_are_labelled_proposals() -> None:
    assert set(PINNED) >= exitmap.SPEC_CODES
    assert set(PINNED) - exitmap.SPEC_CODES == exitmap.PROPOSED_CODES
    assert {"E_LOCAL_MODIFICATION", "E_CROSS_DEVICE", "E_MCP_IN_PLUGIN"} <= exitmap.PROPOSED_CODES


def test_the_warning_codes_are_the_five_of_the_spec_and_two_proposed() -> None:
    assert exitmap.WARNING_CODES == (
        "W_IGNORED_FIELD",
        "W_COMPONENT_NOT_INSTALLED",
        "W_UNSCANNED",
        "W_DEP_RANGE_UNCHECKED",
        "W_MCP_SURFACE",
        "W_REGISTRY_VERSION",
        "W_GIT_UNSAFE_REPO",
    )


def test_core_exitcodes_is_not_reused() -> None:
    for module in (errors_module, exitmap):
        tree = ast.parse(inspect.getsource(module))
        imported = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
        imported += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
        assert [name for name in imported if "exitcodes" in name] == []
        assert "ExitCode" not in {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}


@pytest.mark.usefixtures("keep_sigpipe")
@pytest.mark.parametrize("status", [1, 2, 3, 4, 5])
def test_main_exits_with_the_class_status_and_prints_one_error_line(
    status: int, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code = next(code for code, wanted in sorted(PINNED.items()) if wanted == status)

    def boom() -> None:
        raise install_error(code, "the reason")

    monkeypatch.setattr(cli, "app", boom)
    with pytest.raises(SystemExit) as raised:
        cli.main()
    captured = capsys.readouterr()
    assert raised.value.code == status
    assert captured.err == f"error: {code}: the reason\n"
    assert "Traceback" not in captured.err
    assert captured.out == ""

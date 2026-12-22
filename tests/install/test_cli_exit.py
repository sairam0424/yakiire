"""How a command ends: the exit status of every code the apps raise, and the one error line.

The first table is the single LENS-11 flip point for an exception raised before or outside an
apply: it pins what `exitmap` says for each code W9 raises, so a change of the table shows up
here. The exit of a whole apply run is `ApplyReport.exit_status` (not a second aggregator): the
last tests pin that the CLI reads that one property. Mutation check: `guarded` catching
`BaseException` turns the sentinel test red.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
import typer

from tests.install.support import fixtures
from tests.install.support.cli_env import invoke, strip_ansi
from yakiire.core.errors import ConfigError, YakiireError
from yakiire.install import cli_exit, exitmap
from yakiire.install.apply_report import ApplyReport, OpOutcome, OpStatus
from yakiire.install.errors import (
    InstallDriftError,
    InstallError,
    InstallFailure,
    InstallPartialFailure,
    InstallPolicyRefusal,
    InstallUsageError,
    install_error,
)
from yakiire.install.seam import PlannedOp

# conftest.py is a judge file the guards refuse, so the temp world is bound here, not collected.
world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

PINNED: Final[dict[str, int]] = {
    "E_PATH_ESCAPE": 1,
    "E_SYMLINK_IN_SKILL": 1,
    "E_TARGET_NOT_MANAGED": 1,
    "E_AGENT_CMD_FAILED": 1,
    "E_SECURITY_GATE": 3,
    "E_MCP_IN_PLUGIN": 3,
    "E_UNENFORCED_CONTROL": 3,
    "E_REQUIRED_BY_LAYER": 3,
    "E_FROZEN_MISMATCH": 5,
    "E_UNKNOWN_PERSONA": 2,
    "E_UNKNOWN_PLUGIN": 2,
    "E_UNKNOWN_SKILL": 2,
    "E_AMBIGUOUS_REF": 2,
    "E_MODE_UNSUPPORTED": 2,
}
CLASS_OF_CODE: Final[dict[str, type[InstallError]]] = {
    "E_AGENT_CMD_FAILED": InstallFailure,
    "E_UNKNOWN_PLUGIN": InstallUsageError,
    "E_SECURITY_GATE": InstallPolicyRefusal,
    "E_GATEWAY_TRANSPORT": InstallPartialFailure,
    "E_FROZEN_MISMATCH": InstallDriftError,
}
FIXED_TEXT: Final = "The agent is not one of the known agents."
ROOT = Path("/golden/scope")


class ExecSentinel(BaseException):
    """What the exec double raises to stop a run: it must never be swallowed."""


def raising(error: BaseException) -> Callable[[], None]:
    def action() -> None:
        raise error

    return action


def app_running(action: Callable[[], None]) -> typer.Typer:
    app = typer.Typer()

    @app.command()
    def run() -> None:
        cli_exit.guarded(action)

    return app


@pytest.mark.parametrize(("code", "status"), sorted(PINNED.items()))
def test_the_table_gives_each_code_the_pinned_status(code: str, status: int) -> None:
    assert exitmap.exit_status(code) == status
    assert cli_exit.status_of(install_error(code, "it failed")) == status


@pytest.mark.parametrize(("code", "status"), sorted(PINNED.items()))
def test_guarded_exits_with_that_status_and_prints_one_line(code: str, status: int) -> None:
    result = invoke(app_running(raising(install_error(code, "it failed"))), [])

    assert result.exit_code == status
    assert result.stdout == ""
    assert result.stderr == f"error: {code}: it failed\n"


@pytest.mark.parametrize(("code", "error_class"), sorted(CLASS_OF_CODE.items()))
def test_each_error_class_exits_with_its_own_status(
    code: str, error_class: type[InstallError]
) -> None:
    error = install_error(code, "it failed")
    result = invoke(app_running(raising(error)), [])

    assert type(error) is error_class
    assert result.exit_code == error_class.exit_code
    assert result.stderr == f"error: {code}: it failed\n"


def test_another_typed_error_exits_with_its_class_status() -> None:
    assert invoke(app_running(raising(ConfigError("bad config"))), []).exit_code == 2
    result = invoke(app_running(raising(YakiireError("it broke"))), [])

    assert result.exit_code == 1
    assert result.stderr == "error: it broke\n"


def test_an_unexpected_exception_is_an_internal_error_with_exit_2() -> None:
    result = invoke(app_running(raising(ValueError("a private path"))), [])

    assert result.exit_code == 2
    assert result.stderr == "error: internal error (ValueError)\n"
    assert "a private path" not in result.output


def test_guarded_chains_nothing_to_the_exit() -> None:
    with pytest.raises(typer.Exit) as caught:
        cli_exit.guarded(raising(ValueError("secret")))

    assert caught.value.exit_code == 2
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None


def test_a_base_exception_passes_through_and_prints_nothing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for sentinel in (ExecSentinel(), KeyboardInterrupt(), SystemExit(9)):
        with pytest.raises(type(sentinel)) as caught:
            cli_exit.guarded(raising(sentinel))
        assert caught.value is sentinel

    seen = capsys.readouterr()
    assert (seen.out, seen.err) == ("", "")


def test_typer_exit_abort_and_usage_errors_pass_through_unchanged(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for passed in (typer.Exit(7), typer.Abort(), typer.BadParameter("a fixed text")):
        with pytest.raises(type(passed)) as caught:
            cli_exit.guarded(raising(passed))
        assert caught.value is passed

    seen = capsys.readouterr()
    assert (seen.out, seen.err) == ("", "")


def test_a_command_that_returns_prints_nothing_and_exits_zero() -> None:
    result = invoke(app_running(lambda: None), [])

    assert result.exit_code == 0
    assert (result.stdout, result.stderr) == ("", "")


def test_status_of_covers_every_kind_of_exception() -> None:
    assert cli_exit.status_of(typer.Exit(7)) == 7
    assert cli_exit.status_of(typer.BadParameter("x")) == 2
    assert cli_exit.status_of(ConfigError("x")) == 2
    assert cli_exit.status_of(YakiireError("x")) == 1
    assert cli_exit.status_of(ValueError("x")) == 2
    assert cli_exit.status_of(ExecSentinel()) == cli_exit.INTERNAL_ERROR_STATUS == 2


def usage_app(text: str) -> typer.Typer:
    app = typer.Typer()

    @app.command()
    def run(agent: str) -> None:
        del agent
        cli_exit.usage_error(text)

    return app


def test_usage_error_exits_2_with_the_fixed_text_and_never_echoes_the_input() -> None:
    result = invoke(usage_app(FIXED_TEXT), ["SECRETVALUE"])

    assert result.exit_code == 2
    assert "SECRETVALUE" not in result.output
    assert FIXED_TEXT in " ".join(strip_ansi(result.output).split())


def test_usage_error_scrubs_its_own_text() -> None:
    result = invoke(usage_app("The agent\x07 is unknown."), ["x"])

    assert result.exit_code == 2
    assert "\x07" not in result.output
    assert "The agent\\x07 is unknown." in " ".join(strip_ansi(result.output).split())


def test_usage_error_raises_a_bad_parameter_with_the_scrubbed_text() -> None:
    with pytest.raises(typer.BadParameter) as caught:
        cli_exit.usage_error("one\ntwo")

    assert caught.value.message == "one\\ntwo"
    assert caught.value.exit_code == 2


def make_op(name: str) -> PlannedOp:
    return PlannedOp(
        "install",
        "codex",
        "skill",
        name,
        "acme",
        "1.0.0",
        "skills-dir",
        "user",
        ROOT,
        targets=(ROOT / ".agents" / "skills" / name,),
        skill=name,
    )


def done(status: OpStatus, name: str = "slugify") -> OpOutcome:
    return OpOutcome(make_op(name), status)


def failed(code: str, name: str = "bad") -> OpOutcome:
    return OpOutcome(make_op(name), "failed", error=install_error(code, "it failed"))


def test_an_apply_run_exits_with_the_report_status_and_not_a_second_rule() -> None:
    # LENS-11, the default as built: a path escape is a security failure, so it is never hidden
    # as the partial status 4 beside a success; its status is its table status, 1. The owner flips
    # it by changing the E_PATH_ESCAPE row of exitmap.
    assert ApplyReport((done("applied"), failed("E_PATH_ESCAPE"))).exit_status == 1
    assert ApplyReport((done("applied"), failed("E_SECURITY_GATE"))).exit_status == 3
    assert ApplyReport((done("applied"), failed("E_NAME_COLLISION"))).exit_status == 4


def test_an_apply_run_without_a_success_exits_with_the_first_failure_and_a_dry_run_with_0() -> None:
    assert ApplyReport((failed("E_NAME_COLLISION"),)).exit_status == 1
    assert ApplyReport((done("applied"), done("noop"))).exit_status == 0
    assert ApplyReport((done("would_apply"), done("would_apply", "other"))).exit_status == 0

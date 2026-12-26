"""The market commands against what a pull request or a foreign repository can put in their way.

Pinned after the review of the command package: nothing a command prints is read as a command by a
CI runner; a report or an index never goes where a link of the checkout points; and a command
refuses with a message, never a traceback. `sync --path` has its own test file.

Mutation check: print with `typer.echo` again, or judge a report path as text only, and the
named tests turn red.
"""

import ast
import json
import os
import shutil
import threading
import warnings
from pathlib import Path
from typing import Any, Final

import pytest
from typer.testing import CliRunner, Result

from tests.market import oracles
from tests.market.support import fixtures, injections, prworld
from tests.market.support.prworld import PrWorld
from tests.support.paths import SRC
from yakiire.market import ci as engine
from yakiire.market.report import CiReport
from yakiire.marketcli import common
from yakiire.marketcli.app import market_app

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NEVER: Final = ("--claude-validate", "never")
PASS_SIGNALS: Final = oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json"
# longer than a file name may be: asking about it is an error for every user, root included
TOO_LONG: Final = "n" * 300
CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))


def _market(*args: str) -> Result:
    return CliRunner().invoke(market_app, list(args))


def _checkout(world: PrWorld, monkeypatch: pytest.MonkeyPatch) -> Path:
    git_dir = world.root / ".git"
    shutil.copytree(world.repo.git_dir, git_dir)
    (git_dir / "HEAD").write_text("ref: refs/heads/head\n", encoding="ascii")
    monkeypatch.setenv("HOME", world.repo.env["HOME"])
    return world.root


# --- nothing printed is a command of a CI runner ------------------------------------------------


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("a ##[add-mask]secret", "a # #[add-mask]secret"),
        ("##vso[task.setvariable variable=x]y", "# #vso[task.setvariable variable=x]y"),
        ("##VSO[x]", "# #VSO[x]"),
        ("###[x]", "## #[x]"),
        ("::add-path::/tmp", "| ::add-path::/tmp"),
        ("  ::set-output name=a::b", "|   ::set-output name=a::b"),
        ("one\r::stop-commands::x", "one\r| ::stop-commands::x"),
        ("one\n::error::y", "one\n| ::error::y"),
        ("a #\x1b[0m#[error]one", "a #?[0m#[error]one"),
        ("\x1b[0m::error::y", "?[0m::error::y"),
        ("#\u200b#[x]", "#?#[x]"),
        ("\u00ad::error::y", "?::error::y"),
        ("plugins/\udcff", "plugins/?"),
    ],
)
def test_no_line_of_a_printed_text_is_a_runner_command(text: str, shown: str) -> None:
    assert common.inert(text) == shown


def test_plain_text_is_printed_as_it_is() -> None:
    text = "## heading\nerror MK-001 plugins/x: a #[1] b :: c\n\tindented café — ✓\n"
    assert common.inert(text) == text


def test_what_leaves_the_process_holds_no_command_after_the_escapes_are_taken_out(
    capsys: pytest.CaptureFixture[str],
) -> None:
    common.echo("a #\x1b[0m#[error]one\n\x1b[2K::error::two")

    out = capsys.readouterr().out

    assert "##[" not in out
    assert not any(line.lstrip().startswith("::") for line in out.splitlines())


@pytest.mark.parametrize("ascii_only", [True, False])
def test_a_json_document_keeps_its_value_and_loses_the_marks(ascii_only: bool) -> None:
    value = {
        "path": "plugins/##[add-mask]/##vso[x]",
        "back": "\\##[y]",
        "hidden": "#\u00ad#[z] \x7f \u200b \U000e0041",
    }
    shown = common.inert_json(json.dumps(value, ensure_ascii=ascii_only))
    assert "##" not in shown
    assert not common.HIDDEN.search(shown)
    assert json.loads(shown) == value


PRINTERS: Final = {"typer.echo", "typer.secho", "click.echo", "print"}
STREAMS: Final = {"sys.stdout", "sys.stderr"}


def _prints(source: str) -> list[int]:
    """The lines of `source` that call a printer or name a standard stream."""
    found: list[int] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call) and ast.unparse(node.func) in PRINTERS:
            found.append(node.lineno)
        if isinstance(node, ast.Attribute) and ast.unparse(node) in STREAMS:
            found.append(node.lineno)
    return found


def test_the_print_scan_sees_a_printer_and_not_the_word() -> None:
    assert _prints("import typer\ntyper.echo('a')\nprint(1)\n") == [2, 3]
    assert _prints("import sys\nsys.stdout.write('a')\n") == [2]
    assert _prints('"""the ruleset print command"""\ncommand("print")(ruleset_print)\n') == []


def test_every_print_of_the_package_goes_through_the_shared_helpers() -> None:
    package = SRC / "yakiire" / "marketcli"
    offenders = {
        path.name: lines
        for path in sorted(package.glob("*.py"))
        if path.name != "common.py" and (lines := _prints(path.read_text(encoding="utf-8")))
    }
    assert offenders == {}


@pytest.mark.parametrize(
    "options",
    [(), ("--report", "-"), ("--summary-md", "-")],
    ids=["text", "json", "markdown"],
)
def test_ci_prints_no_runner_command_from_a_file_name_of_the_checkout(
    options: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    plugin = next((root / "plugins").glob("*/*/*/.claude-plugin")).parent
    (plugin / "##[add-mask]x").symlink_to("nowhere")

    result = _market("ci", "--root", str(root), *NEVER, *options)

    assert result.exit_code == 1, result.output
    assert "add-mask" in result.stdout
    assert "##[" not in result.stdout + result.stderr


# --- reports and indexes stay where they were named ---------------------------------------------


def _linked_dist(tmp_path: Path, root: Path) -> None:
    (tmp_path / "a" / "b" / "c").mkdir(parents=True)
    (root / "dist").symlink_to(tmp_path / "a" / "b" / "c")


@pytest.mark.parametrize("option", ["--report", "--summary-md"])
def test_a_report_path_that_climbs_back_through_a_link_is_read_as_written(
    option: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    _linked_dist(tmp_path, root)
    monkeypatch.chdir(root)

    result = _market("ci", *NEVER, option, "dist/../../escape.txt")

    assert result.exit_code == 0, result.output
    assert not (tmp_path / "a" / "escape.txt").exists()
    assert (root.parent / "escape.txt").is_file()


def test_an_index_path_that_climbs_back_through_a_link_is_read_as_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    _linked_dist(tmp_path, root)
    monkeypatch.chdir(root)

    result = _market("index", "--out", "dist/../../escape")

    assert result.exit_code == 0, result.output
    assert not (tmp_path / "a" / "escape").exists()
    assert (root.parent / "escape").is_dir()


def test_an_index_check_reads_the_folder_that_the_write_filled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    _linked_dist(tmp_path, root)
    monkeypatch.chdir(root)
    assert _market("index", "--out", "dist/../../escape").exit_code == 0

    result = _market("index", "--out", "dist/../../escape", "--check")

    assert result.exit_code == 0, result.output


def test_an_index_check_reads_through_no_linked_dist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    elsewhere = tmp_path / "elsewhere"
    assert _market("index", "--root", str(root), "--out", str(elsewhere)).exit_code == 0
    (root / "dist").symlink_to(elsewhere)

    result = _market("index", "--root", str(root), "--check")

    assert result.exit_code == 1, result.output
    assert result.stderr.startswith("error: ")


@pytest.mark.parametrize("option", ["--report", "--summary-md"])
def test_a_report_in_the_checkout_replaces_the_name_and_not_the_file_behind_it(
    option: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    other = tmp_path / "other.txt"
    other.write_text("keep\n", encoding="utf-8")
    os.link(other, root / "report.txt")
    monkeypatch.chdir(root)

    result = _market("ci", *NEVER, option, "report.txt")

    assert result.exit_code == 0, result.output
    assert other.read_text(encoding="utf-8") == "keep\n"
    assert (root / "report.txt").read_text(encoding="utf-8") != "keep\n"


@pytest.mark.parametrize("option", ["--report", "--summary-md"])
def test_a_report_outside_the_checkout_is_not_written_through_a_link(
    option: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    target = tmp_path / "target.txt"
    target.write_text("keep\n", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)

    result = _market("ci", "--root", str(root), *NEVER, option, str(link))

    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")
    assert target.read_text(encoding="utf-8") == "keep\n"


# --- a refusal and never a traceback -------------------------------------------------------------


@pytest.mark.parametrize("command", ["gates", "graduate"])
def test_a_number_too_large_in_a_signals_file_is_a_refusal(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    monkeypatch.setenv("GIT_AUTHOR_NAME", "A Person")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "person@example.test")
    signals = json.loads(PASS_SIGNALS.read_bytes())
    signals["weekly_quality"] = [
        {"week_start": "2026-12-14", "composite": 10**400, "provisional": False}
    ]
    path = tmp_path / "signals.json"
    path.write_text(json.dumps(signals), encoding="utf-8")
    args = (command, "data-analyst", "--to", "core", "--signals-file", str(path))

    result = _market(*args, "--root", str(root))

    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")
    assert "cannot be processed" in result.stderr


@pytest.mark.parametrize("command", ["status", "score"])
def test_a_state_folder_that_cannot_be_searched_is_a_refusal(command: str, tmp_path: Path) -> None:
    extra = () if command == "status" else ("--signals-file", str(PASS_SIGNALS))

    result = _market(command, "--home", str(tmp_path / TOO_LONG / "state"), *extra)

    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")


def _plugin_json(root: Path) -> Path:
    return next((root / "plugins").glob("**/.claude-plugin/plugin.json"))


def _refused(result: Result) -> None:
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.exit_code == 2, result.output
    assert result.stderr.startswith("error: ")


def test_a_lone_surrogate_in_a_manifest_is_a_refusal_of_the_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    path = _plugin_json(root)
    manifest = json.loads(path.read_bytes())
    manifest["description"] = "half a pair \ud800"
    path.write_text(json.dumps(manifest), encoding="ascii")

    _refused(_market("index", "--root", str(root)))
    assert not (root / "dist").exists()


def test_a_number_too_large_in_the_configuration_is_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    config = root / "yakiire.market.yaml"
    text = config.read_text(encoding="utf-8")
    huge = "freshness_half_life_days: 1" + "0" * 400
    assert "freshness_half_life_days: 90" in text
    config.write_text(text.replace("freshness_half_life_days: 90", huge), encoding="utf-8")
    args = ("gates", "data-analyst", "--to", "core", "--signals-file", str(PASS_SIGNALS))

    _refused(_market(*args, "--root", str(root)))


def test_a_path_of_the_checkout_that_cannot_be_searched_is_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)

    result = _market("ci", "--root", str(root), *NEVER, "--report", str(root / TOO_LONG / "r"))

    _refused(result)


@pytest.mark.parametrize("command", [("ci",), ("retire", "data-analyst", "--reason", "r")], ids=str)
def test_a_root_that_cannot_be_searched_is_a_refusal(
    command: tuple[str, ...], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_AUTHOR_NAME", "A Person")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "person@example.test")

    _refused(_market(*command, "--root", str(tmp_path / TOO_LONG)))


def test_a_state_folder_of_a_user_who_does_not_exist_is_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("YAKIIRE_HOME", "~no-such-user-yakiire/state")

    _refused(_market("status"))


@pytest.mark.parametrize("inner", [".yakiire", ".claude-plugin"])
def test_an_index_check_reads_through_no_linked_folder_of_dist(
    inner: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    assert _market("index", "--root", str(root)).exit_code == 0
    elsewhere = tmp_path / "elsewhere"
    (root / "dist" / inner).rename(elsewhere)
    (root / "dist" / inner).symlink_to(elsewhere)

    result = _market("index", "--root", str(root), "--check")

    assert result.exit_code == 1, result.output
    assert result.stderr.startswith("error: ")


def test_two_documents_are_not_both_sent_to_standard_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)

    result = _market("ci", "--root", str(root), *NEVER, "--report", "-", "--summary-md", "-")

    _refused(result)
    assert result.stdout == ""


def test_a_warning_of_a_check_thread_is_not_shown_when_another_thread_restores_the_filters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`warnings.catch_warnings` is not safe across threads and the YAML readers use it."""
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    real = engine.run_ci

    def interleaved(*args: Any, **kwargs: Any) -> CiReport:
        first_in, second_in, first_out = (threading.Event() for _ in range(3))

        def first() -> None:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                first_in.set()
                second_in.wait(5)
            first_out.set()

        def second() -> None:
            first_in.wait(5)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                second_in.set()
                first_out.wait(5)
                warnings.warn("a quoted line: ##[error]leaked", stacklevel=1)

        threads = [threading.Thread(target=first), threading.Thread(target=second)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        return real(*args, **kwargs)

    monkeypatch.setattr(engine, "run_ci", interleaved)
    with warnings.catch_warnings(record=True) as shown:
        warnings.simplefilter("always")
        result = _market("ci", "--root", str(root), *NEVER)

    assert result.exit_code == 0, result.output
    assert [str(item.message) for item in shown if "##[" in str(item.message)] == []


def test_a_demotion_area_that_is_not_kebab_case_is_refused_before_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_AUTHOR_NAME", "A Person")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "person@example.test")
    args = ("data-analyst", "--to", "domain", "--area", "Not Kebab", "--auto")

    result = _market("demote", *args, "--signals-file", str(PASS_SIGNALS), "--root", str(tmp_path))

    _refused(result)
    assert "kebab-case" in result.stderr

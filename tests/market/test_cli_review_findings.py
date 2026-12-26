"""The market commands against what a pull request or a foreign repository can put in their way.

Pinned after the review of the command package: nothing a command prints is read as a command by a
CI runner; a report or an index never goes where a link of the checkout points; and `sync --path`
starts no git in a repository whose configuration can start a program when an object is read.

Mutation check: print with `typer.echo` again, judge a report path as text only, or drop the
configuration check, and the named tests turn red.
"""

import ast
import json
import shutil
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner, Result

from tests.market.support import fixtures, injections, prworld
from tests.market.support.prworld import PrWorld
from tests.support.paths import SRC
from yakiire.marketcli import common
from yakiire.marketcli.app import market_app

no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NEVER: Final = ("--claude-validate", "never")
ZWSP: Final = chr(0x200B)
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
    "text",
    [
        "a ##[add-mask]secret",
        "##vso[task.setvariable variable=x]y",
        "::add-path::/tmp",
        "  ::set-output name=a::b",
        "one\r::stop-commands::x",
        "one\n::error::y",
    ],
)
def test_no_line_of_a_printed_text_is_a_runner_command(text: str) -> None:
    shown = common.inert(text)
    assert "##[" not in shown and "##vso[" not in shown
    assert not any(line.lstrip().startswith("::") for line in shown.splitlines())
    assert shown.replace(ZWSP, "") == text


def test_plain_text_is_printed_as_it_is() -> None:
    text = "## heading\nerror MK-001 plugins/x: a #[1] b :: c\n"
    assert common.inert(text) == text


def test_a_json_document_keeps_its_value_and_loses_the_marks() -> None:
    value = {"path": "plugins/##[add-mask]/##vso[x]", "back": "\\##[y]"}
    shown = common.inert_json(json.dumps(value))
    assert "##" not in shown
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


# --- sync --path and the configuration of the repository ----------------------------------------


HOSTILE: Final = {
    "partial-clone": "[extensions]\n\tpartialClone = origin\n",
    "promisor-remote": '[remote "origin"]\n\tPromisor = true\n',
    "include": "[include]\n\tpath = other\n",
    "include-if": '[ includeIf "gitdir:/x/" ]\n\tpath = other\n',
    "on-the-section-line": "[extensions] partialclone = origin\n",
}


def _refused(tmp_path: Path, folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_git(root: Path) -> None:
        raise AssertionError("git was opened")

    monkeypatch.setattr("yakiire.marketcli.ports.open_git", no_git)
    home = tmp_path / "home"

    result = _market("sync", "--path", str(folder), "--home", str(home))

    assert result.exit_code == 2, result.output
    assert "can start a program" in result.stderr
    assert not home.exists()


@pytest.mark.parametrize("config", HOSTILE.values(), ids=HOSTILE.keys())
@pytest.mark.parametrize("name", [".git/config", ".git/config.worktree", "config"])
def test_sync_refuses_a_repository_whose_configuration_can_start_a_program(
    name: str, config: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "repo"
    target = folder / name
    target.parent.mkdir(parents=True)
    target.write_text(config, encoding="utf-8")
    _refused(tmp_path, folder, monkeypatch)


def test_sync_reads_the_shared_configuration_of_a_linked_worktree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    common_dir = tmp_path / "main" / ".git"
    worktree = common_dir / "worktrees" / "w"
    worktree.mkdir(parents=True)
    (worktree / "commondir").write_text("../..\n", encoding="utf-8")
    (common_dir / "config").write_text(HOSTILE["partial-clone"], encoding="utf-8")
    folder = tmp_path / "checkout"
    folder.mkdir()
    (folder / ".git").write_text(f"gitdir: {worktree}\n", encoding="utf-8")
    _refused(tmp_path, folder, monkeypatch)

"""The documents say about `market` what the code does.

Every sentence the market wave added is listed here, so dropping or rewording one fails. None of
them holds a backtick, a digit or a number word, so `test_docs_ledger.py` needs only the row of
the command table. The limits that rest on one line of code are checked against that code, and
the ones about a run (the release check step, the claude validator) by running it.
"""

import ast
import inspect
import json
import shutil
from collections.abc import Callable, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

import pytest
from typer.testing import CliRunner

from tests.contracts.test_docs_ledger_support import NUMBER, NUMBER_WORD
from tests.market.support import fixtures, injections, prworld
from tests.market.support.fakegh import FakeGitHub
from tests.market.support.prworld import PrWorld
from tests.support.paths import SRC
from yakiire import cli
from yakiire.core.lint import claude_validate
from yakiire.market import ci as engine
from yakiire.market.report import CiReport
from yakiire.market.workflows import RELEASE_CHECK_ARGUMENTS
from yakiire.marketcli import cmd_ci, cmd_release
from yakiire.marketcli.app import MARKET_HELP, market_app

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
)
ROW_START: Final = "| `yakiire market` |"
ROOT_HELP_SENTENCE: Final = (
    "The market command is the exception: it writes to a marketplace repository, and its release "
    "and sync steps can run git against a remote you name."
)
NO_GH_SENTENCE: Final = "The market command line does not start gh yet."
ORIGIN_SENTENCE: Final = (
    "The release commands use the remote called origin unless you name another."
)
ADDED: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "README.md": (
            "The market command is also an exception to what is said above about commands that "
            "only read: it writes in the marketplace repository you point it at, and its sync and "
            "score steps write to the database in the state folder (see under the table).",
            "The market command is also an exception to what is said here about sending: it starts "
            "git, and its release and remote sync steps talk to a remote you name.",
            "Its sync step stores releases in the database of your state folder, and its score "
            "step stores weekly scores there.",
            "The market command works on a marketplace repository: it writes files and git "
            "objects there when you ask, and its release and remote sync steps run git, which "
            "talks to the remote you name.",
            "Its ci step also starts claude to validate the plugins, unless you pass "
            "--claude-validate never.",
            ORIGIN_SENTENCE,
        ),
        "SECURITY.md": (
            "The market commands also start git in the marketplace repository you point them at, "
            "including fetch and push against the remote you name, and claude plugin validate "
            "when that check runs; what git and claude do is not under yakiire's control.",
            ORIGIN_SENTENCE,
            NO_GH_SENTENCE,
            "The graduation gates of the marketplace checks are the attestation of the author: "
            "every gate is re-derived from the signals written in that same evidence file, so CI "
            "does not measure usage, eval results, ablation verdicts or quality; the controls are "
            "the pull request approvals, the CODEOWNERS rule on graduations/ and the "
            "graduation_authors list, and an empty graduation_authors list only warns.",
            "The codeowners-api check asks GitHub about the proposed CODEOWNERS file on pull "
            "request runs only; a merge queue or push run has no pull request and skips it.",
            "The market command line connects no GitHub client yet, so the review policy check "
            "and the codeowners-api check are skipped there as a missing capability and do not "
            "protect a pull request.",
            "Because of that, the release workflow that init writes stops at its strict check "
            "step and does not reach the publish step.",
            "Connecting a GitHub client would not be enough: a push run has no pull request, so "
            "the codeowners-api check has no repository to ask about and is still skipped as a "
            "missing capability.",
            "The market command line refuses to open a pull request, to scan all plugins with the "
            "gates, to move a plugin to the always-on tier and to score without a signals file, "
            "and says which capability is missing.",
            "The generated workflows pin yakiire by commit but resolve its dependencies, its "
            "build backend and uv again on every run, including in the release job that holds a "
            "write credential.",
            "The market release commands refuse a configuration that renames the release branch.",
            "Scoring from a signals file works only while the newest release holds no plugin "
            "besides the plugin that the file describes, so a marketplace with more plugins "
            "cannot be scored yet.",
        ),
        "CHANGELOG.md": (
            "The market command, which works on a skills marketplace repository: scaffolding, "
            "checks, the index, release, sync, status, gates and tier moves. It has no GitHub "
            "client yet, so its GitHub checks are skipped and it opens no pull request.",
            "The marketplace checks refuse submodules under plugins/, custom skills, commands, "
            "agents and workflows paths in plugin.json, case variants of component folders and "
            "the removal or change of a retired entry; they read the frontmatter of skills, "
            "agents and commands as YAML to find hooks, and count frontmatter that cannot be "
            "read as declaring hooks. The check that asks GitHub about the CODEOWNERS file of the "
            "pull request head is skipped by the market command line, which connects no GitHub "
            "client yet.",
        ),
    }
)
SENTENCES: Final = tuple(
    (document, sentence) for document, sentences in ADDED.items() for sentence in sentences
)


def _text(document: str) -> str:
    return (SRC.parent / document).read_text(encoding="utf-8")


@pytest.mark.parametrize(("document", "sentence"), SENTENCES)
def test_an_added_sentence_is_in_its_document_and_holds_no_number(
    document: str, sentence: str
) -> None:
    assert sentence in _text(document)
    assert "`" not in sentence
    assert NUMBER.search(sentence) is None
    assert NUMBER_WORD.search(sentence) is None


def test_the_row_the_group_and_the_root_summary_are_one_string() -> None:
    lines = _text("README.md").splitlines()
    rows = [at for at, line in enumerate(lines) if line.startswith(ROW_START)]
    assert [lines[at] for at in rows] == [f"{ROW_START} {MARKET_HELP} |"]
    assert lines[rows[0] - 1].startswith("| `yakiire lint` |")
    assert market_app.info.help == MARKET_HELP
    assert cli._MARKET_SUMMARY == MARKET_HELP


def test_the_root_help_names_the_market_exception() -> None:
    assert ROOT_HELP_SENTENCE in str(cli.app.info.help)


def test_the_process_bullet_keeps_the_words_about_asking() -> None:
    bullets = [
        line
        for line in _text("SECURITY.md").splitlines()
        if line.startswith("- yakiire starts no outside program")
    ]
    assert len(bullets) == 1
    assert "except the one you ask" in bullets[0]
    assert bullets[0].endswith(NO_GH_SENTENCE)


def test_the_ci_command_connects_no_github_client() -> None:
    tree = ast.parse(Path(cmd_ci.__file__).read_text(encoding="utf-8"))
    given = [
        word.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "run_ci"
        for word in node.keywords
        if word.arg == "github"
    ]
    assert [ast.unparse(value) for value in given] == ["None"]


def test_no_pull_request_is_opened(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    words = ["graduate", "x", "--to", "core", "--open-pr", "--root", str(tmp_path / "none")]
    result = CliRunner().invoke(market_app, words)
    refusal = "error: not available in this build: opening a pull request\n"
    assert (result.exit_code, result.stderr) == (2, refusal)


def _checkout(world: PrWorld, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The head tree of a world as a checkout, with no variable of the runner that runs the test."""
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    git_dir = world.root / ".git"
    shutil.copytree(world.repo.git_dir, git_dir)
    (git_dir / "HEAD").write_text("ref: refs/heads/head\n", encoding="ascii")
    monkeypatch.setenv("HOME", world.repo.env["HOME"])
    return world.root


def _connect(monkeypatch: pytest.MonkeyPatch, client: FakeGitHub) -> None:
    """Give the engine the GitHub client that the command line does not connect."""
    run_ci: Callable[..., CiReport] = engine.run_ci

    def connected(*args: Any, **kwargs: Any) -> CiReport:
        return run_ci(*args, **{**kwargs, "github": client})

    monkeypatch.setattr(engine, "run_ci", connected)


@pytest.mark.parametrize(
    ("client", "lacks"),
    [(None, "no-github-access"), (FakeGitHub(), "no-repository")],
    ids=["as-shipped", "with-a-client"],
)
def test_the_release_check_step_fails_with_and_without_a_github_client(
    client: FakeGitHub | None, lacks: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = injections.clean_world(tmp_path)
    root = _checkout(world, monkeypatch)
    payload = tmp_path / "event.json"
    payload.write_text(json.dumps({"before": world.base, "after": world.head}), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(payload))
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/skills")
    if client is not None:
        _connect(monkeypatch, client)
    words = ["ci", "--root", str(root), *RELEASE_CHECK_ARGUMENTS.split(), "--report", "-"]

    result = CliRunner().invoke(market_app, words)

    checks = json.loads(result.stdout)["checks"]
    errors = [(item["id"], item["message"]) for item in checks if item["severity"] == "error"]
    assert (result.exit_code, errors) == (1, [("MK-017", f"strict-skips: {lacks}")])


def test_the_ci_command_starts_claude_unless_told_never(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[Path] = []

    def record(
        plugin_root: Path, *, claude_bin: str | None, timeout_s: float
    ) -> claude_validate.ValidateOutcome:
        started.append(plugin_root)
        return claude_validate.ValidateOutcome("ok")

    monkeypatch.setattr(claude_validate, "run_validate", record)
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    words = ["ci", "--root", str(root), "--all", "--event", "local"]

    never = CliRunner().invoke(market_app, [*words, "--claude-validate", "never"])
    assert (never.exit_code, started) == (0, [])
    unsaid = CliRunner().invoke(market_app, words)
    assert (unsaid.exit_code, len(started)) == (0, 1)


@pytest.mark.parametrize("command", [cmd_release.plan, cmd_release.publish])
def test_a_release_command_uses_origin_when_no_remote_is_named(
    command: Callable[..., None],
) -> None:
    assert inspect.signature(command).parameters["remote"].default == "origin"

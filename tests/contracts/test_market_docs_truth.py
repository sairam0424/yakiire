"""The documents say about `market` what the code does.

Every sentence the market wave added is listed here, so dropping or rewording one fails. None of
them holds a backtick, a digit or a number word, so `test_docs_ledger.py` needs only the row of
the command table. The limits that rest on one line of code are checked against that code.
"""

import ast
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Final

import pytest
from typer.testing import CliRunner

from tests.contracts.test_docs_ledger_support import NUMBER, NUMBER_WORD
from tests.support.paths import SRC
from yakiire import cli
from yakiire.marketcli import cmd_ci
from yakiire.marketcli.app import MARKET_HELP, market_app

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
ADDED: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "README.md": (
            "The market command is also an exception to what is said above about commands that "
            "only read: it writes in the marketplace repository you point it at, and its sync and "
            "score steps write to the database in the state folder (see under the table).",
            "The market command is also an exception to what is said here about sending: it starts "
            "git, and its release and remote sync steps talk to a remote you name.",
            "The market command works on a marketplace repository: it writes files and git "
            "objects there when you ask, and its release and remote sync steps run git, which "
            "talks to the remote you name.",
        ),
        "SECURITY.md": (
            "The market commands also start git in the marketplace repository you point them at, "
            "including fetch and push against the remote you name, and claude plugin validate "
            "when that check runs; what git and claude do is not under yakiire's control.",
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
            "step and does not reach the publish step until a GitHub client is connected.",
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
            "agents and commands as YAML to find hooks, count frontmatter that cannot be read as "
            "declaring hooks, and ask GitHub about the CODEOWNERS file of the pull request head.",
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

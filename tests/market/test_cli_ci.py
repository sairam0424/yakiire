"""`market ci`: the engine run from the command line, on real checkouts and with the real ports.

The group is not mounted on the root yet, so the command is run on `market_app`. A checkout is the
head tree of a pull-request world with its repository as `.git`. No test starts `claude`: the
validator is replaced for every test by a recorder of what it was given. What is pinned:

- the exit code is the one of the report: 0 clean, 1 an error finding, 2 a refusal;
- the event, the base and the head come from the flags and the payload; a pull request, a merge
  group or a push with no base is refused before git is asked anything, and so is
  `pull_request_target`;
- a run with a base is judged by the base configuration, and the marketplace is generated from the
  head one;
- no GitHub client is given, so the checks that need it are skips, and errors under
  `--strict-skips`;
- the MCP finder and the Claude validator are the real ones of the core, handed to the engine;
- a report is never written through a link of the checkout.

Mutation check: an empty event read, the refusal of a missing base removed, a head configuration or
`strict_skips` not handed on, no MCP finder and an exit code of 0 each turn a test red.
"""

import json
import shutil
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner, Result

from tests.market.support import fixtures, injections, prworld
from tests.market.support.prworld import PrWorld
from yakiire.core.lint import claude_validate
from yakiire.market.checks import code, mcp
from yakiire.marketcli.app import market_app

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

runner = CliRunner()

CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_CONFIG_GLOBAL",
)
DATA_PLUGIN: Final = "plugins/domain/data/data-analyst"
CONFIG: Final = "yakiire.market.yaml"
NEVER: Final = ("--claude-validate", "never")
GITHUB_SKIPS: Final = [
    ["MK-017", "missing-capability"],
    ["MK-018", "not-applicable"],
    ["MK-021", "not-applicable"],
]


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def validated(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """What the validator was given: the text of the generated marketplace of each call."""
    seen: list[str] = []

    def record(
        plugin_root: Path, *, claude_bin: str | None, timeout_s: float
    ) -> claude_validate.ValidateOutcome:
        manifest = plugin_root / ".claude-plugin" / "marketplace.json"
        seen.append(manifest.read_text(encoding="utf-8"))
        return claude_validate.ValidateOutcome("ok")

    monkeypatch.setattr(claude_validate, "run_validate", record)
    return seen


def _ci(*args: str) -> Result:
    return runner.invoke(market_app, ["ci", *args])


def _checkout(world: PrWorld, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The head tree of a world as a checkout: its repository as `.git`, HEAD on the head."""
    git_dir = world.root / ".git"
    shutil.copytree(world.repo.git_dir, git_dir)
    (git_dir / "HEAD").write_text("ref: refs/heads/head\n", encoding="ascii")
    monkeypatch.setenv("HOME", world.repo.env["HOME"])
    return world.root


def _pull_request(world: PrWorld, folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pull = {
        "number": 7,
        "base": {"sha": world.base},
        "head": {"sha": world.head},
        "user": {"login": "octo"},
    }
    payload = folder / "event.json"
    payload.write_text(json.dumps({"pull_request": pull}), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(payload))
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/skills")


def _errors(document: str) -> list[tuple[str, str | None]]:
    checks = json.loads(document)["checks"]
    return [(item["id"], item["plugin"]) for item in checks if item["severity"] == "error"]


def _skips(document: str) -> list[list[str]]:
    checks = json.loads(document)["checks"]
    return [[item["id"], item["skip_kind"]] for item in checks if item["skipped"]]


def test_a_clean_local_run_exits_0_and_skips_only_what_needs_github(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, validated: list[str]
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)

    result = _ci("--root", str(root), "--all", "--event", "local", *NEVER, "--report", "-")

    assert (result.exit_code, result.stderr) == (0, "")
    assert _skips(result.stdout) == GITHUB_SKIPS
    assert _errors(result.stdout) == []
    assert json.loads(result.stdout)["base"] is None
    assert validated == []


def test_market_min_exits_1_and_prints_its_findings_and_a_markdown_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.inject(tmp_path, ()), monkeypatch)
    summary = tmp_path / "summary.md"

    result = _ci("--root", str(root), "--all", *NEVER, "--summary-md", str(summary))

    assert result.exit_code == 1
    errors = [line for line in result.stdout.splitlines() if " error " in line]
    assert [line.split()[:3] for line in errors] == [["MK-007", "error", "pr-tools"]] * 3
    assert result.stdout.endswith("3 errors, 6 warnings, 2 plugins checked\n")
    assert summary.read_text(encoding="utf-8").startswith("## yakiire market ci\n")


def test_the_workflow_line_is_judged_by_the_base_config_and_generates_from_the_head_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, validated: list[str]
) -> None:
    config = (injections.MIN_ROOT / CONFIG).read_text(encoding="utf-8")
    forbidden = "approvals: 1, allow_code_components: false}"
    described = 'description: "Acme agent skills"'
    assert forbidden in config and described in config
    loosened = config.replace(forbidden, "approvals: 1, allow_code_components: true}")
    loosened = loosened.replace(described, 'description: "Said at head"')
    world = injections.clean_world(
        tmp_path,
        {CONFIG: loosened.encode(), f"{DATA_PLUGIN}/hooks/hooks.json": b'{"hooks": {}}\n'},
    )
    monkeypatch.chdir(_checkout(world, monkeypatch))
    _pull_request(world, tmp_path, monkeypatch)

    result = _ci("--event", "pull_request", "--report", "ci.json")

    assert result.exit_code == 1, result.output
    document = (world.root / "ci.json").read_text(encoding="utf-8")
    assert (code.CHECK_ID, "data-analyst") in _errors(document)
    report = json.loads(document)
    assert (report["base"], report["head"], report["pr"]) == (world.base, world.head, 7)
    assert ["MK-018", "missing-capability"] in _skips(document)
    assert [json.loads(text)["description"] for text in validated] == ["Said at head"]


@pytest.mark.parametrize("event", ["pull_request", "merge_group", "push"])
def test_a_run_that_needs_a_base_and_has_none_is_refused_before_git(event: str) -> None:
    result = _ci("--root", str(injections.MIN_ROOT), "--event", event, *NEVER)

    assert result.exit_code == 2
    assert result.stderr.startswith(f"error: a {event} run needs a base commit")
    assert result.stdout == ""


def test_pull_request_target_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request_target")

    result = _ci("--root", str(injections.MIN_ROOT), "--event", "local", *NEVER)

    assert result.exit_code == 2
    assert result.stderr == "error: event pull_request_target is refused: it is never judged\n"


def test_strict_skips_turns_the_github_skips_into_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = injections.clean_world(tmp_path)
    root = _checkout(world, monkeypatch)
    _pull_request(world, tmp_path, monkeypatch)

    args = ("--root", str(root), "--all", *NEVER, "--report", "-")
    lenient = _ci(*args)
    strict = _ci(*args, "--strict-skips")

    assert (lenient.exit_code, _errors(lenient.stdout)) == (0, [])
    assert strict.exit_code == 1
    assert [check for check, _ in _errors(strict.stdout)] == ["MK-017", "MK-018"]


def test_an_mcp_file_in_a_plugin_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    added = {f"{DATA_PLUGIN}/.mcp.json": b'{"mcpServers": {}}\n'}
    root = _checkout(injections.clean_world(tmp_path, added), monkeypatch)

    result = _ci("--root", str(root), "--all", *NEVER, "--report", "-")

    assert result.exit_code == 1
    assert (mcp.CHECK_ID, "data-analyst") in _errors(result.stdout)


@pytest.mark.parametrize(
    "bad",
    [
        ("--event", "nightly"),
        ("--jobs", "0"),
        ("--pr", "0"),
        ("--base=-x",),
        ("--head", "two words"),
        ("--claude-validate", "sometimes"),
    ],
)
def test_a_bad_value_is_a_usage_error_with_no_traceback(bad: tuple[str, ...]) -> None:
    result = _ci("--root", str(injections.MIN_ROOT), *bad)

    assert result.exit_code == 2
    assert isinstance(result.exception, SystemExit)
    assert result.stdout == ""


@pytest.mark.parametrize("option", ["--report", "--summary-md"])
def test_nothing_is_written_through_a_link_of_the_checkout(
    option: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _checkout(injections.clean_world(tmp_path), monkeypatch)
    outside = tmp_path / "outside.txt"
    outside.write_text("kept\n", encoding="utf-8")
    (root / "out.txt").symlink_to(outside)

    result = _ci("--root", str(root), *NEVER, option, str(root / "out.txt"))

    assert result.exit_code == 2
    assert result.stderr.startswith("error: cannot write ")
    assert outside.read_text(encoding="utf-8") == "kept\n"

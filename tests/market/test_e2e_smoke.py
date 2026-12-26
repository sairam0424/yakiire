"""The marketplace group from end to end, through the root command `yakiire`.

Every command is `yakiire market ...` on the root app, on a temporary checkout: a freshly
scaffolded repository, or a copy of the market-clean or market-min fixture. The library, git, the
files and the database are real. The Claude validator and the remote of `release publish` are
replaced. What is pinned:

- a scaffolded marketplace and market-clean pass `codeowners`, `index` and `ci` on a local run;
- a release published from market-min is stored by `sync`, shown by `status`, and its domain
  plugin passes `gates` on the fixture signals;
- the two command lines of the generated workflows, taken from the library, run as written: the
  pull request line exits 0 with its GitHub checks skipped, and the release line exits 1 because
  the check that asks GitHub about the CODEOWNERS file lacks that capability and skips are strict;
- every refusal says why after `error:`, exits 2 and shows no traceback.

Mutation check: a release line that ignores `--strict-skips`, a refusal that raises a plain
`RuntimeError` and a root app without the `market` group each turn a test red.
"""

import json
import os
import shlex
import shutil
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner, Result

from tests.market import oracles
from tests.market.support import fixtures, gitrepo, prworld
from tests.market.support.fakeremote import FakeRemote
from yakiire.cli import app
from yakiire.core.lint import claude_validate
from yakiire.market.remote_port import RELEASE_REF, GitRun
from yakiire.market.workflows import CI_ARGUMENTS, RELEASE_CHECK_ARGUMENTS
from yakiire.marketcli import cmd_release

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

runner = CliRunner()

CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_CONFIG_GLOBAL",
)
WHEN: Final = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
SPEC: Final = "git+https://github.com/acme/yakiire.git@" + "a" * 40
PASS_SIGNALS: Final = str(oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json")
JUDGED: Final = ("data-analyst", "--to", "core", "--signals-file", PASS_SIGNALS)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))


@pytest.fixture(autouse=True)
def validated(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """The folders the Claude validator was asked about; no test starts `claude`."""
    seen: list[Path] = []

    def record(
        plugin_root: Path, *, claude_bin: str | None, timeout_s: float
    ) -> claude_validate.ValidateOutcome:
        seen.append(plugin_root)
        return claude_validate.ValidateOutcome("ok")

    monkeypatch.setattr(claude_validate, "run_validate", record)
    return seen


@dataclass(frozen=True)
class Checkout:
    """A working tree with its throwaway repository as `.git`; `head` is its first commit."""

    root: Path
    repo: gitrepo.Repo
    head: str

    def commit(self, message: str) -> str:
        """Commit the working tree on top of `head`."""
        return _commit(self.root, self.repo, message, (self.head,))


def _market(*args: str) -> Result:
    return runner.invoke(app, ["market", *args])


def _ok(*args: str) -> str:
    """The standard output of a command that has to succeed."""
    result = _market(*args)
    assert result.exit_code == 0, (args, result.output, result.exception)
    return result.stdout


def _commit(root: Path, repo: gitrepo.Repo, message: str, parents: tuple[str, ...]) -> str:
    """Commit exactly the files of the working tree, with their executable bits."""
    files = {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and ".git" not in path.relative_to(root).parts
    }
    executable = tuple(name for name in files if os.access(root / name, os.X_OK))
    return gitrepo.commit_files(repo, files, message, WHEN, parents, executable=executable)


def _checkout(tmp_path: Path, root: Path, monkeypatch: pytest.MonkeyPatch) -> Checkout:
    bare = gitrepo.make_repo(tmp_path)
    shutil.copytree(bare.git_dir, root / ".git")
    repo = replace(bare, git_dir=root / ".git")
    monkeypatch.setenv("HOME", repo.env["HOME"])
    return Checkout(root, repo, _commit(root, repo, "market", ()))


def _pushable_tags(root: Path, commit: str) -> dict[str, str]:
    """The tag of every plugin of the checkout, as the fake remote has to be told about it."""
    tags = {}
    for path in root.glob("plugins/**/.claude-plugin/plugin.json"):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        tags[f"refs/tags/{manifest['name']}--v{manifest['version']}"] = commit
    return tags


def _generate_and_check(root: Path) -> None:
    """Write both generated files, check them and run every local check."""
    at = ("--root", str(root))
    _ok("codeowners", "--write", *at)
    _ok("codeowners", "--check", *at)
    _ok("index", *at)
    _ok("index", "--check", *at)
    _ok("ci", "--event", "local", "--all", "--claude-validate", "never", *at)


def test_a_scaffolded_marketplace_passes_its_own_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, validated: list[Path]
) -> None:
    root = tmp_path / "skills"
    root.mkdir()
    at = ("--root", str(root))
    owners = ("--owner-name", "Acme", "--platform", "@acme/platform")

    _ok("init", "--name", "acme-skills", "--yakiire-spec", SPEC, *owners, *at)
    _ok("new-area", "data", "--reviewer", "@acme/data", *at)
    _ok("new-plugin", "data-analyst", "--area", "data", *at)
    _checkout(tmp_path, root, monkeypatch)

    _generate_and_check(root)
    assert validated == []


def test_the_clean_fixture_passes_every_local_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, validated: list[Path]
) -> None:
    root = prworld.copy_fixture(tmp_path / "market", "market-clean")
    _checkout(tmp_path, root, monkeypatch)

    _generate_and_check(root)
    assert validated == []


def test_a_published_release_is_synced_shown_and_its_plugin_passes_the_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = prworld.copy_fixture(tmp_path / "market", "market-min")
    checkout = _checkout(tmp_path, root, monkeypatch)
    remote = FakeRemote({}, local_tags=_pushable_tags(root, checkout.head))

    def factory(run: GitRun) -> FakeRemote:
        return remote

    monkeypatch.setattr(cmd_release, "_remote", factory)
    at = ("--root", str(root))
    home = ("--home", str(tmp_path / "state"))

    _ok("release", "publish", *at)
    gitrepo.write_ref(checkout.repo, RELEASE_REF, remote.refs[RELEASE_REF])
    synced = _ok("sync", "--path", str(root), *home)
    shown = json.loads(_ok("status", "--json", *at, *home))
    judged = _ok("gates", *JUDGED, "--now", "2026-12-20T00:00:00Z", *at)

    assert synced.startswith("synced release ")
    assert "2 new versions" in synced
    stored = {row["tier"]: row["plugins"] for row in shown["tiers"]}
    assert stored == {"always-on": 1, "core": 0, "domain": 1}
    assert "RESULT PASS 12/12 " in judged


def _event(
    name: str, payload: dict[str, object], folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The environment of a GitHub Actions job for one event."""
    path = folder / "event.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_NAME", name)
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(path))
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/skills")


def _changed_clean_market(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, str]:
    """A market-clean checkout, its generated CODEOWNERS committed, and one later commit.

    The working folder is the checkout, as in a workflow job. Returns the base and the head.
    """
    root = prworld.copy_fixture(tmp_path / "market", "market-clean")
    _ok("codeowners", "--write", "--root", str(root))
    checkout = _checkout(tmp_path, root, monkeypatch)
    (root / "NOTES.md").write_text("A note.\n", encoding="utf-8")
    head = checkout.commit("note")
    monkeypatch.chdir(root)
    return checkout.head, head


def test_the_pull_request_line_of_the_ci_workflow_skips_what_needs_github(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, validated: list[Path]
) -> None:
    base, head = _changed_clean_market(tmp_path, monkeypatch)
    pull = {"number": 7, "base": {"sha": base}, "head": {"sha": head}, "user": {"login": "octo"}}
    _event("pull_request", {"pull_request": pull}, tmp_path, monkeypatch)
    words = shlex.split(CI_ARGUMENTS.replace("$YAKIIRE_EVENT", "pull_request"))

    _ok("ci", *words)

    report = json.loads(Path("ci.json").read_text(encoding="utf-8"))
    assert (report["base"], report["head"], report["pr"]) == (base, head, 7)
    missing = [item["id"] for item in report["checks"] if item["skip_kind"] == "missing-capability"]
    assert missing == ["MK-017", "MK-018"]
    assert len(validated) == 1


def test_the_check_line_of_the_release_workflow_fails_without_a_github_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, validated: list[Path]
) -> None:
    base, head = _changed_clean_market(tmp_path, monkeypatch)
    _event("push", {"before": base, "after": head}, tmp_path, monkeypatch)
    assert RELEASE_CHECK_ARGUMENTS == "--all --event push --claude-validate never --strict-skips"

    result = _market("ci", *shlex.split(RELEASE_CHECK_ARGUMENTS))

    assert result.exit_code == 1, (result.output, result.exception)
    errors = [line for line in result.stdout.splitlines() if " error " in line]
    assert [line.split()[:2] for line in errors] == [["MK-017", "error"]]
    assert "no-github-access" in errors[0]
    assert validated == []


NO_SIGNALS: Final = "not available in this build: live signals"
NO_AUTHOR: Final = "a commit needs an author"
AGED: Final = ("data-analyst", "--to", "domain", "--area", "data", "--reason", "old")
BAD_REMOTE: Final = "--remote=--upload-pack=x"
BAD_SPEC: Final = ("--owner-name", "Acme", "--yakiire-spec", "yakiire==1.0.0")
REFUSALS: Final = (
    (("init", "--name", "a-b", *BAD_SPEC), "the yakiire spec must be"),
    (("new-area", "data", "--reviewer", "@acme/data"), "plugins/domain/data already exists"),
    (("new-plugin", "another"), "give exactly one of --area and --tier"),
    (("codeowners",), "give exactly one of --write and --check"),
    (("index", "--ref", "main"), "--ref other than HEAD"),
    (("ci", "--event", "push", "--claude-validate", "never"), "needs a base commit"),
    (("gates", "--all"), "a gates scan needs live signals"),
    (("gates", "data-analyst", "--to", "core"), NO_SIGNALS),
    (
        ("gates", "data-analyst", "--to", "always-on", "--signals-file", PASS_SIGNALS),
        "the always-on budget input",
    ),
    (("graduate", *JUDGED, "--open-pr"), "opening a pull request"),
    (("graduate", "data-analyst", "--to", "core"), NO_SIGNALS),
    (("graduate", *JUDGED), NO_AUTHOR),
    (("demote", *AGED), NO_SIGNALS),
    (("demote", *AGED, "--signals-file", PASS_SIGNALS), NO_AUTHOR),
    (("retire", "data-analyst", "--reason", "old"), NO_AUTHOR),
    (("status",), "run market sync first"),
    (("sync",), "give --path or --remote"),
    (("score",), NO_SIGNALS),
    (("score", "--plugin", "data-analyst"), "scoring one plugin"),
    (("release", "plan", BAD_REMOTE), "remote refused"),
    (("release", "publish", BAD_REMOTE), "remote refused"),
)


@pytest.mark.parametrize(
    ("args", "reason"), REFUSALS, ids=[" ".join(args[:4]) for args, _ in REFUSALS]
)
def test_a_refusal_is_one_message_and_exit_2(
    args: tuple[str, ...], reason: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(prworld.copy_fixture(tmp_path / "market", "market-min"))
    monkeypatch.setenv("YAKIIRE_HOME", str(tmp_path / "state"))

    result = _market(*args)

    assert result.exit_code == 2, (result.output, result.exception)
    assert result.stderr.startswith("error: "), result.output
    assert reason in result.stderr
    assert "Traceback" not in result.output
    assert not (tmp_path / "state").exists()

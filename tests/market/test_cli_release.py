"""`market release plan`, run on `market_app` over real checkouts and a remote in memory.

A checkout is the market-min tree with a throwaway repository as `.git`, two commits deep. The
library and git are the real ones; the clock of the command ports and the remote are replaced.
What is pinned:

- a first release plans every tag and fetches nothing; a later one fetches the release branch into
  a private ref, reads its index and plans only what changed;
- a plan pushes nothing and creates no tag, with and without `--dry-run`;
- a checkout that is not HEAD is refused before the remote is made: a changed, extra or deleted
  plugin, file mode, configuration, area file, graduation file or retired.yaml;
- a release branch other than `release` and a hostile remote are refused before the remote is made;
- a tag at another commit and a released version with new content are refused.

Mutation check: a previous release commit of None when there is a tip, a removed fetch, a removed
comparison of the plugins or of the other inputs, a comparison of the plugin folders of the
checkout only and a removed branch refusal each turn a test red.
"""

import json
import shutil
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner, Result

from tests.market import oracles
from tests.market.support import fixtures, gitrepo, prworld, releaserig
from tests.market.support.fakeremote import FakeRemote
from yakiire.market.config_load import load_config
from yakiire.market.evidence_write import render_evidence_file
from yakiire.market.gitexec import GitExec
from yakiire.market.gitrunner import SubprocessGit
from yakiire.market.index import MarketIndex
from yakiire.market.remote_port import RELEASE_REF, GitRun
from yakiire.marketcli import cmd_release, indexing, ports
from yakiire.marketcli.app import market_app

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
NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
WHEN: Final = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
CONFIG: Final = "yakiire.market.yaml"
AREA_FILE: Final = "plugins/domain/data/AREA.yaml"
RETIRED: Final = "retired.yaml"
ALWAYS_ON_PLUGIN: Final = "plugins/always-on/pr-tools"
DOMAIN_PLUGIN: Final = "plugins/domain/data/data-analyst"
PLUGIN_README: Final = f"{DOMAIN_PLUGIN}/README.md"
SCRIPT: Final = f"{DOMAIN_PLUGIN}/skills/run-query/scripts/run.sh"
PASS_SIGNALS: Final = oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json"
PREVIOUS_REF: Final = "refs/yakiire/previous-release"
DIRTY: Final = "error: the checkout does not match HEAD: "


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(ports, "_now", lambda: NOW)


@dataclass(frozen=True)
class Checkout:
    """A working tree with its repository as `.git`; `head` has the parent `first`."""

    root: Path
    repo: gitrepo.Repo
    first: str
    head: str

    def git(self) -> SubprocessGit:
        return SubprocessGit(self.repo.git_dir, env=self.repo.env)

    def rig(self) -> releaserig.Rig:
        run = GitExec(self.repo.git_dir, env=self.repo.env)
        return releaserig.Rig(self.repo, self.git(), run, (self.first, self.head))

    def tags(self) -> list[str]:
        folder = self.repo.git_dir / "refs" / "tags"
        return sorted(path.name for path in folder.rglob("*") if path.is_file())


@dataclass(frozen=True)
class Wire:
    """The remote the command is given, and the runners it was asked for one with."""

    remote: FakeRemote
    opened: list[GitRun]


def _fixture_files() -> dict[str, bytes]:
    return {
        path.relative_to(oracles.FIXTURE_ROOT).as_posix(): path.read_bytes()
        for path in sorted(oracles.FIXTURE_ROOT.rglob("*"))
        if path.is_file()
    }


def _checkout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, bytes] | None = None,
    *,
    executable: tuple[str, ...] = (),
) -> Checkout:
    files = _fixture_files() if files is None else files
    bare = gitrepo.make_repo(tmp_path)
    first = gitrepo.commit_files(bare, {"README.md": b"first\n"}, "first", WHEN)
    head = gitrepo.commit_files(bare, files, "market", WHEN, [first], executable=executable)
    root = tmp_path / "market"
    for path, data in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)
    for path in executable:
        (root / path).chmod(0o755)
    shutil.copytree(bare.git_dir, root / ".git")
    monkeypatch.setenv("HOME", bare.env["HOME"])
    return Checkout(root, replace(bare, git_dir=root / ".git"), first, head)


def _wire(monkeypatch: pytest.MonkeyPatch, checkout: Checkout, tip: str | None = None) -> Wire:
    def written(local_ref: str, commit: str) -> None:
        gitrepo.write_ref(checkout.repo, local_ref, commit)

    remote = FakeRemote({} if tip is None else {RELEASE_REF: tip}, on_fetch=written)
    opened: list[GitRun] = []

    def factory(run: GitRun) -> FakeRemote:
        opened.append(run)
        return remote

    monkeypatch.setattr(cmd_release, "_remote", factory)
    return Wire(remote, opened)


def _plan(checkout: Checkout, *args: str) -> Result:
    argv = ["release", "plan", *args, "--root", str(checkout.root)]
    return runner.invoke(market_app, argv)


def _head_index(checkout: Checkout) -> MarketIndex:
    cfg = load_config(checkout.root)
    built = ports.build_ports(checkout.git())
    return indexing.build_head_index(checkout.root, cfg, built, source_commit=checkout.first)


def _manifest(folder: str) -> tuple[str, str]:
    """Name and version of a plugin, read from the fixture itself."""
    data = json.loads(_fixture_files()[f"{folder}/.claude-plugin/plugin.json"])
    return str(data["name"]), str(data["version"])


def _new_line(folder: str) -> str:
    name, version = _manifest(folder)
    return f"  {name} {version} tag {name}--v{version} (new)"


def _refused(result: Result, wire: Wire, checkout: Checkout, said: str) -> None:
    """Exit 2 with the message, and the remote was never made."""
    assert result.exit_code == 2, result.output
    assert said in result.stderr
    assert "Traceback" not in result.output
    assert wire.opened == []
    assert wire.remote.push_log == ()
    assert checkout.tags() == []


# --- the plan ---------------------------------------------------------------------------------


def test_a_first_release_plans_every_tag_and_fetches_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    wire = _wire(monkeypatch, checkout)

    result = _plan(checkout)

    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[:3] == [
        "marketplace: acme-skills",
        f"source commit: {checkout.head}",
        "previous release: none",
    ]
    assert lines[3].startswith("index sha256: ")
    assert lines[4:] == [
        "new versions: 2",
        _new_line(DOMAIN_PLUGIN),
        _new_line(ALWAYS_ON_PLUGIN),
        "tier changes: 0",
        "retirements: 0",
    ]
    assert len(wire.opened) == 1
    assert wire.remote.fetched == {}
    assert wire.remote.push_log == ()
    assert checkout.tags() == []


def test_a_later_release_reads_the_previous_index_and_plans_what_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    head = _head_index(checkout)
    analyst, pr_tools = head.plugins
    older = replace(
        analyst,
        version="0.0.1",
        tag="data-analyst--v0.0.1",
        content_hash="sha256:" + "0" * 64,
        tier="core",
        area=None,
    )
    gone = replace(pr_tools, name="old\x1btool", path="plugins/core/old-tool")
    previous = replace(head, plugins=(older, gone, pr_tools))
    tip = checkout.rig().foreign_release(checkout.first, previous, None)
    wire = _wire(monkeypatch, checkout, tip)

    result = _plan(checkout)

    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    version = _manifest(DOMAIN_PLUGIN)[1]
    assert lines[2] == f"previous release: {tip}"
    assert lines[4:] == [
        "new versions: 1",
        _new_line(DOMAIN_PLUGIN),
        "tier changes: 1",
        f"  data-analyst core -> domain ({version})",
        "retirements: 1",
        ascii("  old\x1btool"),
    ]
    assert "\x1b" not in result.output
    assert wire.remote.fetched == {PREVIOUS_REF: tip}
    assert wire.remote.push_log == ()
    assert checkout.tags() == []


def test_dry_run_prints_the_same_plan_and_pushes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    wire = _wire(monkeypatch, checkout)

    dry = _plan(checkout, "--dry-run")
    plain = _plan(checkout)

    assert (dry.exit_code, dry.stdout) == (0, plain.stdout)
    assert wire.remote.push_log == ()
    assert checkout.tags() == []


def test_a_clean_checkout_with_a_script_and_a_graduation_file_is_planned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, data = _evidence(tmp_path / "scratch", monkeypatch)
    files = {**_fixture_files(), path: data}
    checkout = _checkout(tmp_path, monkeypatch, files, executable=(SCRIPT,))
    _wire(monkeypatch, checkout)

    result = _plan(checkout)

    assert result.exit_code == 0, result.output


# --- a checkout that is not HEAD --------------------------------------------------------------


def _append(path: str, text: bytes = b"\n# changed\n") -> Callable[[Path], None]:
    def change(root: Path) -> None:
        (root / path).write_bytes((root / path).read_bytes() + text)

    return change


def _unlink(path: str) -> Callable[[Path], None]:
    return lambda root: (root / path).unlink()


def _delete_folder(path: str) -> Callable[[Path], None]:
    return lambda root: shutil.rmtree(root / path)


def _make_executable(root: Path) -> None:
    (root / PLUGIN_README).chmod(0o755)


def _add_plugin(root: Path) -> None:
    folder = root / "plugins" / "core" / "second"
    shutil.copytree(root / ALWAYS_ON_PLUGIN, folder)
    manifest = folder / ".claude-plugin" / "plugin.json"
    data = json.loads(manifest.read_bytes())
    manifest.write_text(json.dumps({**data, "name": "second"}), encoding="utf-8")


@pytest.mark.parametrize(
    ("change", "named"),
    [
        (_append(PLUGIN_README), DOMAIN_PLUGIN),
        (_make_executable, DOMAIN_PLUGIN),
        (_delete_folder(DOMAIN_PLUGIN), DOMAIN_PLUGIN),
        (_delete_folder(ALWAYS_ON_PLUGIN), ALWAYS_ON_PLUGIN),
        (_add_plugin, "plugins/core/second"),
        (_append(CONFIG), CONFIG),
        (_append(AREA_FILE), AREA_FILE),
        (_append(RETIRED), RETIRED),
        (_unlink(RETIRED), RETIRED),
    ],
    ids=[
        "edited-plugin",
        "new-mode",
        "deleted-plugin",
        "deleted-always-on",
        "new-plugin",
        "edited-config",
        "edited-area",
        "edited-retired",
        "deleted-retired",
    ],
)
def test_an_uncommitted_change_is_refused_before_the_remote(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    change: Callable[[Path], None],
    named: str,
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    wire = _wire(monkeypatch, checkout)
    change(checkout.root)

    _refused(_plan(checkout), wire, checkout, DIRTY + named)


def _evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[str, bytes]:
    """A real graduation file and its path, written by `graduate` in a scratch checkout."""
    scratch = _checkout(tmp_path, monkeypatch)
    with monkeypatch.context() as patched:
        patched.setenv("GIT_AUTHOR_NAME", "Ada Lovelace")
        patched.setenv("GIT_AUTHOR_EMAIL", "ada@example.invalid")
        argv = ["graduate", "data-analyst", "--to", "core", "--root", str(scratch.root)]
        argv += ["--signals-file", str(PASS_SIGNALS)]
        result = runner.invoke(market_app, argv)
    assert result.exit_code == 0, result.output
    commit = result.stdout.splitlines()[0].removeprefix("commit: ")
    git = scratch.git()
    (path,) = [e.path for e in git.ls_tree(commit) if e.path.startswith("graduations/")]
    return path, git.show(commit, path, max_bytes=1_048_576)


def _restamped(data: bytes) -> bytes:
    """The same evidence with another evaluation time, sealed again: valid, but not HEAD's."""
    body = json.loads(data)
    del body["evidence_sha256"]
    return render_evidence_file({**body, "evaluated_at": "2026-12-19T00:00:00Z"}).data


@pytest.mark.parametrize("case", ["edited", "deleted", "added"])
def test_a_changed_graduation_file_is_refused_before_the_remote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    path, data = _evidence(tmp_path / "scratch", monkeypatch)
    checkout = _checkout(tmp_path, monkeypatch, {**_fixture_files(), path: data})
    wire = _wire(monkeypatch, checkout)
    named = path
    if case == "edited":
        (checkout.root / path).write_bytes(_restamped(data))
    elif case == "deleted":
        (checkout.root / path).unlink()
    else:
        named = "graduations/data-analyst/2026-01-01-domain-to-core.json"
        (checkout.root / named).write_bytes(data)

    _refused(_plan(checkout), wire, checkout, DIRTY + named)


# --- refusals ---------------------------------------------------------------------------------


def test_a_renamed_release_branch_is_refused_before_the_remote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = _fixture_files()
    renamed = files[CONFIG].replace(b"release_branch: release", b"release_branch: published")
    assert renamed != files[CONFIG]
    checkout = _checkout(tmp_path, monkeypatch, {**files, CONFIG: renamed})
    wire = _wire(monkeypatch, checkout)

    said = "error: not available in this build: a release branch other than release\n"
    _refused(_plan(checkout), wire, checkout, said)


@pytest.mark.parametrize(
    "hostile",
    ["ext::sh -c id", "--upload-pack=id", "https://user:hunter2@example.invalid/x.git"],
)
def test_a_hostile_remote_is_refused_before_the_remote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hostile: str
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    wire = _wire(monkeypatch, checkout)

    result = _plan(checkout, f"--remote={hostile}")

    _refused(result, wire, checkout, "error: remote refused\n")
    assert "hunter2" not in result.output


def test_a_release_tag_at_another_commit_is_a_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    name, version = _manifest(DOMAIN_PLUGIN)
    gitrepo.write_ref(checkout.repo, f"refs/tags/{name}--v{version}", checkout.first)
    wire = _wire(monkeypatch, checkout)

    result = _plan(checkout)

    assert result.exit_code == 2, result.output
    assert f"tags already point at another commit: {name}--v{version}" in result.stderr
    assert wire.remote.push_log == ()


def test_a_released_version_with_new_content_is_a_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    head = _head_index(checkout)
    analyst, pr_tools = head.plugins
    other = replace(analyst, content_hash="sha256:" + "0" * 64)
    previous = replace(head, plugins=(other, pr_tools))
    tip = checkout.rig().foreign_release(checkout.first, previous, None)
    wire = _wire(monkeypatch, checkout, tip)

    result = _plan(checkout)

    assert result.exit_code == 2, result.output
    assert "released versions would change their content: data-analyst" in result.stderr
    assert wire.remote.push_log == ()
    assert checkout.tags() == []

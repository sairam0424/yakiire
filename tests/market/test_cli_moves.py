"""`market graduate | demote | retire`, run on `market_app` over real checkouts.

A checkout is a tree on disk with a throwaway repository as `.git`, two commits deep. The library
and git are the real ones; only the clock of the command ports is replaced. In the default checkout
`run.sh` is not executable, so a signals file that reaches the gates names the hash of that tree
(`_measured`). What is pinned:

- a command writes commit objects only: the parent is HEAD, and no ref and no file changes;
- the commit id, the move branch name and the `git branch` line are printed for the user to run;
- the gates and the digest in the evidence are those of the configuration of HEAD, not of an
  edited working tree;
- every refusal leaves the object database as it was, in the order usage, `--open-pr`,
  `--to always-on`, the signals file, the identity;
- a failed graduation gate exits 1; an automatic demotion with no fired trigger exits 2;
- graduate and demote refuse a plugin folder that is not the one of HEAD: an edited, extra,
  missing or newly executable file and an extra link;
- the identity and the text arguments are refused before anything of the checkout is read;
- the identity is read from the two git author variables, and from nothing else.

Mutation check: `--open-pr` refused after the commit is built, an identity that falls back to a
constant, `--reason` accepted together with `--auto`, a parent other than HEAD, a
configuration read from the working tree, a move of an uncommitted plugin folder and an identity
read after git has started each turn a test red.
"""

import json
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest
from typer.testing import CliRunner, Result

from tests.market import oracles
from tests.market.support import fixtures, gitrepo, prworld
from yakiire.core.errors import YakiireError
from yakiire.core.folderhash import MAX_FILE_BYTES
from yakiire.market.area import parse_retired
from yakiire.market.config_hash import config_sha256
from yakiire.market.config_load import load_config
from yakiire.market.gitrunner import SubprocessGit
from yakiire.marketcli import identity, ports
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
AUTHOR: Final = "Ada Lovelace"
EMAIL: Final = "ada@example.invalid"
CONFIG: Final = "yakiire.market.yaml"
DOMAIN_PLUGIN: Final = "plugins/domain/data/data-analyst"
CORE_PLUGIN: Final = "plugins/core/data-analyst"
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
PASS_SIGNALS: Final = SIGNALS / "data-analyst-pass.json"
FAIL_SIGNALS: Final = SIGNALS / "data-analyst-fail-error.json"
CHECKOUT_HASH: Final = oracles.HASH_PREFIX + oracles.DATA_ANALYST_RUN_SH_0644_HASH
REFUSED: Final = "error: not available in this build: "
UP_BRANCH: Final = "yakiire/graduate-data-analyst-domain-to-core"
DOWN_BRANCH: Final = "yakiire/demote-data-analyst-core-to-domain"


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(ports, "_now", lambda: NOW)


@pytest.fixture
def author(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_AUTHOR_NAME", AUTHOR)
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", EMAIL)


@dataclass(frozen=True)
class Checkout:
    """A working tree with its repository as `.git`; `head` has one parent."""

    root: Path
    repo: gitrepo.Repo
    head: str


def _fixture_files() -> dict[str, bytes]:
    return {
        path.relative_to(oracles.FIXTURE_ROOT).as_posix(): path.read_bytes()
        for path in sorted(oracles.FIXTURE_ROOT.rglob("*"))
        if path.is_file()
    }


def _checkout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    core: bool = False,
    executable: tuple[str, ...] = (),
) -> Checkout:
    """The market-min tree as a checkout; with `core` data-analyst sits in the core tier."""
    files = _fixture_files()
    if core:
        files = {path.replace(DOMAIN_PLUGIN, CORE_PLUGIN): data for path, data in files.items()}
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
    return Checkout(root, replace(bare, git_dir=root / ".git"), head)


def _objects(checkout: Checkout) -> set[str]:
    folder = checkout.repo.git_dir / "objects"
    return {path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file()}


def _refs_and_files(checkout: Checkout) -> dict[str, bytes]:
    """Every file of the checkout but the object database: the refs, HEAD and the tree."""
    return {
        path.relative_to(checkout.root).as_posix(): path.read_bytes()
        for path in checkout.root.rglob("*")
        if path.is_file() and not path.is_relative_to(checkout.repo.git_dir / "objects")
    }


def _git(checkout: Checkout) -> SubprocessGit:
    return SubprocessGit(checkout.repo.git_dir, env=checkout.repo.env)


def _paths(checkout: Checkout, ref: str) -> set[str]:
    return {entry.path for entry in _git(checkout).ls_tree(ref)}


def _read(checkout: Checkout, ref: str, path: str) -> bytes:
    return _git(checkout).show(ref, path, max_bytes=1_000_000)


def _commit_text(checkout: Checkout, commit: str) -> str:
    return gitrepo.git_ok(checkout.repo, ["cat-file", "-p", "--", commit]).decode("utf-8")


def _run(checkout: Checkout, *words: str) -> Result:
    return runner.invoke(market_app, [*words, "--root", str(checkout.root)])


def _graduate(checkout: Checkout, signals: Path | None = None, *extra: str) -> Result:
    given = signals or _measured(checkout.root.parent)
    words = ("graduate", "data-analyst", "--to", "core", "--signals-file", str(given))
    return _run(checkout, *words, *extra)


def _printed_commit(result: Result, branch: str) -> str:
    """The commit id of the three lines a move prints, which are checked whole."""
    assert result.exit_code == 0, result.output
    commit = result.stdout.splitlines()[0].removeprefix("commit: ")
    assert result.stdout == (
        f"commit: {commit}\nbranch: {branch}\nrun: git branch {branch} {commit}\n"
    )
    assert result.stderr == ""
    return commit


def _moved(paths: set[str], source: str, target: str) -> set[str]:
    return {path.replace(source + "/", target + "/") for path in paths}


def _measured(folder: Path, signals: Path = PASS_SIGNALS, **changes: Any) -> Path:
    """A copy of `signals`, written into `folder`, that names the default checkout's hash."""
    data = json.loads(signals.read_text(encoding="utf-8"))
    data = {**data, "content_hash": CHECKOUT_HASH, **changes}
    path = folder / f"measured-{signals.name}"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# --- graduate -----------------------------------------------------------------------------------


def test_graduate_writes_one_commit_on_head_and_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, author: None
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    before = _refs_and_files(checkout)

    commit = _printed_commit(_graduate(checkout), UP_BRANCH)

    assert _refs_and_files(checkout) == before
    text = _commit_text(checkout, commit)
    assert [line for line in text.splitlines() if line.startswith("parent ")] == [
        f"parent {checkout.head}"
    ]
    assert f"author {AUTHOR} <{EMAIL}> " in text
    assert f"committer {AUTHOR} <{EMAIL}> " in text
    evidence = "graduations/data-analyst/2026-12-20-domain-to-core.json"
    old = _paths(checkout, checkout.head)
    assert _paths(checkout, commit) == _moved(old, DOMAIN_PLUGIN, CORE_PLUGIN) | {evidence}
    assert json.loads(_read(checkout, commit, evidence))["passed"] is True


def test_the_configuration_of_head_judges_the_move_not_the_edited_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, author: None
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    at_head = config_sha256(load_config(checkout.root))
    config = checkout.root / CONFIG
    text = config.read_text(encoding="utf-8")
    config.write_text(
        text.replace("allow_code_components: false}", "allow_code_components: true}"),
        encoding="utf-8",
    )
    assert config_sha256(load_config(checkout.root)) != at_head

    commit = _printed_commit(_graduate(checkout), UP_BRANCH)

    evidence = "graduations/data-analyst/2026-12-20-domain-to-core.json"
    recorded = json.loads(_read(checkout, commit, evidence))["config_sha256"]
    assert recorded.removeprefix("sha256:") == at_head.removeprefix("sha256:")


def test_a_failed_gate_exits_1_names_the_row_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, author: None
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    objects = _objects(checkout)

    result = _graduate(checkout, _measured(tmp_path, FAIL_SIGNALS))

    assert result.exit_code == 1, result.output
    assert result.stdout == ""
    assert result.stderr == "error: the graduation gates did not pass: C7\n"
    assert _objects(checkout) == objects


def test_a_plugin_that_cannot_move_up_is_refused_not_failed_on_its_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, author: None
) -> None:
    checkout = _checkout(tmp_path, monkeypatch, core=True)
    objects = _objects(checkout)

    result = _graduate(checkout, FAIL_SIGNALS)

    assert (result.exit_code, result.stderr) == (2, "error: a graduation moves a plugin up\n")
    assert _objects(checkout) == objects


PASSING: Final = ("data-analyst", "--to", "core", "--signals-file", str(PASS_SIGNALS))


@pytest.mark.parametrize(
    ("words", "message"),
    [
        ((*PASSING, "--open-pr"), REFUSED + "opening a pull request\n"),
        (
            ("data-analyst", "--to", "always-on", "--signals-file", str(PASS_SIGNALS)),
            REFUSED + "the always-on budget input\n",
        ),
        (("data-analyst", "--to", "core"), REFUSED + "live signals\n"),
        (
            ("data-analyst", "--signals-file", str(PASS_SIGNALS)),
            "error: --to is needed: core or always-on\n",
        ),
        (
            ("data-analyst", "--to", "domain", "--signals-file", str(PASS_SIGNALS)),
            "error: --to must be core or always-on\n",
        ),
        ((*PASSING, "--area", "data"), "error: --area is only for a move into the domain tier\n"),
    ],
)
def test_graduate_refuses_before_any_object_is_written(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    author: None,
    words: tuple[str, ...],
    message: str,
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    objects = _objects(checkout)

    result = _run(checkout, "graduate", *words)

    assert (result.exit_code, result.stdout, result.stderr) == (2, "", message)
    assert _objects(checkout) == objects


@pytest.mark.parametrize(
    ("words", "message"),
    [
        (("x", "--to", "domain", "--open-pr"), "error: --to must be core or always-on\n"),
        (("x", "--to", "always-on", "--open-pr"), REFUSED + "opening a pull request\n"),
        (("x", "--to", "always-on"), REFUSED + "the always-on budget input\n"),
        (("x", "--to", "core"), REFUSED + "live signals\n"),
    ],
)
def test_the_refusals_keep_their_order(
    tmp_path: Path, words: tuple[str, ...], message: str
) -> None:
    result = runner.invoke(market_app, ["graduate", *words, "--root", str(tmp_path / "none")])
    assert (result.exit_code, result.stderr) == (2, message)


# --- the identity -------------------------------------------------------------------------------

BOTH: Final = "GIT_AUTHOR_NAME and GIT_AUTHOR_EMAIL"
MOVES: Final = (
    ("graduate", *PASSING),
    (
        "demote",
        "data-analyst",
        "--to",
        "domain",
        "--area",
        "data",
        "--reason",
        "r",
        "--signals-file",
        str(PASS_SIGNALS),
    ),
    ("retire", "data-analyst", "--reason", "r"),
)


@pytest.mark.parametrize("words", MOVES)
@pytest.mark.parametrize(
    "given",
    [
        {},
        {"GIT_AUTHOR_NAME": AUTHOR},
        {"GIT_AUTHOR_EMAIL": EMAIL},
        {"GIT_AUTHOR_NAME": AUTHOR, "GIT_AUTHOR_EMAIL": "  "},
        {"GIT_AUTHOR_NAME": "Ada <x>", "GIT_AUTHOR_EMAIL": EMAIL},
        {"GIT_AUTHOR_NAME": "Ada\nLovelace", "GIT_AUTHOR_EMAIL": EMAIL},
    ],
)
def test_no_move_is_written_without_an_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    words: tuple[str, ...],
    given: Mapping[str, str],
) -> None:
    checkout = _checkout(tmp_path, monkeypatch, core=words[0] == "demote")
    for name, value in given.items():
        monkeypatch.setenv(name, value)
    objects = _objects(checkout)

    result = _run(checkout, *words)

    assert result.exit_code == 2, result.output
    assert result.stderr.startswith(f"error: a commit needs an author: set {BOTH}")
    assert _objects(checkout) == objects


def test_the_identity_is_read_from_the_two_author_variables() -> None:
    source = {"GIT_AUTHOR_NAME": AUTHOR, "GIT_AUTHOR_EMAIL": EMAIL, "GIT_COMMITTER_NAME": "x"}
    found = identity.identity_from_env(source)
    assert (found.name, found.email) == (AUTHOR, EMAIL)
    with pytest.raises(YakiireError, match=BOTH) as refused:
        identity.identity_from_env({"GIT_COMMITTER_NAME": "x", "EMAIL": EMAIL})
    assert refused.value.exit_code == 2


def test_the_identity_defaults_to_the_environment(author: None) -> None:
    found = identity.identity_from_env()
    assert (found.name, found.email) == (AUTHOR, EMAIL)


# --- demote -------------------------------------------------------------------------------------

DOWN: Final = ("demote", "data-analyst", "--to", "domain", "--area", "data")


def test_a_manual_demotion_moves_the_plugin_back_into_its_area(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, author: None
) -> None:
    checkout = _checkout(tmp_path, monkeypatch, core=True)
    before = _refs_and_files(checkout)

    signals = str(_measured(tmp_path))
    result = _run(checkout, *DOWN, "--reason", "owner left", "--signals-file", signals)
    commit = _printed_commit(result, DOWN_BRANCH)

    assert _refs_and_files(checkout) == before
    assert f"parent {checkout.head}\n" in _commit_text(checkout, commit)
    evidence = "graduations/data-analyst/2026-12-20-core-to-domain.json"
    old = _paths(checkout, checkout.head)
    assert _paths(checkout, commit) == _moved(old, CORE_PLUGIN, DOMAIN_PLUGIN) | {evidence}
    assert json.loads(_read(checkout, commit, evidence))["reason"] == "owner left"


def test_an_automatic_demotion_needs_a_fired_trigger(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, author: None
) -> None:
    checkout = _checkout(tmp_path, monkeypatch, core=True)
    objects = _objects(checkout)

    quiet = _run(checkout, *DOWN, "--auto", "--signals-file", str(_measured(tmp_path)))

    assert (quiet.exit_code, quiet.stderr) == (2, "error: no trigger fired\n")
    assert _objects(checkout) == objects

    failing = _measured(tmp_path, errors={"invocations": 100, "failed": 90})
    fired = _run(checkout, *DOWN, "--auto", "--signals-file", str(failing))
    commit = _printed_commit(fired, DOWN_BRANCH)
    assert f"{DOMAIN_PLUGIN}/.claude-plugin/plugin.json" in _paths(checkout, commit)


DOWN_SIGNALS: Final = ("--signals-file", str(PASS_SIGNALS))
ONE_OF: Final = "error: give --reason or --auto, exactly one of the two\n"


@pytest.mark.parametrize(
    ("words", "message"),
    [
        ((*DOWN[1:], *DOWN_SIGNALS), ONE_OF),
        ((*DOWN[1:], "--reason", "r", "--auto", *DOWN_SIGNALS), ONE_OF),
        (("data-analyst", "--auto", *DOWN_SIGNALS), "error: --to is needed: domain or core\n"),
        (
            ("data-analyst", "--to", "always-on", "--auto", *DOWN_SIGNALS),
            "error: --to must be domain or core\n",
        ),
        (
            ("data-analyst", "--to", "domain", "--auto", *DOWN_SIGNALS),
            "error: --area is needed with --to domain\n",
        ),
        (
            ("data-analyst", "--to", "core", "--area", "data", "--auto", *DOWN_SIGNALS),
            "error: --area is only for a move into the domain tier\n",
        ),
        ((*DOWN[1:], "--auto"), REFUSED + "live signals\n"),
    ],
)
def test_demote_refuses_before_any_object_is_written(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    author: None,
    words: tuple[str, ...],
    message: str,
) -> None:
    checkout = _checkout(tmp_path, monkeypatch, core=True)
    objects = _objects(checkout)

    result = _run(checkout, "demote", *words)

    assert (result.exit_code, result.stdout, result.stderr) == (2, "", message)
    assert _objects(checkout) == objects


# --- retire -------------------------------------------------------------------------------------


def test_retire_writes_a_commit_that_holds_the_tombstone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, author: None
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    before = _refs_and_files(checkout)

    result = _run(
        checkout, "retire", "data-analyst", "--reason", "replaced", "--replaced-by", "pr-tools"
    )
    commit = _printed_commit(result, "yakiire/retire-data-analyst")

    assert _refs_and_files(checkout) == before
    assert f"parent {checkout.head}\n" in _commit_text(checkout, commit)
    assert not any(path.startswith(DOMAIN_PLUGIN) for path in _paths(checkout, commit))
    (entry,) = parse_retired(_read(checkout, commit, "retired.yaml").decode("utf-8"))
    assert (entry.name, entry.reason, entry.replaced_by) == ("data-analyst", "replaced", "pr-tools")
    assert entry.retired_at == NOW.date()


def test_retire_needs_a_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, author: None
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)
    objects = _objects(checkout)

    result = _run(checkout, "retire", "data-analyst")

    assert (result.exit_code, result.stderr) == (2, "error: --reason is needed\n")
    assert _objects(checkout) == objects


# --- the folder that is hashed is the folder that is moved ---------------------------------------

SKILL: Final = "skills/run-query/SKILL.md"
SCRIPT: Final = "skills/run-query/scripts/run.sh"
MISMATCH: Final = "error: the plugin folder does not match HEAD: "
COMMIT_FIRST: Final = "; commit the change or remove the file first\n"


def _edit(folder: Path) -> None:
    with (folder / SKILL).open("ab") as file:
        file.write(b"one more line\n")


def _add_finder_file(folder: Path) -> None:
    (folder / "skills" / ".DS_Store").write_bytes(b"\x00\x01")


def _remove(folder: Path) -> None:
    (folder / SCRIPT).unlink()


def _make_executable(folder: Path) -> None:
    (folder / SCRIPT).chmod(0o755)


def _add_link(folder: Path) -> None:
    (folder / "skills" / "other").symlink_to("run-query")


@pytest.mark.parametrize(
    ("change", "path", "what"),
    [
        (_edit, SKILL, "differs from HEAD"),
        (_add_finder_file, "skills/.DS_Store", "is not in HEAD"),
        (_remove, SCRIPT, "is missing from the folder"),
        (_make_executable, SCRIPT, "differs from HEAD"),
        (_add_link, "skills/other", "is not in HEAD"),
    ],
)
@pytest.mark.parametrize("command", ["graduate", "demote"])
def test_a_move_of_an_uncommitted_plugin_folder_writes_no_object(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    author: None,
    command: str,
    change: Callable[[Path], None],
    path: str,
    what: str,
) -> None:
    down = command == "demote"
    checkout = _checkout(tmp_path, monkeypatch, core=down)
    folder = CORE_PLUGIN if down else DOMAIN_PLUGIN
    change(checkout.root / folder)
    objects = _objects(checkout)

    words = (*DOWN, "--reason", "r", *DOWN_SIGNALS) if down else ("graduate", *PASSING)
    result = _run(checkout, *words)

    message = f"{MISMATCH}{folder}/{path} {what}{COMMIT_FIRST}"
    assert (result.exit_code, result.stdout, result.stderr) == (2, "", message)
    assert _objects(checkout) == objects


OVERSIZE: Final = MAX_FILE_BYTES + 1
UNHASHABLE: Final = "error: the plugin folder cannot be hashed: file_too_large: "


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("big.bin", f"skills/big.bin is {OVERSIZE} bytes"),
        ("big\t.bin", f"'skills/big\\t.bin is {OVERSIZE} bytes'"),
    ],
)
@pytest.mark.parametrize("command", ["graduate", "demote"])
def test_a_plugin_folder_that_cannot_be_hashed_is_a_refusal_not_a_failed_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    author: None,
    command: str,
    name: str,
    shown: str,
) -> None:
    down = command == "demote"
    checkout = _checkout(tmp_path, monkeypatch, core=down)
    folder = checkout.root / (CORE_PLUGIN if down else DOMAIN_PLUGIN)
    with (folder / "skills" / name).open("wb") as file:
        file.truncate(OVERSIZE)
    objects = _objects(checkout)

    words = (*DOWN, "--reason", "r", *DOWN_SIGNALS) if down else ("graduate", *PASSING)
    result = _run(checkout, *words)

    message = f"{UNHASHABLE}{shown}\n"
    assert (result.exit_code, result.stdout, result.stderr) == (2, "", message)
    assert _objects(checkout) == objects


def test_a_committed_executable_file_does_not_stop_a_move(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, author: None
) -> None:
    script = f"{DOMAIN_PLUGIN}/{SCRIPT}"
    checkout = _checkout(tmp_path, monkeypatch, executable=(script,))

    commit = _printed_commit(_graduate(checkout, PASS_SIGNALS), UP_BRANCH)

    assert f"{CORE_PLUGIN}/{SCRIPT}" in _paths(checkout, commit)


# --- what is refused before the checkout is read ------------------------------------------------

NO_AUTHOR: Final = f"error: a commit needs an author: set {BOTH}"


@pytest.mark.parametrize("words", MOVES)
def test_the_identity_is_refused_before_anything_is_read(
    tmp_path: Path, words: tuple[str, ...]
) -> None:
    result = runner.invoke(market_app, [*words, "--root", str(tmp_path / "none")])

    assert result.exit_code == 2, result.output
    assert result.stderr.startswith(NO_AUTHOR)


def test_demote_asks_for_the_signals_file_before_the_identity(tmp_path: Path) -> None:
    result = runner.invoke(market_app, [*DOWN, "--auto", "--root", str(tmp_path / "none")])

    assert (result.exit_code, result.stderr) == (2, REFUSED + "live signals\n")


LONGEST: Final = "x" * 280
BAD_REASON: Final = "error: reason must be printable text of 1 to 280 characters\n"
BAD_NAME: Final = "error: replaced_by must be a kebab-case plugin name\n"
RETIRE: Final = ("retire", "data-analyst", "--reason")


@pytest.mark.parametrize(
    ("words", "message"),
    [
        ((*DOWN, "--reason", "  ", *DOWN_SIGNALS), BAD_REASON),
        ((*DOWN, "--reason", LONGEST + "x", *DOWN_SIGNALS), BAD_REASON),
        ((*DOWN, "--reason", "a\tb", *DOWN_SIGNALS), BAD_REASON),
        ((*RETIRE, ""), BAD_REASON),
        ((*RETIRE, LONGEST + "x"), BAD_REASON),
        ((*RETIRE, "r", "--replaced-by", "Pr Tools"), BAD_NAME),
        ((*RETIRE, "r", "--replaced-by", "x" * 100), BAD_NAME),
        (
            (*RETIRE, "r", "--replaced-by", "data-analyst"),
            "error: a plugin cannot be replaced by itself\n",
        ),
    ],
)
def test_the_text_arguments_are_checked_before_anything_is_read(
    tmp_path: Path, author: None, words: tuple[str, ...], message: str
) -> None:
    result = runner.invoke(market_app, [*words, "--root", str(tmp_path / "none")])

    assert (result.exit_code, result.stdout, result.stderr) == (2, "", message)


def test_the_longest_reason_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, author: None
) -> None:
    checkout = _checkout(tmp_path, monkeypatch)

    _printed_commit(_run(checkout, *RETIRE, LONGEST), "yakiire/retire-data-analyst")

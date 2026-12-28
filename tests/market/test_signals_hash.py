"""A signals file is judged only against the content it names.

`market gates`, `graduate`, `demote` (by hand and automatic) and `score` refuse a signals file whose
`content_hash` is not the hash of the content they judge, and so do `score_week` and the
`gates --all` scan of the library: exit 2, nothing on stdout, nothing written, no id used. The
message names that content (the plugin folder, or for `score` and the scan the newest stored
release), says to copy only the 64 hex characters of `yakiire scan hash` and does not repeat the
hash found in the file. A file that names the right hash is judged as before.

Mutation check: the file's hash replaced by the plugin's in either path, a comparison made after a
score row is written and a message that repeats the file's hash each turn a test red.
"""

import json
from dataclasses import replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Final

import pytest
from typer.testing import CliRunner, Result

from tests.market import oracles
from tests.market import test_cli_moves as moves
from tests.market import test_cli_store as store
from tests.market.support import fixtures, m3db, m3world, prworld
from yakiire.cli import app
from yakiire.market.config_load import load_config
from yakiire.market.errors import SignalsUnavailable, exit_code_of
from yakiire.market.gate_models import GateEvidence
from yakiire.market.score_run import gates_scan, score_week
from yakiire.market.sync import sync_projection
from yakiire.marketcli import inputs, ports
from yakiire.marketcli.app import market_app

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

runner = CliRunner()

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
NOW_TEXT: Final = "2026-12-20T00:00:00Z"
PASS_SIGNALS: Final = oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json"
MATCHING: Final = oracles.PLUGIN_HASHES_PREFIXED["data-analyst"]
OTHER: Final = "sha256:" + "0" * 64
SKILL: Final = "plugins/domain/data/data-analyst/skills/run-query/SKILL.md"
REFUSAL: Final = (
    "error: signals unavailable from: the signals file (it is about other content than {}; "
    "measure that content and write sha256: followed by the 64 hex characters that yakiire "
    "scan hash prints first for {}; copy only those, not the file and byte counts)\n"
)
FOLDER_REFUSAL: Final = REFUSAL.format("the plugin folder holds", "the plugin folder")
RELEASE_REFUSAL: Final = REFUSAL.format(
    "the newest stored release of the plugin holds",
    "the plugin folder as that release holds it",
)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in moves.CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setattr(ports, "_now", lambda: NOW)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return prworld.copy_fixture(tmp_path / "market", "market-min")


def _signals(tmp_path: Path, content_hash: str) -> Path:
    """The passing signals file, naming `content_hash`."""
    data = json.loads(PASS_SIGNALS.read_text(encoding="utf-8"))
    path = tmp_path / "signals.json"
    path.write_text(json.dumps({**data, "content_hash": content_hash}), encoding="utf-8")
    return path


def _gates(root: Path, signals: Path) -> Result:
    words = ["gates", "data-analyst", "--to", "core", "--signals-file", str(signals)]
    return runner.invoke(market_app, [*words, "--now", NOW_TEXT, "--root", str(root)])


def _assert_refused(result: Result, found_in_file: str, message: str = FOLDER_REFUSAL) -> None:
    assert (result.exit_code, result.stdout, result.stderr) == (2, "", message)
    assert found_in_file.removeprefix("sha256:") not in result.output


def test_gates_refuses_a_file_that_names_other_content(root: Path, tmp_path: Path) -> None:
    _assert_refused(_gates(root, _signals(tmp_path, OTHER)), OTHER)


def test_gates_refuses_an_edited_plugin_until_the_file_names_the_new_hash(
    root: Path, tmp_path: Path
) -> None:
    skill = root / SKILL
    skill.write_bytes(skill.read_bytes() + b"\nOne more line.\n")

    _assert_refused(_gates(root, PASS_SIGNALS), MATCHING)

    printed = runner.invoke(app, ["scan", "hash", str(skill.parents[2])])
    assert printed.exit_code == 0, printed.output
    digest = printed.stdout.split()[0]
    assert len(digest) == 64
    named = _gates(root, _signals(tmp_path, "sha256:" + digest))
    assert named.exit_code == 0, named.output


@pytest.mark.git
@pytest.mark.parametrize(
    ("words", "core"),
    [
        (("graduate", "data-analyst", "--to", "core"), False),
        ((*moves.DOWN, "--reason", "owner left"), True),
        ((*moves.DOWN, "--auto"), True),
    ],
    ids=["graduate", "demote by hand", "automatic demote"],
)
def test_a_move_refuses_a_file_that_names_other_content_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, words: tuple[str, ...], core: bool
) -> None:
    monkeypatch.setenv("GIT_AUTHOR_NAME", "Ada Lovelace")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "ada@example.invalid")
    checkout = moves._checkout(tmp_path, monkeypatch, core=core)
    objects, held = moves._objects(checkout), moves._refs_and_files(checkout)

    result = moves._run(checkout, *words, "--signals-file", str(_signals(tmp_path, OTHER)))

    _assert_refused(result, OTHER)
    assert moves._objects(checkout) == objects
    assert moves._refs_and_files(checkout) == held


@pytest.mark.git
def test_score_refuses_a_file_that_names_other_content_than_the_release(
    tmp_path: Path, root: Path
) -> None:
    home = tmp_path / "state"
    # the stored release holds another hash than the one the signals file names
    database = store._synced(tmp_path, home, m3world.data_analyst())

    result = store._score(root, home, "--signals-file", str(PASS_SIGNALS))

    _assert_refused(result, MATCHING, RELEASE_REFUSAL)
    assert store._rows(database) == []


class _HashSource:
    """A signal source that names, for each plugin, the content hash it was given."""

    def __init__(self, hashes: dict[str, str]) -> None:
        self._hashes = hashes
        self._base = inputs.read_signals(PASS_SIGNALS)

    def gate_evidence(self, plugin: str, version: str, *, now: datetime) -> GateEvidence:
        return replace(
            self._base, plugin=plugin, version=version, content_hash=self._hashes[plugin]
        )


@pytest.mark.parametrize("which", ["score", "scan"])
def test_one_plugin_with_other_content_stops_the_whole_walk_before_any_write(which: str) -> None:
    plugins = [m3world.make_plugin("alpha"), m3world.make_plugin("bravo")]
    conn = m3db.open_memory_db()
    ids = m3world.FakeIds()
    index = m3world.make_index(plugins=plugins, generated_at="2026-12-01T00:00:00Z")
    sync_projection(conn, index, now=m3world.FIXED_NOW, new_id=ids)
    before, used = m3db.table_rows(conn), ids.calls
    source = _HashSource({"alpha": plugins[0].content_hash, "bravo": OTHER})
    cfg = load_config(oracles.FIXTURE_ROOT)

    with pytest.raises(SignalsUnavailable) as caught:
        if which == "score":
            score_week(conn, cfg, source, week_start=date(2026, 12, 16), now=NOW, new_id=ids)
        else:
            gates_scan(conn, cfg, source, now=NOW)

    assert exit_code_of(caught.value) == 2
    assert f"error: {caught.value}\n" == RELEASE_REFUSAL
    assert (m3db.table_rows(conn), ids.calls) == (before, used)
    conn.close()

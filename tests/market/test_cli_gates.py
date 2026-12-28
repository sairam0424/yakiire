"""`market gates`, run on `market_app` over a copy of the market-min fixture.

The signals files are the ones of the fixture, and the configuration, the discovery and the core
hasher are the real ones; only the clock of the command ports is replaced. What is pinned:

- the text is the gate line and the RESULT line of the library, with the digest the evidence file
  of a graduation at the same instant would carry; exit 0 for a pass and 1 for a fail;
- `--json` prints the result model;
- the content hash a file names has to be the one of the plugin, and the current tier comes from
  the plugin, never from the signals file;
- a file about another plugin, version or content is refused;
- a usage error and a missing capability are refused before anything is read, so nothing is
  written and no FAIL row is shown.

Mutation check: a fail that exits 0, a `--to` that is not required, a file that names other content
and is judged all the same, an always-on target that is evaluated and a file source that answers
for any plugin each turn a test red.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest
from typer.testing import CliRunner, Result

from tests.market import oracles
from tests.market.support import fixtures, prworld
from yakiire.market.config_hash import config_sha256
from yakiire.market.config_load import load_config
from yakiire.market.errors import SignalsUnavailable
from yakiire.market.evidence_write import render_evidence_file
from yakiire.market.gate_evidence import build_graduation_payload
from yakiire.market.gates import evaluate_gates
from yakiire.market.gates_render import render_gate_lines
from yakiire.market.models import Tier
from yakiire.market.signals import parse_gate_evidence
from yakiire.marketcli import inputs, ports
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
NOW_TEXT: Final = "2026-12-20T00:00:00Z"
NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
SIGNALS: Final = oracles.FIXTURE_ROOT / "signals"
PASS_SIGNALS: Final = SIGNALS / "data-analyst-pass.json"
FAIL_SIGNALS: Final = SIGNALS / "data-analyst-fail-error.json"
SPEC_CELLS: Final = (
    "C1 age_days PASS 49 >=28 | C2 soak_days PASS 19 >=14 | C3 eval PASS 20/20 lb95=0.8389 | "
)
REFUSED: Final = "error: not available in this build: "


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return prworld.copy_fixture(tmp_path / "market", "market-min")


def _gates(root: Path, *args: str) -> Result:
    return runner.invoke(market_app, ["gates", *args, "--root", str(root)])


def _judge(root: Path, signals: Path = PASS_SIGNALS, *extra: str) -> Result:
    words = ("data-analyst", "--to", "core", "--signals-file", str(signals), "--now", NOW_TEXT)
    return _gates(root, *words, *extra)


def _expected(root: Path, signals: Path) -> str:
    """What the library prints for a file whose hash and tier are the ones of the plugin."""
    cfg = load_config(root)
    ev = parse_gate_evidence(signals.read_bytes())
    result = evaluate_gates(Tier.CORE, ev, cfg, now=NOW)
    payload = build_graduation_payload(
        result, ev, config_sha256=config_sha256(cfg), evaluated_at=NOW_TEXT
    )
    digest = render_evidence_file(payload).sha256
    return render_gate_lines(result, evidence_sha256=digest) + "\n"


def _altered(tmp_path: Path, **changes: Any) -> Path:
    data = {**json.loads(PASS_SIGNALS.read_text(encoding="utf-8")), **changes}
    path = tmp_path / "altered.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _files(folder: Path) -> dict[str, bytes]:
    return {
        path.relative_to(folder).as_posix(): path.read_bytes()
        for path in folder.rglob("*")
        if path.is_file()
    }


def test_passing_signals_print_the_gate_lines_and_exit_0(root: Path) -> None:
    before = _files(root)
    result = _judge(root)
    assert result.exit_code == 0, result.output
    assert result.stdout == _expected(root, PASS_SIGNALS)
    gate_line, result_line = result.stdout.splitlines()
    assert gate_line.startswith(SPEC_CELLS)
    assert result_line.startswith("RESULT PASS 12/12 quality=0.8076 evidence_sha256=")
    assert _files(root) == before


def test_failing_signals_print_the_failed_row_and_exit_1(root: Path) -> None:
    result = _judge(root, FAIL_SIGNALS)
    assert result.exit_code == 1, result.output
    assert result.stdout == _expected(root, FAIL_SIGNALS)
    assert "C7 error FAIL" in result.stdout
    assert "RESULT FAIL 11/12 quality=0.8058" in result.stdout


def test_without_now_the_clock_of_the_ports_is_used(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ports, "_now", lambda: NOW.replace(microsecond=5))
    result = _gates(root, "data-analyst", "--to", "core", "--signals-file", str(PASS_SIGNALS))
    assert result.exit_code == 0, result.output
    assert result.stdout == _expected(root, PASS_SIGNALS)


@pytest.mark.parametrize(("signals", "code"), [(PASS_SIGNALS, 0), (FAIL_SIGNALS, 1)])
def test_json_prints_the_result_model(root: Path, signals: Path, code: int) -> None:
    result = _judge(root, signals, "--json")
    assert result.exit_code == code, result.output
    model = json.loads(result.stdout)
    assert sorted(model) == ["kind", "outcome", "passed", "quality", "rows", "target"]
    assert (model["kind"], model["target"]) == ("graduation", "core")
    assert model["passed"] is (code == 0)
    assert model["outcome"] == ("pass" if code == 0 else "fail")
    assert [row["id"] for row in model["rows"]] == [f"C{number}" for number in range(1, 13)]
    assert sorted(model["rows"][0]) == ["id", "name", "observed", "passed", "threshold"]
    assert model["quality"]["provisional"] is False


def test_the_content_hash_and_the_tier_come_from_the_plugin(root: Path, tmp_path: Path) -> None:
    result = _judge(root, _altered(tmp_path, current_tier="core"))
    assert result.exit_code == 0, result.output
    assert result.stdout == _expected(root, PASS_SIGNALS)

    other = _judge(root, _altered(tmp_path, content_hash="sha256:" + "0" * 64))
    assert other.exit_code == 2, other.output
    assert other.stdout == ""
    assert other.stderr.startswith("error: signals unavailable from: ")


@pytest.mark.parametrize("changes", [{"plugin": "pr-tools"}, {"version": "0.3.1"}])
def test_signals_about_another_plugin_or_version_are_refused(
    root: Path, tmp_path: Path, changes: dict[str, str]
) -> None:
    result = _judge(root, _altered(tmp_path, **changes))
    assert result.exit_code == 2, result.output
    assert result.stdout == ""
    assert result.stderr.startswith("error: signals unavailable from: ")


def test_the_file_source_answers_for_its_plugin_and_version_only() -> None:
    evidence = parse_gate_evidence(PASS_SIGNALS.read_bytes())
    source = inputs.FileSignalSource(evidence)
    assert source.gate_evidence("data-analyst", "0.3.0", now=NOW) == evidence
    for plugin, version in (("pr-tools", "0.3.0"), ("data-analyst", "9.9.9")):
        with pytest.raises(SignalsUnavailable):
            source.gate_evidence(plugin, version, now=NOW)


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("--all",), "a gates scan needs live signals"),
        (("--all", "--signals-file", "absent.json"), "a gates scan needs live signals"),
        (("data-analyst", "--to", "core"), "live signals"),
        (
            ("data-analyst", "--to", "always-on", "--signals-file", "absent.json"),
            "the always-on budget input",
        ),
    ],
)
def test_a_missing_capability_is_refused_before_anything_is_read(
    tmp_path: Path, args: tuple[str, ...], message: str
) -> None:
    result = _gates(tmp_path / "no-marketplace", *args)
    assert result.exit_code == 2, result.output
    assert result.stdout == ""
    assert result.stderr == f"{REFUSED}{message}\n"


@pytest.mark.parametrize(
    ("args", "word"),
    [
        ((), "--all"),
        (("data-analyst", "--all", "--to", "core"), "--all"),
        (("data-analyst", "--signals-file", "absent.json"), "--to"),
        (("out.json", "--json"), "--to"),
        (("data-analyst", "--to", "domain", "--signals-file", "absent.json"), "--to"),
        (
            ("data-analyst", "--to", "core", "--signals-file", "absent.json", "--now", "soon"),
            "--now",
        ),
    ],
)
def test_a_usage_error_reads_and_creates_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: tuple[str, ...], word: str
) -> None:
    monkeypatch.chdir(tmp_path)
    result = _gates(tmp_path / "no-marketplace", *args)
    assert result.exit_code == 2, result.output
    assert result.stdout == ""
    assert result.stderr.startswith("error: ")
    assert word in result.stderr
    assert list(tmp_path.iterdir()) == []


def test_an_unknown_plugin_is_refused(root: Path) -> None:
    result = _gates(root, "nope", "--to", "core", "--signals-file", str(PASS_SIGNALS))
    assert result.exit_code == 2, result.output
    assert result.stderr == "error: no plugin named nope in this marketplace\n"


def test_a_signals_file_that_is_missing_or_a_link_is_refused(root: Path, tmp_path: Path) -> None:
    link = tmp_path / "link.json"
    link.symlink_to(PASS_SIGNALS)
    for path, problem in (
        (tmp_path / "absent.json", "file does not exist"),
        (link, "file is not a regular file"),
    ):
        result = _judge(root, path)
        assert result.exit_code == 2, result.output
        assert result.stdout == ""
        assert result.stderr == f"error: signals file: {problem}\n"

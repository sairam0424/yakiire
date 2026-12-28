"""CT-10, events: every lane emits only catalogued names, with the catalogued payload keys.

`CATALOGUE` is the event catalogue for the lanes that exist, with the payload keys; of the install
lane the names alone are listed here. The names are compared with the event names of three or
more parts written in `src`, the keys with the tables the market and security lanes declare and
with what one smoke over
the lanes really emits: `market.*` read from its outbox, `lint.*`, `security.*` and `telemetry.*`
taken at the sinks. No consumer cursor is made, and neither `lock revoke` nor a gate that only asks
emits anything.
"""

import ast
import json
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from typing import Final

import pytest

from tests.contracts import w2_ct_world as world
from tests.market.support import fixtures
from tests.support.paths import REPO_ROOT
from tests.support.trees import write_tree
from yakiire.core import events as core_events
from yakiire.core.lint.engine import lint_paths
from yakiire.core.lint.models import LintContext
from yakiire.install import bus_events
from yakiire.install.events import EVENT_KINDS
from yakiire.market import events as market_events
from yakiire.supplychain import events as security_events

no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

CATALOGUE: Final = {
    name: frozenset(keys.split())
    for name, keys in {
        "lint.report.ready": (
            "schema ruleset_version generated_at tier targets coverage skills gate_failed errors"
            " warnings infos internal_errors"
        ),
        "lint.gate.failed": "path tier blocking",
        "market.release.published": "release_id source_commit index_sha256 plugin_count",
        "market.plugin.version_published": "plugin version content_hash tier tag",
        "market.tier.changed": "plugin from_tier to_tier kind evidence_sha256",
        "market.area.changed": "area reviewers_count",
        "market.gate.evaluated": "plugin target_tier outcome evidence_sha256",
        "market.integrity.violation": "plugin version expected_hash observed_hash",
        "telemetry.rollup.completed": "run_id from_ts to_ts sessions_built status",
        "security.scan.finished": (
            "scan_result_id skill_sha256 recommendation scan_status score is_complete risk_class"
        ),
        "security.provenance.verified": (
            "subject_name subject_sha256 level backend verified reason"
        ),
        "security.integrity.drift": "key expected_hash observed_hash",
        "security.revocation.hit": "kind value subject_key",
        "security.lock.changed": "key action folder_hash tier",
        "security.discovery.finished": "snapshot_id asset_count risky_count is_complete",
    }.items()
}
INSTALL_NAMES: Final = frozenset(
    {
        "install.item_installed",
        "install.item_removed",
        "install.item_drifted",
        "install.sync_completed",
        "install.mcp_call",
    }
)
EVENT_NAMES: Final = frozenset(CATALOGUE) | INSTALL_NAMES
LANES: Final = ("lint", "market", "install", "telemetry", "security")


def _declared(table: Mapping[str, tuple[str, ...]]) -> dict[str, frozenset[str]]:
    return {name: frozenset(keys) for name, keys in table.items()}


def _lane(prefix: str) -> dict[str, frozenset[str]]:
    return {name: keys for name, keys in CATALOGUE.items() if name.startswith(f"{prefix}.")}


def test_the_declared_tables_and_bus_names_are_the_catalogue() -> None:
    assert _declared(market_events.PAYLOAD_KEYS) == _lane("market")
    assert _declared(security_events.PAYLOAD_KEYS) == _lane("security")
    assert {bus_events.bus_name(kind) for kind in EVENT_KINDS} == INSTALL_NAMES
    for name in EVENT_NAMES:
        assert core_events.validate_event_name(name) == name


def test_no_event_name_written_in_the_source_is_uncatalogued() -> None:
    found: set[str] = set()
    for path in (REPO_ROOT / "src" / "yakiire").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
                continue
            parts = node.value.split(".")
            named = core_events.EVENT_NAME_RE.fullmatch(node.value)
            if len(parts) >= 3 and parts[0] in LANES and named:
                found.add(node.value)
    assert found
    assert found <= EVENT_NAMES, found - EVENT_NAMES


def _rows(home: Path, sql: str) -> list[tuple[object, ...]]:
    conn = sqlite3.connect(home / "yakiire.db")
    try:
        return [tuple(row) for row in conn.execute(sql)]
    finally:
        conn.close()


def _lint(folder: Path, cwd: Path) -> int:
    """One lint run that announces to a sink; how many of its results failed the gate."""
    report = lint_paths([folder], LintContext(sinks=(core_events.NullSink(),), cwd=cwd))
    return report.totals.gate_failed


def test_a_smoke_over_every_lane_emits_only_what_the_catalogue_says(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sunk: list[tuple[str, dict[str, object]]] = []

    def record(self: object, name: str, payload: Mapping[str, object]) -> None:
        core_events.validate_event_name(name)
        sunk.append((name, dict(payload)))

    monkeypatch.setattr(core_events.NullSink, "emit", record)
    home = tmp_path / "state"
    world.publish_and_sync(tmp_path, monkeypatch, home)
    cwd = tmp_path / "cwd"
    tree = world.healme_tree(cwd)
    world.telemetry_on(home)
    assert _lint(tree, cwd) == 0
    broken = write_tree(tmp_path / "broken", {"SKILL.md": b"no front matter\n"})
    assert _lint(broken, tmp_path) == 1

    before = len(sunk)
    token = world.healme_token(tree)
    assert token.source_sha256
    assert len(sunk) == before, "the gate emitted"

    session = world.lock_session(tmp_path, cwd, home)
    world.ok("scan", "skill", str(tree), "--record", "--home", str(home))
    monkeypatch.chdir(cwd)
    before = len(sunk) + len(session.sink.events)
    asked = session.invoke("add", "healme", "--origin", "acme")
    assert asked.exit_code == 3, (asked.output, asked.exception)
    assert len(sunk) + len(session.sink.events) == before, "a gate that only asks emitted"
    added = world.lock_add(session, monkeypatch, "healme")
    assert added.exit_code == 0, (added.output, added.exception)
    (tree / "SKILL.md").write_bytes(world.SKILL_MD + b"edited\n")
    session.invoke("verify", "--root", str(cwd))
    emitted_before = len(sunk) + len(session.sink.events)
    revoked = session.invoke("revoke", "--hash", token.source_sha256, "--reason", "test")
    assert revoked.exit_code == 0, (revoked.output, revoked.exception)
    assert len(sunk) + len(session.sink.events) == emitted_before, "lock revoke emitted"
    session.invoke("verify", "--root", str(cwd))
    world.install_healme(tmp_path, monkeypatch, home / "yakiire.db", world.healme_tree(tmp_path))
    world.activate(home, "tooling:healme", "session-1")
    world.rollup(home)

    seen = [(name, frozenset(payload)) for name, payload in sunk]
    seen += [(name, frozenset(payload)) for name, payload in session.sink.events]
    stored = _rows(home, "SELECT name, payload_json FROM mk_events")
    seen += [(str(name), frozenset(json.loads(str(body)))) for name, body in stored]
    for name, keys in seen:
        core_events.validate_event_name(name)
        assert name in CATALOGUE, name
        assert keys == CATALOGUE[name], name
    names = {name for name, _ in seen}
    assert {
        "lint.gate.failed",
        "lint.report.ready",
        "market.release.published",
        "market.plugin.version_published",
        "security.lock.changed",
        "security.integrity.drift",
        "security.revocation.hit",
        "telemetry.rollup.completed",
    } <= names, names

    kinds = [str(row[0]) for row in _rows(home, "SELECT kind FROM ins_event")]
    assert kinds
    for kind in kinds:
        assert core_events.validate_event_name(bus_events.bus_name(kind)) in INSTALL_NAMES
    assert _rows(home, "SELECT * FROM mk_event_cursors") == []

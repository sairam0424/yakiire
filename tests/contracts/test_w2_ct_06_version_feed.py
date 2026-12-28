"""CT-06, the version feed: `tel_skill_version` mirrors the synced marketplace, joined by one key.

After S02 `market sync`, the S05 rollup fills `tel_skill_version` from `mk_skill_versions` and
`mk_plugin_versions`, once per (skill_key, version), and its `skill_key` is the one the hook stamps
when the agent loads the same plugin skill. The names are read from the checkout at run time.
"""

import json
import sqlite3
from pathlib import Path

import pytest

from tests.contracts import w2_ct_world as world
from tests.market import oracles
from tests.market.support import fixtures
from yakiire.core.clock import parse_utc
from yakiire.core.ids import new_ulid
from yakiire.telemetry import store_feeds
from yakiire.telemetry.pipeline_types import SkillVersion

no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]


def _rows(home: Path, sql: str) -> list[tuple[str, ...]]:
    conn = sqlite3.connect(home / "yakiire.db")
    try:
        return [tuple(str(value) for value in row) for row in conn.execute(sql)]
    finally:
        conn.close()


def _plugin_skill_names(root: Path) -> dict[tuple[str, str], str]:
    """`plugin:skill`, the name an agent loads a plugin skill by, to the plugin's version."""
    names: dict[tuple[str, str], str] = {}
    for path in root.glob("plugins/**/.claude-plugin/plugin.json"):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        for skill in (path.parent.parent / "skills").iterdir():
            names[(f"{manifest['name']}:{skill.name}", str(manifest["version"]))] = skill.name
    return names


def _feed(home: Path) -> list[tuple[str, ...]]:
    return _rows(
        home,
        "SELECT skill_key, version, sha256, released_at, id FROM tel_skill_version"
        " ORDER BY skill_key, version",
    )


def test_the_feed_is_the_synced_versions_under_the_key_the_hook_stamps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "state"
    first = _plugin_skill_names(oracles.FIXTURE_ROOT.parent / "market-min")
    plugin = min(key for key, _ in first).split(":")[0]
    root = world.publish_and_sync(tmp_path, monkeypatch, home, next_version_of=plugin)
    world.telemetry_on(home)
    world.rollup(home)
    released = _rows(
        home,
        "SELECT s.qualified, s.version, s.content_hash, p.first_released_at"
        " FROM mk_skill_versions AS s JOIN mk_plugin_versions AS p"
        " ON p.plugin = s.plugin AND p.version = s.version ORDER BY s.qualified, s.version",
    )
    fed = _feed(home)
    names = {**first, **_plugin_skill_names(root)}
    assert set(names) > set(first), "no plugin has a second version: versions are not told apart"
    assert len({row[3] for row in released}) > 1, "the two releases have one time"
    assert [row[:3] for row in fed] == [row[:3] for row in released]
    assert [parse_utc(row[3]) for row in fed] == [parse_utc(row[3]) for row in released]
    assert {(row[0], row[1]) for row in fed} == set(names)

    world.rollup(home)
    assert _feed(home) == fed
    conn = sqlite3.connect(home / "yakiire.db")
    try:
        key, version, sha256, released_at, _ = fed[0]
        again = SkillVersion(skill_key=key, version=version, sha256=sha256, released_at=released_at)
        assert store_feeds.insert_skill_version(conn, again, new_ulid()) is False
    finally:
        conn.close()

    keys = sorted({key for key, _ in names})
    for index, key in enumerate(keys):
        world.activate(home, key, f"session-{index}")
    world.rollup(home)
    stamped = _rows(home, "SELECT DISTINCT skill_key FROM tel_invocation ORDER BY skill_key")
    assert [row[0] for row in stamped] == keys
    joined = _rows(
        home,
        "SELECT DISTINCT i.skill_key FROM tel_invocation AS i JOIN tel_skill_version AS v"
        " ON v.skill_key = i.skill_key ORDER BY 1",
    )
    assert [row[0] for row in joined] == keys

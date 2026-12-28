"""CT-07, release to catalog: what S02 publishes, S03 syncs, parses and shows.

`market release publish` writes into a bare repository on disk (`w2_ct_bare_remote`), `market sync`
records the release, and S03 `sync` then takes it from that repository. No git remote is
contacted: the transport, the Claude validator, the marketplace registration and the
configuration reader are stand-ins. `config show` is driven over the real layer loader and the
real capped merge; the only tier it can show is `always-on`, by the plugins that join by it.
"""

import hashlib
import json
import os
import shutil
import sqlite3
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest

from tests.contracts.w2_ct_bare_remote import BareRemote, read_ref
from tests.contracts.w2_ct_world import ok
from tests.install.support import cli_env, sync_repos
from tests.market.support import fixtures, gitrepo, prworld
from yakiire.core.clock import SystemClock
from yakiire.core.db import open_db
from yakiire.core.ids import UlidGenerator
from yakiire.core.lint import claude_validate
from yakiire.install.catalog import load_catalog
from yakiire.install.cli_config import build_config_app
from yakiire.install.cli_deps import ConfigBundle, default_deps
from yakiire.install.cli_sync import SyncOptions, build_sync_app, real_deps_factory
from yakiire.install.errors import InstallError
from yakiire.install.layers import ResolveContext, load_layers, merge_layers_capped
from yakiire.install.roots import Roots
from yakiire.install.store import InstallStore
from yakiire.install.sync.engine import SyncDeps
from yakiire.install.sync.release import SyncLayout
from yakiire.market.index_read import release_message
from yakiire.marketcli import cmd_release

no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

MARKETPLACE: Final = "acme-skills"
URL: Final = "https://example.test/org/market"
MANIFEST: Final = ".claude-plugin/marketplace.json"
INDEX: Final = ".yakiire/index.json"
FEED_REF: Final = "refs/heads/experiments"
RELEASE: Final = "refs/heads/release"
_WHEN: Final = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
# the fixture's platform owners, and the reviewers of its one domain area
OWNERS: Final = {
    "always-on": ["@acme/platform"],
    "domain": ["@acme/data-team", "@alice"],
}
_CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_CONFIG_GLOBAL",
)


@dataclass(frozen=True, slots=True)
class Released:
    """One published and recorded release: the checkout, its remote and the yakiire home."""

    root: Path
    home: Path
    remote: BareRemote
    source_commit: str
    feed_commit: str
    files: Mapping[str, bytes]
    executable: frozenset[str]

    @property
    def current(self) -> Path:
        return SyncLayout(self.home).current(MARKETPLACE)

    @property
    def release_commit(self) -> str:
        commit = read_ref(self.remote.bare, RELEASE)
        assert commit is not None
        return commit


def _publish(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Released:
    """S02: `release publish` into the bare repository, then `market sync` into the home."""
    prworld.clean_ambient(monkeypatch)
    for name in _CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(
        claude_validate,
        "run_validate",
        lambda *args, **kwargs: claude_validate.ValidateOutcome("ok"),
    )
    root = prworld.copy_fixture(tmp_path / "market", "market-min")
    owner = gitrepo.make_repo(tmp_path)
    shutil.copytree(owner.git_dir, root / ".git")
    owner = replace(owner, git_dir=root / ".git")
    monkeypatch.setenv("HOME", owner.env["HOME"])
    files = {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and ".git" not in path.relative_to(root).parts
    }
    executable = frozenset(name for name in files if os.access(root / name, os.X_OK))
    head = gitrepo.commit_files(owner, files, "market", _WHEN, (), executable=tuple(executable))
    bare = sync_repos.make_bare_repo(tmp_path / "remote" / "market.git")
    feed = sync_repos.commit_tree(bare, {"feed.txt": b"not S02's\n"})
    sync_repos.write_ref(bare, "experiments", feed)
    remote = BareRemote(bare, root / ".git")
    monkeypatch.setattr(cmd_release, "_remote", lambda run: remote)
    ok("market", "release", "publish", "--root", str(root))
    released = Released(root, tmp_path / "state", remote, head, feed, files, executable)
    gitrepo.write_ref(owner, RELEASE, released.release_commit)
    ok("market", "sync", "--path", str(root), "--home", str(released.home))
    conn = open_db(released.home / "yakiire.db")
    try:
        clock = SystemClock()
        InstallStore(conn, clock, UlidGenerator(clock)).upsert_marketplace(MARKETPLACE, URL)
        conn.commit()
    finally:
        conn.close()
    return released


def _sync(released: Released) -> tuple[int, dict[str, Any]]:
    """S03: `sync` of the registered marketplace; the exit status and its one JSON result."""
    real = real_deps_factory()

    def over_bare(options: SyncOptions) -> SyncDeps:
        transport = sync_repos.RepoBackedRemote(released.remote.bare)
        return replace(real(options), transport=transport)

    app = build_sync_app(over_bare, env={})
    result = cli_env.invoke(app, ["--home", str(released.home), "--json"])
    document = json.loads(result.stdout)
    assert document["refused"] == [], document
    (entry,) = document["syncs"]
    return result.exit_code, entry


def _json(path: Path) -> dict[str, Any]:
    document = json.loads(path.read_bytes())
    assert isinstance(document, dict)
    return document


def _manifests(root: Path) -> dict[str, tuple[str, str, str]]:
    """Plugin name to (version, folder below the root, tier folder), read from the checkout."""
    found = {}
    for path in root.glob("plugins/**/.claude-plugin/plugin.json"):
        manifest = _json(path)
        folder = path.parent.parent.relative_to(root)
        found[str(manifest["name"])] = (
            str(manifest["version"]),
            folder.as_posix(),
            folder.parts[1],
        )
    return found


def _commit_message(bare: Path, commit: str) -> str:
    body = zlib.decompress((bare / "objects" / commit[:2] / commit[2:]).read_bytes())
    return body.split(b"\0", 1)[1].split(b"\n\n", 1)[1].decode("utf-8").rstrip("\n")


def _stored_texts(database: Path) -> list[tuple[str, str]]:
    conn = sqlite3.connect(database)
    try:
        tables = [
            str(row[0])
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        ]
        return [
            (table, value)
            for table in tables
            for row in conn.execute(f"SELECT * FROM {table}")
            for value in row
            if isinstance(value, str)
        ]
    finally:
        conn.close()


def test_publish_writes_the_release_the_index_and_the_tags_and_leaves_the_feed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    released = _publish(tmp_path, monkeypatch)
    bare = released.remote.bare
    status, entry = _sync(released)
    assert status == 0, entry
    expected = _manifests(released.root)
    assert {tier for _, _, tier in expected.values()} == {"always-on", "domain"}

    document = _json(released.current / MANIFEST)
    index_bytes = (released.current / INDEX).read_bytes()
    index = {str(plugin["name"]): plugin for plugin in json.loads(index_bytes)["plugins"]}
    assert document["name"] == MARKETPLACE
    assert document["owner"] == {"name": "Acme Platform"}
    plugins = {str(plugin["name"]): plugin for plugin in document["plugins"]}
    assert sorted(plugins) == sorted(expected) == sorted(index)
    for name, (version, folder, tier) in expected.items():
        plugin = plugins[name]
        assert plugin["source"] == f"./{folder}", name
        assert plugin["version"] == version, name
        metadata = plugin["metadata"]
        assert sorted(metadata) == ["area", "content_hash", "owners", "tier"], name
        assert metadata["tier"] == tier, name
        for key in ("area", "content_hash"):
            assert metadata[key] == index[name][key], (name, key)
        assert metadata["owners"] == OWNERS[tier], name
        assert read_ref(bare, f"refs/tags/{name}--v{version}") == released.source_commit, name

    digest = hashlib.sha256(index_bytes).hexdigest()
    wanted = release_message(released.source_commit, digest)
    assert _commit_message(bare, released.release_commit) == wanted
    database = released.home / "yakiire.db"
    conn = sqlite3.connect(database)
    try:
        rows = conn.execute("SELECT source_commit, index_sha256 FROM mk_releases").fetchall()
        hashes = conn.execute("SELECT plugin, content_hash FROM mk_plugin_versions").fetchall()
    finally:
        conn.close()
    assert rows == [(released.source_commit, digest)]
    assert dict(hashes) == {
        name: plugins[name]["metadata"]["content_hash"].removeprefix("sha256:") for name in plugins
    }
    assert [(t, v) for t, v in _stored_texts(database) if "sha256:" in v] == []

    assert read_ref(bare, FEED_REF) == released.feed_commit
    targets = [spec.partition(":")[2] for spec in released.remote.pushed]
    assert RELEASE in targets
    assert FEED_REF not in targets


def _shown_plugins(released: Released, marketplace_dir: Path, cwd: Path) -> dict[str, list[str]]:
    """`config show --explain` over that marketplace copy: each plugin and who declares it."""
    roots = Roots(home=cwd, project=None, state_home=released.home, cwd=cwd)

    def config_for(_roots: Roots, _environ: Mapping[str, str]) -> ConfigBundle:
        docs = load_layers(ResolveContext(cwd, released.home, marketplace_dir))
        cfg, capped = merge_layers_capped(docs, load_catalog(marketplace_dir))
        return ConfigBundle(docs, cfg, lambda _name: capped)

    deps = replace(
        default_deps(),
        roots_for=lambda home, here: roots,
        config_for=config_for,
        marketplace_dir_for=lambda _roots: marketplace_dir,
    )
    result = cli_env.invoke(build_config_app(deps), ["show", "--explain", "--json"])
    assert result.exit_code == 0, (result.output, result.exception)
    return {p["name"]: p["declared_by"] for p in json.loads(result.stdout)["plugins"]}


def test_sync_and_the_catalog_accept_it_and_config_show_follows_the_tier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    released = _publish(tmp_path, monkeypatch)
    status, entry = _sync(released)
    assert status == 0, entry
    assert entry["to_sha"] == released.release_commit
    expected = _manifests(released.root)
    catalog = load_catalog(released.current)
    assert catalog.name == MARKETPLACE
    assert {p.name: p.tier for p in catalog.plugins} == {
        name: tier for name, (_, _, tier) in expected.items()
    }

    (released.home / "local.yaml").write_text(
        f"version: 1\nmarketplace:\n  name: {MARKETPLACE}\n  max_tier: always-on\n",
        encoding="utf-8",
    )
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    joined = {n: ["company:always-on"] for n, (_, _, t) in expected.items() if t == "always-on"}
    assert joined
    assert _shown_plugins(released, released.current, cwd) == joined

    swapped = tmp_path / "swapped"
    shutil.copytree(released.current.resolve(), swapped)
    document = _json(swapped / MANIFEST)
    for plugin in document["plugins"]:
        was = plugin["metadata"]["tier"]
        plugin["metadata"]["tier"] = "domain" if was == "always-on" else "always-on"
    (swapped / MANIFEST).write_text(json.dumps(document), encoding="utf-8")
    assert sorted(_shown_plugins(released, swapped, cwd)) == sorted(set(expected) - set(joined))


@pytest.mark.parametrize(
    "source",
    [
        {"source": "command", "command": "true"},
        {"source": "npm", "package": "@acme/pr-tools"},
        {"source": "archive", "url": "https://example.test/pr-tools.tar.gz"},
    ],
    ids=["command", "npm", "archive"],
)
def test_sync_and_the_catalog_refuse_a_source_that_is_not_a_relative_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: dict[str, str]
) -> None:
    released = _publish(tmp_path, monkeypatch)
    status, entry = _sync(released)
    assert status == 0, entry
    accepted = released.release_commit
    document = _json(released.current / MANIFEST)
    document["plugins"][0]["source"] = source
    files = {
        **released.files,
        MANIFEST: json.dumps(document).encode(),
        INDEX: (released.current / INDEX).read_bytes(),
    }
    bare = released.remote.bare
    tampered = sync_repos.commit_tree(
        bare, files, parents=[accepted], executable=released.executable
    )
    sync_repos.write_ref(bare, "release", tampered)

    status, entry = _sync(released)
    assert status != 0, entry
    assert entry["status"] == "failed", entry
    assert "not a relative path" in str(entry["error_detail"]), entry
    assert released.current.resolve().name.startswith(accepted[:12])
    hostile = tmp_path / "hostile"
    shutil.copytree(released.current.resolve(), hostile)
    (hostile / MANIFEST).write_bytes(files[MANIFEST])
    with pytest.raises(InstallError, match="not a relative path"):
        load_catalog(hostile)

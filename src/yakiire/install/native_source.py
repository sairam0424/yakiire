"""The folder Claude Code loads plugins from: yakiire's own, holding only gated trees (lead-1).

Claude Code loads the plugins of a directory marketplace IN PLACE, so what it runs is whatever the
folder holds when a session starts. Pointing it at a release folder or at the `current` link would
let a sync run code that no gate ever saw. This module keeps `<native_root>/<mk>` instead: a tree
enters it only through `publish`, which copies exactly the bytes the security gate hashed, and
sync never touches it.

Layout: `<mk>/plugins/<name>/` and `<mk>/.claude-plugin/marketplace.json`, a manifest generated
here from names and versions only. Every caller of `publish`, `unpublish`, `Published.keep` and
`Published.restore` holds `publish_lock`. No process, no network.
"""

import json
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from yakiire.install.catalog import ITEM_NAME_RE
from yakiire.install.errors import InstallError, install_error
from yakiire.install.fsjail import FsJail
from yakiire.install.gate_token import GateToken
from yakiire.install.skillstore import locks
from yakiire.install.skillstore.hashroles import strict_folder_hash
from yakiire.install.skillstore.stage import MAX_FOLDER_DEPTH, copy_skill, discard_stage
from yakiire.install.state_file import ensure_private_directory
from yakiire.install.sync.urls import check_name

LOCK_NAME: Final = "publish.lock"
PLUGINS_DIR: Final = "plugins"
MANIFEST_DIR: Final = ".claude-plugin"
MANIFEST_NAME: Final = "marketplace.json"
OWNER_NAME: Final = "yakiire"
MAX_MANIFEST_BYTES: Final = 1 << 20
_PASSED: Final = frozenset({"allow", "ask"})
_READ_FLAGS: Final = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

# The published plugins of one marketplace: name to version (None when it declares none).
Entries = Mapping[str, str | None]


@dataclass(frozen=True, slots=True)
class _Market:
    """One marketplace folder and the jail that writes only its two folders."""

    jail: FsJail
    name: str

    @property
    def manifest_rel(self) -> str:
        return f"{self.name}/{MANIFEST_DIR}/{MANIFEST_NAME}"

    def plugin_rel(self, plugin: str) -> str:
        return f"{self.name}/{PLUGINS_DIR}/{plugin}"

    def stage_rel(self, plugin: str) -> str:
        return f"{self.name}/{PLUGINS_DIR}/.stage-{plugin}"

    def parked_rel(self, plugin: str) -> str:
        return f"{self.name}/{PLUGINS_DIR}/.prev-{plugin}"

    def read_manifest(self) -> bytes | None:
        try:
            with self.jail.directory(f"{self.name}/{MANIFEST_DIR}") as folder:
                fd = os.open(MANIFEST_NAME, _READ_FLAGS, dir_fd=folder)
            with os.fdopen(fd, "rb") as handle:
                return handle.read(MAX_MANIFEST_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise _manifest_error() from exc

    def entries(self) -> Entries:
        """What the manifest lists now; only names and versions are ever taken from it."""
        data = self.read_manifest()
        if data is None:
            return {}
        if len(data) > MAX_MANIFEST_BYTES:
            raise _manifest_error()
        try:
            found = {}
            for entry in json.loads(data)["plugins"]:
                name, version = entry["name"], entry.get("version")
                _check_plugin(name)
                found[name] = version if isinstance(version, str) else None
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            raise _manifest_error() from exc
        return found

    def write_manifest(self, entries: Entries, *, keep_empty: bool = True) -> None:
        """Replace the manifest atomically; only plugins whose folder exists are listed."""
        plugins = [
            {"name": name, "source": f"./{PLUGINS_DIR}/{name}"}
            | ({} if version is None else {"version": version})
            for name, version in sorted(entries.items())
            if self.jail.exists(self.plugin_rel(name))
        ]
        if not plugins and not keep_empty:
            self.jail.rmtree(self.manifest_rel)
            return
        document = {"name": self.name, "owner": {"name": OWNER_NAME}, "plugins": plugins}
        temp = f"{self.name}/{MANIFEST_DIR}/.{MANIFEST_NAME}.tmp"
        self.jail.rmtree(temp)
        self.jail.write_file(temp, (json.dumps(document, indent=2) + "\n").encode())
        self.jail.replace(temp, self.manifest_rel)

    def put_back(self, plugin: str, *, had_folder: bool) -> None:
        """Swap the parked copy back in place of the published one (or just remove the latter)."""
        self.jail.rmtree(self.plugin_rel(plugin))
        if had_folder:
            self.jail.replace(self.parked_rel(plugin), self.plugin_rel(plugin))


@dataclass(slots=True)
class Published:
    """One publish that can still be undone: `keep` it or `restore` what was there before.

    Either call spends the handle. A later `restore` would delete the published folder with no
    parked copy left to put back, so it raises before it touches anything.
    """

    market: _Market
    plugin: str
    had_folder: bool
    had_manifest: bool
    before: Entries
    spent: bool = field(default=False, init=False)

    def keep(self) -> None:
        """Drop the parked previous copy."""
        self.spent = True
        self.market.jail.rmtree(self.market.parked_rel(self.plugin))

    def restore(self) -> None:
        """Put the previous folder and entry back; a new plugin loses both."""
        if self.spent:
            raise RuntimeError("this publish was already kept or restored: nothing was removed")
        self.spent = True
        self.market.put_back(self.plugin, had_folder=self.had_folder)
        others = {n: v for n, v in self.market.entries().items() if n != self.plugin}
        old = {n: v for n, v in self.before.items() if n == self.plugin and self.had_folder}
        self.market.write_manifest(others | old, keep_empty=self.had_manifest)


def marketplace_folder(native_root: Path, mk: str) -> Path:
    """The folder to register with Claude Code for marketplace `mk`."""
    return native_root / check_name(mk)


def publish_lock(native_root: Path, *, timeout_s: float = 30.0) -> locks.InstallLock:
    """Take `<native_root>/publish.lock`; a busy lock is E_PATH_ESCAPE reason `lock_busy`."""
    _ensure_root(native_root)
    jail = FsJail(native_root.parent, (native_root.name,))
    return locks.acquire_lock(jail, rel=f"{native_root.name}/{LOCK_NAME}", timeout_s=timeout_s)


def publish(
    native_root: Path, mk: str, plugin: str, version: str | None, token: GateToken
) -> Published:
    """Copy the gated tree of `token` to `<mk>/plugins/<plugin>` and list it in the manifest.

    The copy must hash to what the gate scanned before the previous copy is touched. Any failure
    leaves the previous copy and manifest as they were.
    """
    _check_plugin(plugin)
    tree = _require_gated(plugin, token).candidate.tree
    _refuse_unsupported(plugin, tree)
    market = _open_market(native_root, mk)
    before = market.entries()
    had_manifest = market.jail.exists(market.manifest_rel)
    stage_rel = market.stage_rel(plugin)
    stage = market.jail.path(stage_rel)
    market.jail.rmtree(stage_rel)
    copy_skill(tree, stage)
    try:
        observed = strict_folder_hash(stage)
        if observed != token.source_sha256:
            raise _refusal(
                "scan_to_copy_race",
                plugin,
                "its files changed after the security gate read them",
                scanned=token.source_sha256,
                observed=observed,
            )
        market.jail.rmtree(market.parked_rel(plugin))
        had_folder = market.jail.exists(market.plugin_rel(plugin))
        if had_folder:
            market.jail.replace(market.plugin_rel(plugin), market.parked_rel(plugin))
        try:
            market.jail.replace(stage_rel, market.plugin_rel(plugin))
            market.write_manifest({**before, plugin: version})
        except BaseException:
            market.put_back(plugin, had_folder=had_folder)
            raise
    except BaseException:
        discard_stage(stage)
        raise
    return Published(market, plugin, had_folder, had_manifest, before)


def unpublish(native_root: Path, mk: str, plugin: str) -> None:
    """Remove the published folder of `plugin` and its manifest entry; others stay."""
    _check_plugin(plugin)
    market = _open_market(native_root, mk)
    if market.jail.exists(market.manifest_rel):
        market.write_manifest({n: v for n, v in market.entries().items() if n != plugin})
    for rel in (market.plugin_rel(plugin), market.parked_rel(plugin), market.stage_rel(plugin)):
        market.jail.rmtree(rel)


def _ensure_root(native_root: Path) -> None:
    """FsJail never creates its root, and the lock jail needs the parent to be ours too."""
    ensure_private_directory(native_root.parent)
    ensure_private_directory(native_root)


def _open_market(native_root: Path, mk: str) -> _Market:
    check_name(mk)
    _ensure_root(native_root)
    folders = (f"{mk}/{PLUGINS_DIR}", f"{mk}/{MANIFEST_DIR}")
    jail = FsJail(native_root, folders)
    for rel in folders:
        # FsJail follows a link between two of its write folders; neither may be a link here.
        info = jail.lstat(rel)
        if info is not None and not stat.S_ISDIR(info.st_mode):
            raise install_error(
                "E_PATH_ESCAPE",
                f"{rel} is not a folder of ours",
                {"reason": "not_a_directory", "path": rel},
            )
        jail.mkdirs(rel)
    return _Market(jail, mk)


def _check_plugin(plugin: str) -> None:
    if not isinstance(plugin, str) or ITEM_NAME_RE.fullmatch(plugin) is None:
        raise install_error(
            "E_PATH_ESCAPE", "a plugin name is not a plain lowercase name", {"reason": "bad_name"}
        )


def _require_gated(plugin: str, token: object) -> GateToken:
    """Only the gate's own token for a plugin of this name, with a passed decision."""
    if (
        not isinstance(token, GateToken)
        or token.candidate.kind != "plugin"
        or token.candidate.name != plugin
        or token.item.outcome.decision not in _PASSED
    ):
        raise _refusal("not_gated", plugin, "it was not gated as this plugin")
    return token


def _refuse_unsupported(plugin: str, tree: Path) -> None:
    """Refuse what the gate never hashed (it skips links) or the copy cannot carry over."""
    try:
        problem = _unsupported_member(tree)
    except OSError as exc:
        raise _refusal(
            "native_tree_unsupported", plugin, f"its files cannot be listed: {exc.strerror}"
        ) from exc
    if problem is not None:
        rel, what = problem
        raise _refusal("native_tree_unsupported", plugin, f"{rel} {what}", path=rel)


def _unsupported_member(tree: Path) -> tuple[str, str] | None:
    """The first member that may not be published, as (relative path, what is wrong with it)."""
    if not stat.S_ISDIR(os.lstat(tree).st_mode):
        return ".", "is not a real folder"
    pending: list[tuple[Path, str, int]] = [(tree, "", 1)]
    while pending:
        folder, prefix, depth = pending.pop()
        with os.scandir(folder) as scanner:
            for entry in scanner:
                rel = f"{prefix}{entry.name}"
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    return rel, "is a symlink"
                if stat.S_ISDIR(info.st_mode):
                    if depth > MAX_FOLDER_DEPTH:
                        return rel, f"is nested more than {MAX_FOLDER_DEPTH} folders deep"
                    pending.append((Path(entry.path), f"{rel}/", depth + 1))
                elif not stat.S_ISREG(info.st_mode):
                    return rel, "is not a regular file or folder"
                elif info.st_nlink > 1:
                    return rel, "is a hard link"
    return None


def _refusal(reason: str, plugin: str, message: str, **extra: object) -> InstallError:
    details: dict[str, object] = {"reason": reason, "item": plugin, "kind": "plugin", **extra}
    return install_error(
        "E_SECURITY_GATE", f"plugin {plugin} was not published: {message}", details
    )


def _manifest_error() -> InstallError:
    return install_error(
        "E_MARKETPLACE_INVALID",
        "the manifest of the published plugins cannot be read; delete it and install again",
        {"reason": "native_manifest_unreadable"},
    )

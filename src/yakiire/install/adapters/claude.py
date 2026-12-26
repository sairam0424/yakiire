"""The Claude adapter: native plugins through `claude plugin ...`, skills as links (spec 2.1).

Plugin items are installed, updated and removed with the `claude plugin` CLI through the runner,
as argv lists only. User items use `--scope user` / `-s user`; items declared by a repository use
`local` with the scope root as cwd (D-S03-11), never `user`. Bare skills and `--mode skills-dir`
plugins are a relative link under `.claude/skills` (the `SkillsDirAdapter` base). The flag that
skips the confirmation of a plugin command is never passed (`runner.FORBIDDEN_FLAG`).
`installed_plugins.json` and `plugin list --json` are read by tolerant parsers:
a link, a special file, a huge file or the wrong type gives nothing instead of an error.
"""

import json
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from yakiire.install.adapters.base import DirectoryApplier
from yakiire.install.adapters.skills_dir import SkillsDirAdapter
from yakiire.install.apply_report import detail_notes
from yakiire.install.errors import InstallError, install_error, scrub_text
from yakiire.install.roots import Roots
from yakiire.install.runner import (
    ARGV_NAME_RE,
    CommandRunner,
    require_success,
    vet_name,
)
from yakiire.install.seam import (
    CatalogItem,
    InstalledItem,
    OpResult,
    PlannedOp,
    PlanOptions,
    ScopeRef,
)

AGENT: Final = "claude-code"
CLAUDE_SCOPES: Final = {"user": "user", "project": "local"}
LIST_ARGV: Final = ("claude", "plugin", "list", "--json")
MAX_REGISTRY_BYTES: Final = 1_048_576
REGISTRY_VERSION: Final = 2
MAX_VERSION_TEXT: Final = 24
BUILTIN_MARKETPLACE: Final = "builtin"
REGISTRY_SCOPES: Final = frozenset({"user", "project", "local", "managed"})


# --- argv builders: every name is vetted before the tuple exists ------------------------


def _plugin_key(plugin: str, marketplace: str) -> str:
    return f"{vet_name('plugin', plugin)}@{vet_name('marketplace', marketplace)}"


def marketplace_add_argv(source: Path, scope: str) -> tuple[str, ...]:
    text = os.fspath(source)
    if not os.path.isabs(text) or "\0" in text:
        raise install_error(
            "E_MARKETPLACE_INVALID",
            "the marketplace source must be an absolute path",
            {"reason": "bad_source"},
        )
    return ("claude", "plugin", "marketplace", "add", text, "--scope", scope)


def marketplace_update_argv(marketplace: str) -> tuple[str, ...]:
    return ("claude", "plugin", "marketplace", "update", vet_name("marketplace", marketplace))


def install_argv(plugin: str, marketplace: str, scope: str) -> tuple[str, ...]:
    return ("claude", "plugin", "install", _plugin_key(plugin, marketplace), "-s", scope)


def update_argv(plugin: str, marketplace: str, scope: str) -> tuple[str, ...]:
    return ("claude", "plugin", "update", _plugin_key(plugin, marketplace), "-s", scope)


def uninstall_argv(plugin: str, marketplace: str, scope: str) -> tuple[str, ...]:
    return ("claude", "plugin", "uninstall", _plugin_key(plugin, marketplace), "-s", scope)


# --- the two readers ----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RegisteredPlugin:
    """One install of one plugin in `installed_plugins.json` (a plugin may have several).

    `project_path` is the entry's `projectPath`, None when it names no absolute path.
    """

    key: str
    plugin: str
    marketplace: str
    scope: str
    install_path: Path
    version: str | None
    project_path: Path | None = None


@dataclass(frozen=True, slots=True)
class ListedPlugin:
    """One row of `claude plugin list --json`; `cc-plugin-*@builtin` rows are marked.

    `read_from` is the folder Claude Code loads the plugin from in place (`readFromFolder`), None
    when the row names none. `project_path` is the row's `projectPath`, None when it names none.
    `readable` is False when either key holds anything else.
    """

    id: str
    scope: str
    version: str | None
    enabled: bool
    install_path: Path | None
    builtin: bool
    read_from: Path | None = None
    readable: bool = True
    project_path: Path | None = None


def same_folder(first: Path, second: Path) -> bool:
    """True when both paths name one folder once every link is resolved."""
    return os.path.realpath(first) == os.path.realpath(second)


def read_small_regular(path: Path, limit: int) -> bytes | None:
    """The bytes of a regular file of at most `limit` bytes, else None: a link is never followed
    (O_NOFOLLOW) and a FIFO cannot block the open (O_NONBLOCK, then it is not a regular file)."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        data = os.read(descriptor, limit + 1)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    return None if len(data) > limit else data


def _load_json(raw: bytes | str) -> object:
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _split_key(key: str) -> tuple[str, str] | None:
    plugin, at, marketplace = key.partition("@")
    valid = at and ARGV_NAME_RE.fullmatch(plugin) and ARGV_NAME_RE.fullmatch(marketplace)
    return (plugin, marketplace) if valid else None


def _absolute(value: object) -> Path | None:
    if isinstance(value, str) and value and "\0" not in value and os.path.isabs(value):
        return Path(value)
    return None


def _registered(key: str, names: tuple[str, str], entry: object) -> RegisteredPlugin | None:
    if not isinstance(entry, dict):
        return None
    scope, version = entry.get("scope"), entry.get("version")
    install_path = _absolute(entry.get("installPath"))
    if not isinstance(scope, str) or scope not in REGISTRY_SCOPES or install_path is None:
        return None
    if version is not None and not isinstance(version, str):
        return None
    project = _absolute(entry.get("projectPath"))
    return RegisteredPlugin(key, names[0], names[1], scope, install_path, version, project)


RegistryStatus = Literal["ok", "absent", "unknown_version", "unreadable"]


@dataclass(frozen=True, slots=True)
class RegistryRead:
    """What `installed_plugins.json` said, and WHY its list may be empty (R-12).

    `status` is `ok` (version 2, `plugins` is the list), `absent` (no such file: a machine that
    never installed a plugin), `unknown_version` (a readable object whose `version` is not 2: a
    newer Claude Code) or `unreadable` (a link, a special file, a huge file, bad JSON, the wrong
    type). Only `ok` carries plugins. `version` is the registry's version as short printable text
    (None when the file has no such key or could not be read).
    """

    plugins: tuple[RegisteredPlugin, ...]
    status: RegistryStatus
    version: str | None = None


def _version_text(value: object) -> str:
    if isinstance(value, (dict, list)):
        return type(value).__name__
    return scrub_text(json.dumps(value))[:MAX_VERSION_TEXT]


def _registered_plugins(plugins: dict[str, object]) -> tuple[RegisteredPlugin, ...]:
    found: list[RegisteredPlugin] = []
    for key, installs in plugins.items():
        names = _split_key(key)
        if names is None or not isinstance(installs, list):
            continue
        entries = (_registered(key, names, entry) for entry in installs)
        found.extend(entry for entry in entries if entry is not None)
    return tuple(found)


def read_installed_plugins(path: Path) -> RegistryRead:
    """`{"version": 2, "plugins": {"p@mk": [{scope, installPath, version, ...}]}}`, with a status.

    Probe order: `lstat` (a missing file, or a missing parent folder, is `absent`; any other
    failure is `unreadable`), the guarded read, JSON, the shape of `plugins`, then the version.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        return RegistryRead((), "absent")
    except OSError:
        return RegistryRead((), "unreadable")
    raw = read_small_regular(path, MAX_REGISTRY_BYTES)
    document = None if raw is None else _load_json(raw)
    if not isinstance(document, dict):
        return RegistryRead((), "unreadable")
    plugins = document.get("plugins")
    if not isinstance(plugins, dict):
        return RegistryRead((), "unreadable")
    version = None if "version" not in document else _version_text(document["version"])
    if document.get("version") != REGISTRY_VERSION:
        return RegistryRead((), "unknown_version", version)
    return RegistryRead(_registered_plugins(plugins), "ok", version)


def parse_installed_plugins(path: Path) -> tuple[RegisteredPlugin, ...]:
    """The plugins of `read_installed_plugins`; nothing for a registry that is not trusted."""
    return read_installed_plugins(path).plugins


def _named_folder(value: object) -> tuple[Path | None, bool]:
    """`readFromFolder` or `projectPath` as (folder, readable): absent, null or false name no
    folder; any other value that is not an absolute path is unreadable, never "no folder"."""
    if value is None or value is False:
        return None, True
    folder = _absolute(value)
    return folder, folder is not None


def parse_plugin_list(text: str) -> tuple[ListedPlugin, ...]:
    """`[{id, version, scope, enabled, installPath, ...}]`; rows without a string id are dropped."""
    document = _load_json(text)
    if not isinstance(document, list):
        return ()
    rows: list[ListedPlugin] = []
    for row in document:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            continue
        version = row.get("version")
        scope = row.get("scope")
        read_from, from_readable = _named_folder(row.get("readFromFolder"))
        project_path, project_readable = _named_folder(row.get("projectPath"))
        rows.append(
            ListedPlugin(
                row["id"],
                scope if isinstance(scope, str) else "",
                version if isinstance(version, str) else None,
                row.get("enabled") is True,
                _absolute(row.get("installPath")),
                row["id"].endswith(f"@{BUILTIN_MARKETPLACE}"),
                read_from,
                from_readable and project_readable,
                project_path,
            )
        )
    return tuple(rows)


# --- what a native change reports -----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Listing:
    """The notes of a native change and, after an install, update or repair, what the plugin list
    said (`OpResult.listed` and `OpResult.read_from`)."""

    notes: tuple[str, ...] = ()
    listed: bool | None = None
    read_from: Path | None = None


def _of_project(rows: tuple[ListedPlugin, ...], project: Path | None) -> tuple[ListedPlugin, ...]:
    """The rows that can speak for `project` (None: not a project op): a row that names another
    project says nothing about this one; a row that names none still counts."""
    if project is None:
        return rows
    return tuple(
        row for row in rows if row.project_path is None or same_folder(row.project_path, project)
    )


def _listing_of(rows: tuple[ListedPlugin, ...], key: str, scope: str) -> _Listing:
    """`listed` needs a row of this id AND scope, and all such rows readable and in agreement."""
    paths = (row.install_path for row in rows if row.id == key and row.install_path is not None)
    path = next(paths, None)
    notes = ("unlisted",) if path is None else (f"installPath:{scrub_text(str(path))}",)
    matches = [row for row in rows if row.id == key and row.scope == scope]
    folders = {row.read_from for row in matches}
    if len(folders) != 1 or not all(row.readable for row in matches):
        return _Listing(notes, listed=False)
    return _Listing(notes, listed=True, read_from=folders.pop())


def _refuse_link_source(source: Path) -> None:
    """Claude Code loads a directory marketplace in place, so a link could later be repointed at
    code that no gate saw (S03 lead-1)."""
    if os.path.islink(source):
        raise install_error(
            "E_SECURITY_GATE",
            "the marketplace source is a link: what Claude Code loads must be a real folder",
            {"reason": "native_source_is_link"},
        )


# --- the adapter ----------------------------------------------------------------------------


class ClaudeAdapter(SkillsDirAdapter):
    """Claude Code: native plugins through the CLI, skills as links.

    `marketplace_current` must give the folder yakiire itself owns for the marketplace
    (`native_source.marketplace_folder`), never a release folder or the `current` link: Claude
    Code loads the plugins of a directory marketplace in place (S03 lead-1).
    """

    def __init__(
        self,
        runner: CommandRunner,
        *,
        marketplace_current: Callable[[str], Path],
        config_dir: Path | None = None,
        applier: DirectoryApplier | None = None,
    ) -> None:
        super().__init__(AGENT, runner, applier=applier)
        self._current = marketplace_current
        self._config_dir = config_dir

    def plan_item(
        self, item: CatalogItem, scope: ScopeRef, roots: Roots, opts: PlanOptions
    ) -> tuple[PlannedOp, ...]:
        if item.kind == "skill" or opts.mode == "skills-dir":
            return super().plan_item(item, scope, roots, opts)
        _plugin_key(item.name, item.marketplace)  # refuse a hostile name before any command
        return (
            PlannedOp(
                "install",
                AGENT,
                "plugin",
                item.name,
                item.marketplace,
                item.version,
                "native",
                scope.scope,
                scope.scope_root,
                plugin=item.name,
            ),
        )

    def apply(self, op: PlannedOp) -> OpResult:
        if op.mode != "native":
            return super().apply(op)
        try:
            done = self._apply_native(op)
        except InstallError as error:
            notes = (*detail_notes(error.details), error.message)  # the report reads the reason
            return OpResult(op, False, error_code=error.code, notes=notes)
        return OpResult(op, True, notes=done.notes, read_from=done.read_from, listed=done.listed)

    def registry_read(self, roots: Roots) -> RegistryRead:
        """The Claude plugin registry with its status; `registry_guard` decides what it allows."""
        config = self._config_dir if self._config_dir is not None else roots.home / ".claude"
        return read_installed_plugins(config / "plugins" / "installed_plugins.json")

    def list_installed(self, roots: Roots) -> tuple[InstalledItem, ...]:
        registered = self.registry_read(roots).plugins
        plugins = tuple(
            InstalledItem(
                AGENT, "plugin", entry.plugin, entry.install_path, "native", None, entry.version
            )
            for entry in registered
            if entry.marketplace != BUILTIN_MARKETPLACE
        )
        return plugins + super().list_installed(roots)

    def _apply_native(self, op: PlannedOp) -> _Listing:
        scope = CLAUDE_SCOPES[op.scope]
        plugin = op.plugin or op.name
        if op.op == "remove":
            self._run(op, uninstall_argv(plugin, op.marketplace, scope))
            return _Listing()
        if op.op == "update":
            self._run(op, marketplace_update_argv(op.marketplace))
            self._run(op, update_argv(plugin, op.marketplace, scope))
        elif op.op in ("install", "repair"):
            source = self._current(op.marketplace)
            _refuse_link_source(source)
            self._run(op, marketplace_add_argv(source, scope))
            self._run(op, install_argv(plugin, op.marketplace, scope))
        else:
            return _Listing()
        return self._listing(op, _plugin_key(plugin, op.marketplace))

    def _run(self, op: PlannedOp, argv: tuple[str, ...]) -> str:
        result = self._runner.run(argv, cwd=op.scope_root)
        require_success(AGENT, result, what=" ".join(argv[1:3]))
        return result.stdout

    def _listing(self, op: PlannedOp, key: str) -> _Listing:
        """The list after a change that succeeded. A failing list does not fail the op: the plugin
        is installed by now, so the caller must still verify it, and `listed=False` says so."""
        try:
            text = self._run(op, LIST_ARGV)
        except InstallError:
            return _Listing(("unlisted",), listed=False)
        project = op.scope_root if op.scope == "project" else None
        rows = _of_project(parse_plugin_list(text), project)
        return _listing_of(rows, key, CLAUDE_SCOPES[op.scope])

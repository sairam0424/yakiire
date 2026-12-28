"""The context every wired command shares: roots, layers, catalog, runner, spawn and prompt.

`context_deps(ambient)` is `cli_deps.default_deps()` with everything but the engine filled in.
`config` and `persona` need no more than that; the engine, sync and mcp bindings build on the
same functions. The exec function stays the refusal of `default_deps`.

THE MARKETPLACE. Its name, url and ref come only from `<state folder>/local.yaml`, the user's own
file; no project folder is asked. The copy used is the release its `current` link points to.

CHILD PROCESSES. A command hands on by itself only the picked names of `PASS_THROUGH_NAMES`; an
environment a caller hands in keeps its other names. Either way the child's `HOME`, state folder
and agent folder variables come from the roots of the command.

Every engine import stays inside a function, so importing this module loads no engine module.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from yakiire.install.cli_deps import ConfigBundle, InstallCliDeps, default_deps
from yakiire.install.errors import InstallError, install_error
from yakiire.install.roots import AGENT_DIR_DEFAULTS, AGENT_DIR_VARIABLES, Roots, real

if TYPE_CHECKING:
    from yakiire.install.catalog_model import Catalog
    from yakiire.install.cli_ask import Prompt
    from yakiire.install.cli_deps import SyncSpawn, SyncSpawnRequest
    from yakiire.install.layers import MarketplaceRef
    from yakiire.install.runner import CommandOutput, CommandRunner
    from yakiire.wiring.ambient import Ambient

__all__ = [
    "NO_COPY_MESSAGE",
    "PASS_THROUGH_NAMES",
    "child_environ",
    "config_for",
    "context_deps",
    "marketplace_dir_for",
    "prompt_of",
    "rooted",
    "roots_for",
    "runner_for",
    "state_folder",
    "trusted_marketplace",
]

# The names a command hands on by itself (`deps.environ()` and the environment of a child), as
# they are. The names of `FROM_ROOTS` are not here: they come from the roots.
PASS_THROUGH_NAMES: Final = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "YAKIIRE_GROUP",
    "YAKIIRE_PERSONAS",
)
FROM_ROOTS: Final = frozenset({"HOME", "YAKIIRE_HOME", *AGENT_DIR_VARIABLES})
# The state folder under a `--home`.
STATE_FOLDER: Final = ".yakiire"
NO_COPY_MESSAGE: Final = (
    "there is no marketplace copy: set marketplace.name and marketplace.url in local.yaml in the "
    "state folder, then run `yakiire sync`"
)
OTHER_MARKETPLACE_MESSAGE: Final = "that marketplace is not the one set in local.yaml"
YES_ANSWERS: Final = frozenset({"y", "yes"})


def state_folder(roots: Roots) -> Path:
    """The yakiire home of `roots`; roots that name none are refused."""
    if roots.state_home is None:
        raise ValueError("the roots name no state folder")
    return roots.state_home


def _working_folder(roots: Roots) -> Path:
    if roots.cwd is None:
        raise ValueError("the roots name no working folder")
    return roots.cwd


# --- roots ----------------------------------------------------------------------------------------


def roots_for(ambient: Ambient, home: Path | None, cwd: Path | None) -> Roots:
    """The roots of one command: `home` and `cwd` are the `--home` and `--cwd` values.

    The project is the repository around the working folder. With `--home`, the state folder and
    every agent folder lie under that home, whatever the environment says. A relative value is
    read from the folder the process was started in.
    """
    from yakiire.install import repo_root

    base = ambient.roots
    started = _working_folder(base)
    where = started if cwd is None else started / cwd
    project = repo_root.find_repo_root(real(where))
    if home is None:
        return replace(base, cwd=where, project=project)
    chosen = started / home
    return Roots(
        home=chosen,
        project=project,
        state_home=chosen / STATE_FOLDER,
        cwd=where,
        tmp=base.tmp,
        agent_dirs=tuple((name, chosen / below) for name, below in AGENT_DIR_DEFAULTS.items()),
    )


# --- child environments ---------------------------------------------------------------------------


def _folder_variables(ambient: Ambient, roots: Roots) -> Mapping[str, str]:
    """`HOME`, `YAKIIRE_HOME` and the agent folder variables of a child, from `roots`.

    A folder at its default under the home stays unset, so the child derives it from `HOME` (an
    agent may read a set variable differently from an unset one). The one exception: a variable
    the user wrote for this very home stays set.
    """
    variables = {"HOME": str(roots.home)}
    if roots.state_home is not None:
        variables["YAKIIRE_HOME"] = str(roots.state_home)
    for name, below in AGENT_DIR_DEFAULTS.items():
        folder = roots.agent_dir(name)
        if folder is None:
            continue
        written = ambient.environ.get(name, "")
        is_users = roots.home == ambient.roots.home and written != "" and Path(written) == folder
        if is_users or folder != roots.home / below:
            variables[name] = str(folder)
    return variables


def rooted(ambient: Ambient, roots: Roots, env: Mapping[str, str]) -> Mapping[str, str]:
    """A copy of `env` whose `HOME`, `YAKIIRE_HOME` and agent folder variables are those of
    `roots`."""
    kept = {name: value for name, value in env.items() if name not in FROM_ROOTS}
    return MappingProxyType({**kept, **_folder_variables(ambient, roots)})


def child_environ(ambient: Ambient, roots: Roots | None) -> Mapping[str, str]:
    """The environment a command hands on: the picked names, then what `roots` say. Without roots
    there is no `HOME` and no folder variable at all."""
    from yakiire.core.proc import pick_env

    picked = pick_env(PASS_THROUGH_NAMES, source=ambient.environ)
    return MappingProxyType(picked) if roots is None else rooted(ambient, roots, picked)


class _RootedRunner:
    """A `CommandRunner` whose every call runs in the home and agent folders of the roots."""

    def __init__(self, inner: CommandRunner, ambient: Ambient, roots: Roots) -> None:
        self._inner = inner
        self._ambient = ambient
        self._roots = roots

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CommandOutput:
        given = None if env is None else rooted(self._ambient, self._roots, env)
        return self._inner.run(argv, cwd=cwd, env=given)


def runner_for(ambient: Ambient, roots: Roots) -> CommandRunner:
    """The real command runner of one command."""
    from yakiire.install.runner import Runner

    inner = Runner(env=child_environ(ambient, roots), cwd=_working_folder(roots))
    return _RootedRunner(inner, ambient, roots)


# --- the marketplace and the configuration --------------------------------------------------------


def trusted_marketplace(roots: Roots) -> MarketplaceRef | None:
    """The marketplace `<state folder>/local.yaml` names, or None when it names none."""
    from yakiire.install.layers import HOME_LOCAL_FILE, MarketplaceRef, read_layer

    path = state_folder(roots) / HOME_LOCAL_FILE
    doc = read_layer(path, "local", f"local:{HOME_LOCAL_FILE}")
    if doc is None:
        return None
    block = doc.marketplace
    name, url, ref, max_tier = (
        value if isinstance(value, str) else None
        for value in (block.get(key) for key in ("name", "url", "ref", "max_tier"))
    )
    return None if name is None else MarketplaceRef(name, url, ref, max_tier)


def marketplace_dir_for(roots: Roots) -> Path | None:
    """The synced release of the trusted marketplace, or None without one.

    It reads no other layer, so `persona set` still works while another layer is broken. A
    `local.yaml` that cannot be read means no copy here; `config_for` reports what is wrong in it.
    """
    from yakiire.install.sync.release import SyncLayout, current_sha12

    try:
        marketplace = trusted_marketplace(roots)
        if marketplace is None or marketplace.name is None:
            return None
        layout = SyncLayout(state_folder(roots))
        sha12 = current_sha12(layout, marketplace.name)
        if sha12 is None:
            return None
        release = layout.releases(marketplace.name) / sha12
    except InstallError:
        return None
    return real(release) if release.is_dir() else None


def _catalog_named(catalog: Catalog | None, name: str | None) -> Catalog:
    if catalog is None:
        raise install_error("E_MARKETPLACE_INVALID", NO_COPY_MESSAGE, {"reason": "no_release"})
    if name is not None and name != catalog.name:
        raise install_error(
            "E_MARKETPLACE_INVALID", OTHER_MARKETPLACE_MESSAGE, {"reason": "other_marketplace"}
        )
    return catalog


def config_for(roots: Roots, environ: Mapping[str, str]) -> ConfigBundle:
    """The layers of `roots`, folded with the tier cap, and the loader of the capped catalog.

    Without a synced copy the layers fold over an empty catalog, and asking for the catalog is the
    refusal that says to set the marketplace and sync.
    """
    from yakiire.install.catalog import load_catalog
    from yakiire.install.catalog_model import Catalog
    from yakiire.install.layers import ResolveContext, load_layers, merge_layers_capped

    release = marketplace_dir_for(roots)
    docs = load_layers(
        ResolveContext(
            cwd=_working_folder(roots),
            yakiire_home=state_folder(roots),
            marketplace_dir=release,
            env=environ,
        )
    )
    if release is None:
        nothing = Catalog(name="", owner="", root=state_folder(roots), release_id="", plugins=())
        cfg, _ = merge_layers_capped(docs, nothing)
        return ConfigBundle(docs, cfg, partial(_catalog_named, None))
    cfg, capped = merge_layers_capped(docs, load_catalog(release))
    return ConfigBundle(docs, cfg, partial(_catalog_named, capped))


# --- the dependencies -----------------------------------------------------------------------------


def prompt_of(ambient: Ambient) -> Prompt | None:
    """A yes/no question on the terminal, or None without a terminal. No answer means no."""
    if not ambient.is_terminal:
        return None

    def ask(question: str) -> bool:
        try:
            answer = ambient.read_line(f"{question} [y/N] ")
        except EOFError:
            return False
        return answer.strip().lower() in YES_ANSWERS

    return ask


class _Command:
    """One command's lookups. `environ` and `spawn` are handed no roots, so the roots `roots_for`
    built last are kept for them: a process runs one command."""

    def __init__(self, ambient: Ambient, start_sync: SyncSpawn | None) -> None:
        self._ambient = ambient
        self._start_sync = start_sync
        self._roots: Roots | None = None

    def roots_for(self, home: Path | None, cwd: Path | None) -> Roots:
        self._roots = roots_for(self._ambient, home, cwd)
        return self._roots

    def environ(self) -> Mapping[str, str]:
        return child_environ(self._ambient, self._roots)

    def spawn(self, request: SyncSpawnRequest) -> int | None:
        from yakiire.install.auto_sync import proc_spawn

        if self._roots is None:
            raise ValueError("no roots were looked up for this sync")
        start = proc_spawn if self._start_sync is None else self._start_sync
        return start(replace(request, env=rooted(self._ambient, self._roots, request.env)))


def context_deps(ambient: Ambient, *, start_sync: SyncSpawn | None = None) -> InstallCliDeps:
    """The inert dependencies with everything but the engine and the exec function filled in.

    Nothing is read or started here. `start_sync` replaces the detached spawn of the background
    sync; either way the child's home and agent folders are those of the command's roots.
    """
    command = _Command(ambient, start_sync)
    return replace(
        default_deps(),
        environ=command.environ,
        roots_for=command.roots_for,
        config_for=config_for,
        runner_for=partial(runner_for, ambient),
        prompt=prompt_of(ambient),
        spawn=command.spawn,
        marketplace_dir_for=marketplace_dir_for,
    )

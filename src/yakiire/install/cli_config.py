"""The config app: `show`, `validate` and `path` (W9-U8).

NOT REGISTERED: `src/yakiire/cli.py` is not edited. `build_config_app(deps)` returns a Typer app of
three commands over the injected dependencies (`deps` None is the inert `default_deps()`, so every
command ends in the refusal "not wired in this build" until a later wave writes the composition
root). Every command takes its own `--home`, `--cwd`, `--json` or `--format` and `-q`.

All three commands only read. They write nothing, spawn no sync (the app is not one of the three
commands that may), open no database and load no catalog (`ConfigBundle.catalog_for` is never
called). Every line goes through `cli_out`, every body runs under `cli_exit.guarded`.

* SHOW prints the effective configuration (group, personas, agents, plugins, skills, marketplace,
  sync, mcp) of `deps.config_for`. `--explain` adds `declared_by` to every plugin and skill and,
  for each field of marketplace, sync and mcp, the reference of the layer that set it (or
  "default"). `--layer NAME` shows the layers instead: NAME is a layer kind (every layer of that
  kind that was read, PROPOSAL: a kind such as `persona` or `local` can hold several) or the exact
  reference of one layer; any other NAME is a usage error (exit 2, a fixed text that never repeats
  it). `--layer` with `--explain` is a usage error too, never a dropped option.
* VALIDATE reads every layer FILE on its own and reports each broken one (`E_CONFIG_*`, the layer
  reference in the message, exit 2), so one run lists every problem of the files. Only when every
  file reads does it ask `deps.config_for` for the cross-layer problems (a version conflict, an
  unknown persona or group), which stop at the first. `-q` prints nothing when all is well
  (PROPOSAL: the exit status is the result); `--json` prints `{"ok": true, "layers": [...]}`.
* PATH lists the layer file locations that are looked at, whether each is found, missing or
  unreadable, and no content. It does not load the configuration, so it still works while a layer
  is broken; for that reason the persona and group files (named by other layers) are not listed
  (PROPOSAL). The company defaults are built in and have no path.

NO SECRET IS EVER READ OR PRINTED. The mcp block shows `token_env` (the NAME of a variable) and
`token_file` (a PATH) exactly as the layer wrote them; no command opens that file or reads that
variable.

The locations of the file layers repeat the reference scheme of `layers` (`user:user.yaml`,
`repo:.yakiire/yakiire.yaml`, `dir:...`, `local:...`); a test pins that the two agree.
"""

from __future__ import annotations

import dataclasses
import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Annotated, Final, get_args

import typer

from yakiire.cli_common import OutputFormat
from yakiire.install.cli_args import (
    CwdOption,
    HomeOption,
    InstallFormatOption,
    InstallJsonOption,
    QuietOption,
    resolve_format,
)
from yakiire.install.cli_deps import InstallCliDeps, default_deps
from yakiire.install.cli_exit import guarded, status_of, usage_error
from yakiire.install.cli_help import APP_HELP, COMMAND_HELP, OPTION_HELP
from yakiire.install.cli_out import say, say_json
from yakiire.install.errors import InstallError

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from yakiire.install.cli_deps import ConfigBundle
    from yakiire.install.layer_schema import FileLayerKind, LayerDoc
    from yakiire.install.roots import Roots
    from yakiire.install.seam import ItemRequest

__all__ = ["BAD_LAYER", "EXPLAIN_WITH_LAYER", "build_config_app"]

BLOCKS: Final = ("marketplace", "sync", "mcp")
BAD_LAYER: Final = "the layer is not one of the layer kinds ({kinds}) or the reference of a layer"
EXPLAIN_WITH_LAYER: Final = "--explain describes the effective configuration, not a single layer"
NONE_SHOWN: Final = "-"
BUILTIN_SHOWN: Final = "built in"
INDENT: Final = "  "
STATE_BUILTIN: Final = "builtin"
STATE_FOUND: Final = "found"
STATE_MISSING: Final = "missing"
STATE_UNREADABLE: Final = "unreadable"
DEFAULTS_REF: Final = "company:defaults.yaml"
COMPANY_REF: Final = "company:config/company.yaml"
REPO_REF: Final = "repo:.yakiire/yakiire.yaml"
SET_BY_KEY: Final = "set_by"

ExplainOption = Annotated[bool, typer.Option("--explain", help=OPTION_HELP["--explain"])]
LayerOption = Annotated[str | None, typer.Option("--layer", help=OPTION_HELP["--layer"])]


@dataclass(frozen=True, slots=True)
class _Flags:
    """The raw values every config command takes."""

    home: Path | None
    cwd: Path | None
    as_json: bool
    fmt: OutputFormat | None
    quiet: bool


@dataclass(frozen=True, slots=True)
class _Location:
    """One layer file that is looked at; `path` is None for the built-in company defaults."""

    kind: FileLayerKind
    ref: str
    path: Path | None
    scope_dir: Path | None = None


def _is_json(flags: _Flags) -> bool:
    return resolve_format(flags.fmt, flags.as_json) is OutputFormat.JSON


# --- the views: one plain structure per thing shown, for the text and the JSON alike -----------


def _plain(value: object) -> object:
    """A layer field as a JSON type (a validated layer only holds str, int, bool and None)."""
    return value if value is None or isinstance(value, str | int | float | bool) else str(value)


def _item_view(item: ItemRequest, explain: bool) -> dict[str, object]:
    view: dict[str, object] = {
        "name": item.name,
        "marketplace": item.marketplace,
        "version": item.version,
        "agents": None if item.agents is None else list(item.agents),
    }
    return {**view, "declared_by": list(item.declared_by)} if explain else view


def _set_by(docs: Sequence[LayerDoc], block: str) -> dict[str, str]:
    """For each field of `block`, the reference of the last layer that set it."""
    found: dict[str, str] = {}
    for doc in docs:
        found = {**found, **{str(name): doc.ref for name in getattr(doc, block)}}
    return found


def _config_view(bundle: ConfigBundle, explain: bool) -> dict[str, object]:
    cfg = bundle.cfg
    blocks = {name: dataclasses.asdict(getattr(cfg, name)) for name in BLOCKS}
    view: dict[str, object] = {
        "group": cfg.group,
        "personas": list(cfg.personas),
        "agents": list(cfg.agents),
        "plugins": [_item_view(item, explain) for item in cfg.plugins],
        "skills": [_item_view(item, explain) for item in cfg.skills],
        **blocks,
    }
    if not explain:
        return view
    setters = {name: _set_by(bundle.docs, name) for name in BLOCKS}
    explained = {
        name: {field: setters[name].get(field) for field in blocks[name]} for name in BLOCKS
    }
    return {**view, SET_BY_KEY: explained}


def _layer_view(doc: LayerDoc) -> dict[str, object]:
    return {
        "ref": doc.ref,
        "kind": doc.kind,
        "scope_dir": None if doc.scope_dir is None else str(doc.scope_dir),
        "description": doc.description,
        "group": doc.group,
        "personas": list(doc.personas),
        "agents": list(doc.agents),
        "plugins": [_item_view(item, False) for item in doc.plugins],
        "skills": [_item_view(item, False) for item in doc.skills],
        **{
            name: {str(key): _plain(value) for key, value in getattr(doc, name).items()}
            for name in BLOCKS
        },
    }


# --- the text ----------------------------------------------------------------------------------


def _scalar(value: object) -> str:
    if value is None:
        return NONE_SHOWN
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _joined(values: Sequence[object], separator: str) -> str:
    return separator.join(_scalar(value) for value in values) if values else NONE_SHOWN


def _item_text(item: Mapping[str, object]) -> str:
    parts = [_scalar(item["name"])]
    for key, value in item.items():
        if key == "name" or value is None:
            continue
        shown = _joined(value, ",") if isinstance(value, list) else _scalar(value)
        parts.append(f"{key}={shown}")
    return " ".join(parts)


def _block_lines(
    name: str, block: Mapping[str, object], explained: Mapping[str, object] | None
) -> list[str]:
    if not block:
        return [f"{name}: {NONE_SHOWN}"]
    setters = explained.get(name) if explained is not None else None
    lines = [f"{name}:"]
    for field, value in block.items():
        suffix = ""
        if isinstance(setters, dict):
            setter = setters.get(field)
            suffix = f" (set by {_scalar(setter)})" if setter is not None else " (default)"
        lines.append(f"{INDENT}{field}: {_scalar(value)}{suffix}")
    return lines


def _render(view: Mapping[str, object]) -> list[str]:
    explained = view.get(SET_BY_KEY)
    lines: list[str] = []
    for key, value in view.items():
        if key == SET_BY_KEY:
            continue
        if isinstance(value, dict):
            lines.extend(
                _block_lines(key, value, explained if isinstance(explained, dict) else None)
            )
        elif isinstance(value, list) and value and isinstance(value[0], dict):
            lines.append(f"{key}:")
            lines.extend(f"{INDENT}{_item_text(item)}" for item in value)
        elif isinstance(value, list):
            lines.append(f"{key}: {_joined(value, ', ')}")
        else:
            lines.append(f"{key}: {_scalar(value)}")
    return lines


# --- show --------------------------------------------------------------------------------------


def _roots(deps: InstallCliDeps, flags: _Flags) -> Roots:
    return deps.roots_for(flags.home, flags.cwd)


def _bundle(deps: InstallCliDeps, roots: Roots) -> ConfigBundle:
    return deps.config_for(roots, deps.environ())


def _select(docs: Sequence[LayerDoc], name: str) -> tuple[LayerDoc, ...]:
    """The layers of `--layer NAME`: all of a kind, or the one layer of that reference."""
    from yakiire.install.layer_schema import LayerKind

    kinds = get_args(LayerKind)
    if name in kinds:
        return tuple(doc for doc in docs if doc.kind == name)
    chosen = tuple(doc for doc in docs if doc.ref == name)
    if chosen:
        return chosen
    usage_error(BAD_LAYER.format(kinds=", ".join(kinds)))


def _print_layers(views: Sequence[Mapping[str, object]], name: str, flags: _Flags) -> None:
    if _is_json(flags):
        say_json({"layers": list(views)})
        return
    if not views:
        say(f"no layer of kind {name} was read")
        return
    for index, view in enumerate(views):
        if index:
            say("")
        for line in _render(view):
            say(line)


def _show(deps: InstallCliDeps, flags: _Flags, explain: bool, layer: str | None) -> None:
    if layer is not None and explain:
        usage_error(EXPLAIN_WITH_LAYER)
    bundle = _bundle(deps, _roots(deps, flags))
    if layer is not None:
        chosen = _select(bundle.docs, layer)
        _print_layers([_layer_view(doc) for doc in chosen], layer, flags)
        return
    view = _config_view(bundle, explain)
    if _is_json(flags):
        say_json(view)
        return
    for line in _render(view):
        say(line)


# --- where the layer files are -----------------------------------------------------------------


def _relative(root: Path, folder: Path) -> str:
    from yakiire.core.terminal import printable

    return printable(PurePosixPath(*folder.relative_to(root).parts).as_posix())


def _project_locations(root: Path, cwd: Path) -> tuple[_Location, ...]:
    from yakiire.install import layers, repo_root

    def file_of(folder: Path) -> Path:
        return folder / layers.YAKIIRE_DIR / layers.LAYER_FILE

    found = [_Location("repo", REPO_REF, file_of(root), root)]
    try:
        chain = repo_root.dir_chain(root, cwd)
    except ValueError:
        return tuple(found)  # the working folder is not below the root: no dir layers
    for folder in chain[1:]:
        ref = f"dir:{_relative(root, folder)}/{layers.YAKIIRE_DIR}/{layers.LAYER_FILE}"
        found.append(_Location("dir", ref, file_of(folder), folder))
    return tuple(found)


def _local_locations(root: Path | None, cwd: Path | None) -> tuple[_Location, ...]:
    from yakiire.install import layers

    base = root if root is not None else cwd
    if base is None:
        return ()
    folders = [base] if cwd is None or cwd == base else [base, cwd]
    found: list[_Location] = []
    for folder in folders:
        prefix = "" if folder == base else f"{_relative(base, folder)}/"
        ref = f"local:{prefix}{layers.LOCAL_FILE}"
        found.append(_Location("local", ref, folder / layers.LOCAL_FILE, folder))
    return tuple(found)


def _locations(roots: Roots, marketplace_dir: Path | None) -> tuple[_Location, ...]:
    """Every layer file looked at, in the order the layers are folded (company first)."""
    from yakiire.install import layers, persona
    from yakiire.install.roots import real

    company = persona.company_file(marketplace_dir)
    found: list[_Location] = [_Location("company", DEFAULTS_REF, None)]
    if company is not None:
        found.append(_Location("company", COMPANY_REF, company))
    root = None if roots.project is None else real(roots.project)
    cwd = None if roots.cwd is None else real(roots.cwd)
    if root is not None:
        found.extend(_project_locations(root, root if cwd is None else cwd))
    if roots.state_home is not None:
        found.append(
            _Location("user", f"user:{layers.USER_FILE}", roots.state_home / layers.USER_FILE)
        )
    found.extend(_local_locations(root, cwd))
    return tuple(found)


def _state(path: Path | None) -> str:
    if path is None:
        return STATE_BUILTIN
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return STATE_MISSING
    except OSError:
        return STATE_UNREADABLE
    return STATE_FOUND


def _path(deps: InstallCliDeps, flags: _Flags) -> None:
    roots = _roots(deps, flags)
    rows = [
        {
            "ref": loc.ref,
            "kind": loc.kind,
            "path": None if loc.path is None else str(loc.path),
            "state": _state(loc.path),
        }
        for loc in _locations(roots, deps.marketplace_dir_for(roots))
    ]
    if _is_json(flags):
        say_json({"layers": rows})
        return
    for row in rows:
        if flags.quiet:
            if row["path"] is not None:
                say(str(row["path"]))
            continue
        say(f"{row['ref']}  {row['state']}  {row['path'] or BUILTIN_SHOWN}")


# --- validate ----------------------------------------------------------------------------------


def _problem(location: _Location) -> InstallError | None:
    from yakiire.install.layers import read_layer

    if location.path is None:
        return None
    try:
        read_layer(location.path, location.kind, location.ref, location.scope_dir)
    except InstallError as error:
        return error
    return None


def _validate(deps: InstallCliDeps, flags: _Flags) -> None:
    roots = _roots(deps, flags)
    found = (_problem(loc) for loc in _locations(roots, deps.marketplace_dir_for(roots)))
    problems = tuple(error for error in found if error is not None)
    if problems:
        for error in problems:
            say(f"error: {error}", err=True)
        raise typer.Exit(max(status_of(error) for error in problems))
    refs = [doc.ref for doc in _bundle(deps, roots).docs]
    if _is_json(flags):
        say_json({"ok": True, "layers": refs})
    elif not flags.quiet:
        for ref in refs:
            say(f"layer: {ref}")
        say(f"ok: {len(refs)} layers")


# --- the app -----------------------------------------------------------------------------------


def _bind_show(deps: InstallCliDeps) -> Callable[..., None]:
    def show_command(
        explain: ExplainOption = False,
        layer: LayerOption = None,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _Flags(home, cwd, as_json, fmt, quiet)
        guarded(lambda: _show(deps, flags, explain, layer))

    return show_command


def _bind_validate(deps: InstallCliDeps) -> Callable[..., None]:
    def validate_command(
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _Flags(home, cwd, as_json, fmt, quiet)
        guarded(lambda: _validate(deps, flags))

    return validate_command


def _bind_path(deps: InstallCliDeps) -> Callable[..., None]:
    def path_command(
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _Flags(home, cwd, as_json, fmt, quiet)
        guarded(lambda: _path(deps, flags))

    return path_command


def build_config_app(deps: InstallCliDeps | None = None) -> typer.Typer:
    """The config app: `show`, `validate` and `path` (`deps` None is the inert default)."""
    bound = default_deps() if deps is None else deps
    app = typer.Typer(add_completion=False, no_args_is_help=False, help=APP_HELP["config"])
    app.command(name="show", help=COMMAND_HELP["config show"])(_bind_show(bound))
    app.command(name="validate", help=COMMAND_HELP["config validate"])(_bind_validate(bound))
    app.command(name="path", help=COMMAND_HELP["config path"])(_bind_path(bound))
    return app

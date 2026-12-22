"""The persona app: `list`, `show`, `set` and `unset` (W9-U7).

NOT REGISTERED: `src/yakiire/cli.py` is not edited. `build_persona_app(deps)` returns a Typer app
of four commands over the injected dependencies (`deps` None is the inert `default_deps()`, so
every command ends in the refusal "not wired in this build" until a later wave writes the
composition root). Every command takes its own `--home`, `--cwd`, `--json` or `--format` and `-q`.

WHERE: the user layer file is `<roots.state_home>/user.yaml` (the folder `auto_sync` and the state
files use too) and the marketplace copy comes from `deps.marketplace_dir_for(roots)`. Neither
needs the layered configuration, so the four commands work while another layer is broken: that is
how a bad persona is repaired. A roots object without a state folder is the typed refusal "not
wired in this build" (exit 1).

* LIST shows every persona that can be set (the shipped ones and the marketplace files that `set`
  would accept), plus a name that is set but no longer exists (source `missing`), and marks the
  ones set in the user layer or by `YAKIIRE_PERSONAS`. With `-q` only the names are printed.
* SHOW NAME prints the text of one persona. The text of a marketplace file is untrusted: every
  line goes through `cli_out`, so an escape sequence or a forged `error:` line is shown as visible
  escapes. A marketplace file of the name replaces the shipped one, as the layer loader does.
* SET NAME... makes the list the personas of the user layer, in the order given, each once. A name
  that is not a plain name is a usage error (exit 2, a fixed text that never repeats it); a plain
  name that is not a known persona is E_UNKNOWN_PERSONA (exit 2) and nothing is written.
* UNSET NAME takes one name out of the list; a name that is not set is a no-op with exit 0
  (PROPOSAL).

Only `persona_edit` writes, and only `<state>/user.yaml`. No command spawns a background sync or
starts a process. "Known" is one rule for every command: `_source_of`. Every body runs under
`cli_exit.guarded`; every line is printed by `cli_out`.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

import typer

from yakiire.cli_common import OutputFormat
from yakiire.install import persona
from yakiire.install.cli_args import (
    CwdOption,
    HomeOption,
    InstallFormatOption,
    InstallJsonOption,
    QuietOption,
    resolve_format,
)
from yakiire.install.cli_deps import NOT_WIRED_CODE, NOT_WIRED_MESSAGE, InstallCliDeps, default_deps
from yakiire.install.cli_exit import guarded, usage_error
from yakiire.install.cli_help import APP_HELP, ARGUMENT_HELP, COMMAND_HELP
from yakiire.install.cli_out import say, say_json
from yakiire.install.errors import InstallError, install_error
from yakiire.install.layer_schema import MAX_LIST_ENTRIES, shown_key

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

__all__ = ["BAD_PERSONA", "build_persona_app"]

BAD_PERSONA: Final = "the persona name is not a plain lowercase name of letters, digits, . _ and -"
SOURCE_BUILTIN: Final = "builtin"
SOURCE_MARKETPLACE: Final = "marketplace"
SOURCE_MISSING: Final = "missing"
SET_IN_USER: Final = "user"
SET_IN_ENV: Final = "env"
NONE_SHOWN: Final = "-"
TEXT_INDENT: Final = "    "
PERSONA_FILE_SUFFIX: Final = ".yaml"
CLI_PERSONA_ENV_SPLIT_PATTERN: Final = re.compile(r"[,\s]+")

PersonaArgument = Annotated[str, typer.Argument(metavar="PERSONA", help=ARGUMENT_HELP["PERSONA"])]
PersonasArgument = Annotated[
    list[str], typer.Argument(metavar="PERSONA...", help=ARGUMENT_HELP["PERSONA"])
]


@dataclass(frozen=True, slots=True)
class _Flags:
    """The raw values every persona command takes."""

    home: Path | None
    cwd: Path | None
    as_json: bool
    fmt: OutputFormat | None
    quiet: bool


@dataclass(frozen=True, slots=True)
class _Where:
    """The user layer file, the marketplace copy (None without one) and the environment."""

    user_file: Path
    marketplace_dir: Path | None
    environ: Mapping[str, str]


def _is_json(flags: _Flags) -> bool:
    return resolve_format(flags.fmt, flags.as_json) is OutputFormat.JSON


def _where(deps: InstallCliDeps, flags: _Flags) -> _Where:
    from yakiire.install.persona_edit import user_file_of

    roots = deps.roots_for(flags.home, flags.cwd)
    if roots.state_home is None:
        what = "the state folder"
        raise install_error(
            NOT_WIRED_CODE,
            NOT_WIRED_MESSAGE.format(what=what),
            {"reason": "not_wired", "what": what},
        )
    return _Where(user_file_of(roots.state_home), deps.marketplace_dir_for(roots), deps.environ())


def _require_plain(name: str) -> None:
    if not persona.valid_name(name):
        usage_error(BAD_PERSONA)


# --- what exists -------------------------------------------------------------------------------


def _marketplace_file(marketplace_dir: Path | None, name: str) -> Path | None:
    """The persona file of the marketplace copy: a regular file, never a link or a folder."""
    path = persona.persona_file(marketplace_dir, name)
    if path is None:
        return None
    try:
        info = os.lstat(path)
    except OSError:
        return None  # not there, or not examinable: it is not offered
    return path if stat.S_ISREG(info.st_mode) else None


def _source_of(marketplace_dir: Path | None, name: str) -> str | None:
    """Where a persona comes from, or None when `set` would refuse it (the one rule of "known")."""
    if _marketplace_file(marketplace_dir, name) is not None:
        return SOURCE_MARKETPLACE
    return SOURCE_BUILTIN if persona.builtin_persona_text(name) is not None else None


def _marketplace_names(marketplace_dir: Path | None) -> tuple[str, ...]:
    if marketplace_dir is None:
        return ()
    folder = marketplace_dir / persona.CONFIG_DIR / persona.PERSONA_DIR
    try:
        with os.scandir(folder) as entries:
            stems = [e.name.removesuffix(PERSONA_FILE_SUFFIX) for e in entries]
    except (FileNotFoundError, NotADirectoryError):
        return ()
    except OSError as exc:
        raise install_error(
            "E_CONFIG_PARSE", "the persona folder cannot be read", {"reason": "unreadable"}
        ) from exc
    return tuple(sorted(s for s in stems if _marketplace_file(marketplace_dir, s) is not None))


def _env_names(environ: Mapping[str, str]) -> tuple[str, ...]:
    """The names of `YAKIIRE_PERSONAS`, split as the layer loader splits them."""
    from yakiire.install.layers import ENV_PERSONAS

    raw = environ.get(ENV_PERSONAS, "")
    return tuple(dict.fromkeys(n for n in CLI_PERSONA_ENV_SPLIT_PATTERN.split(raw) if n))


def _set_in(name: str, user: tuple[str, ...], env: tuple[str, ...]) -> list[str]:
    return [label for label, names in ((SET_IN_USER, user), (SET_IN_ENV, env)) if name in names]


def _unknown(name: str) -> InstallError:
    shown = shown_key(name)
    return install_error(
        "E_UNKNOWN_PERSONA", f"persona {shown!r} is not a known persona", {"persona": shown}
    )


# --- list --------------------------------------------------------------------------------------


def _list(deps: InstallCliDeps, flags: _Flags) -> None:
    from yakiire.install.persona_edit import read_personas

    where = _where(deps, flags)
    user = read_personas(where.user_file)
    env = _env_names(where.environ)
    shipped = tuple(persona.BUILTIN_PERSONAS)
    names = (*shipped, *_marketplace_names(where.marketplace_dir), *user, *env)
    rows = [
        (name, _source_of(where.marketplace_dir, name) or SOURCE_MISSING, _set_in(name, user, env))
        for name in sorted(dict.fromkeys(names))[:MAX_LIST_ENTRIES]
    ]
    if _is_json(flags):
        say_json({"personas": [{"name": n, "source": s, "set_in": marks} for n, s, marks in rows]})
        return
    for name, source, marks in rows:
        if flags.quiet:
            say(name)
            continue
        say(f"{name:<24} {source:<12} {', '.join(marks) or NONE_SHOWN}")


# --- show --------------------------------------------------------------------------------------


def _text_of(marketplace_dir: Path | None, name: str) -> tuple[str, str]:
    """The source and the text of a persona; the file text is untrusted and capped."""
    path = _marketplace_file(marketplace_dir, name)
    if path is not None:
        from yakiire.core.safeio import UnsafeFile, read_untrusted_text
        from yakiire.install.layers import MAX_LAYER_BYTES

        try:
            return SOURCE_MARKETPLACE, read_untrusted_text(path, max_bytes=MAX_LAYER_BYTES)
        except UnsafeFile as exc:
            raise install_error(
                "E_CONFIG_PARSE",
                f"the persona file is not usable ({exc.reason})",
                {"reason": exc.reason},
            ) from exc
    shipped = persona.builtin_persona_text(name)
    if shipped is None:
        raise _unknown(name)
    return SOURCE_BUILTIN, shipped


def _show(deps: InstallCliDeps, flags: _Flags, name: str) -> None:
    from yakiire.install.persona_edit import read_personas

    _require_plain(name)
    where = _where(deps, flags)
    source, text = _text_of(where.marketplace_dir, name)
    marks = _set_in(name, read_personas(where.user_file), _env_names(where.environ))
    if _is_json(flags):
        say_json({"persona": name, "source": source, "set_in": marks, "lines": text.splitlines()})
        return
    say(f"{name}  {source}  {', '.join(marks) or NONE_SHOWN}")
    for line in text.splitlines():
        say(f"{TEXT_INDENT}{line}")  # indented: no line of a persona can pass for one of ours


# --- set and unset -----------------------------------------------------------------------------


def _print_result(personas: tuple[str, ...], flags: _Flags) -> None:
    if _is_json(flags):
        say_json({"personas": list(personas)})
        return
    say(f"personas: {', '.join(personas) or NONE_SHOWN}")


def _set(deps: InstallCliDeps, flags: _Flags, names: tuple[str, ...]) -> None:
    from yakiire.install.persona_edit import set_personas

    for name in names:
        _require_plain(name)
    where = _where(deps, flags)

    def known(name: str) -> bool:
        return _source_of(where.marketplace_dir, name) is not None

    _print_result(set_personas(where.user_file, names, known=known), flags)


def _unset(deps: InstallCliDeps, flags: _Flags, name: str) -> None:
    from yakiire.install.persona_edit import unset_persona

    _require_plain(name)
    where = _where(deps, flags)
    _print_result(unset_persona(where.user_file, name), flags)


# --- the app -----------------------------------------------------------------------------------


def _bind_list(deps: InstallCliDeps) -> Callable[..., None]:
    def list_command(
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _Flags(home, cwd, as_json, fmt, quiet)
        guarded(lambda: _list(deps, flags))

    return list_command


def _bind_show(deps: InstallCliDeps) -> Callable[..., None]:
    def show_command(
        name: PersonaArgument,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _Flags(home, cwd, as_json, fmt, quiet)
        guarded(lambda: _show(deps, flags, name))

    return show_command


def _bind_set(deps: InstallCliDeps) -> Callable[..., None]:
    def set_command(
        names: PersonasArgument,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _Flags(home, cwd, as_json, fmt, quiet)
        guarded(lambda: _set(deps, flags, tuple(names)))

    return set_command


def _bind_unset(deps: InstallCliDeps) -> Callable[..., None]:
    def unset_command(
        name: PersonaArgument,
        home: HomeOption = None,
        cwd: CwdOption = None,
        as_json: InstallJsonOption = False,
        fmt: InstallFormatOption = None,
        quiet: QuietOption = False,
    ) -> None:
        flags = _Flags(home, cwd, as_json, fmt, quiet)
        guarded(lambda: _unset(deps, flags, name))

    return unset_command


def build_persona_app(deps: InstallCliDeps | None = None) -> typer.Typer:
    """The persona app: `list`, `show`, `set` and `unset` (`deps` None is the inert default)."""
    bound = default_deps() if deps is None else deps
    app = typer.Typer(add_completion=False, no_args_is_help=False, help=APP_HELP["persona"])
    app.command(name="list", help=COMMAND_HELP["persona list"])(_bind_list(bound))
    app.command(name="show", help=COMMAND_HELP["persona show"])(_bind_show(bound))
    app.command(name="set", help=COMMAND_HELP["persona set"])(_bind_set(bound))
    app.command(name="unset", help=COMMAND_HELP["persona unset"])(_bind_unset(bound))
    return app

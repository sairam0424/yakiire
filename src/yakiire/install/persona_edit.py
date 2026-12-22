"""Edit the `personas` key of the user layer file and nothing else (W9-U7).

The file is `<YAKIIRE_HOME>/user.yaml` (the caller passes the path; nothing here reads the process
environment or asks for the home folder). `set_personas` and `unset_persona` are the only writers:

1. every name is checked with `persona.valid_name` before any path is built (`../x` and `a/b` have
   no file) and, for `set`, must be known (`known` is the caller's test: a shipped persona or a
   file of the marketplace copy). A name that is not a plain name, or not known, is
   E_UNKNOWN_PERSONA (exit 2) and nothing is read or written. `unset` does not ask `known`: a
   persona that has since left the marketplace must stay removable;
2. the file is read through `core.safeio.read_untrusted_text` with the layer cap (a symlink, a pipe,
   a file over 256 KiB or text that is not UTF-8 is refused) and validated by the layer schema for
   kind `user`, so a file that is already invalid is never rewritten;
3. the text is rewritten by a ruamel round trip that assigns the one key, so every other key (an
   `x-*` extension among them), every comment and the order of the keys stay as they were; a new
   file is `version: 1` and `personas`. ruamel is imported inside the function (IC-13). The
   indentation of block lists is normalised by the emitter; that is the only cosmetic change;
4. the produced text is validated again BEFORE it is written: it must pass the same schema, hold
   exactly the wanted personas, and every key but `personas` must have the same value as before;
5. the bytes are written with `core.safeio.write_private_file` (a new file in the same folder,
   fsynced, then renamed over the old one, mode 0600; a symlink destination is refused). The only
   other thing made is the folder of the file, when it is missing (mode 0700).

A call that would not change the list (`set` of the same list, `unset` of a name that is not set,
`unset` with no file) writes nothing and creates nothing. Both functions return the personas now
set in the user layer.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from io import StringIO
from pathlib import Path
from typing import Final

from yakiire.core.safeio import UnsafeFile, read_untrusted_text, write_private_file
from yakiire.core.strictyaml import load_mapping
from yakiire.install import persona
from yakiire.install.errors import InstallError, install_error
from yakiire.install.layer_schema import LAYER_VERSION, fail, parse_layer_text, shown_key

__all__ = [
    "PERSONAS_KEY",
    "USER_REF",
    "read_personas",
    "set_personas",
    "unset_persona",
    "user_file_of",
]

PERSONAS_KEY: Final = "personas"
USER_REF: Final = "user:user.yaml"
USER_FOLDER_MODE: Final = 0o700
YAML_WIDTH: Final = 4096
BLOCK_SEQUENCE_INDENT: Final = 4
BLOCK_SEQUENCE_OFFSET: Final = 2


def user_file_of(state_home: Path) -> Path:
    """The user layer file of a state folder (`$YAKIIRE_HOME`)."""
    from yakiire.install.layers import USER_FILE

    return state_home / USER_FILE


def read_personas(user_file: Path) -> tuple[str, ...]:
    """The personas the user layer sets; a missing file sets none, a bad file is refused."""
    text = _read_text(user_file)
    return () if text is None else parse_layer_text(text, "user", USER_REF).personas


def set_personas(
    user_file: Path, names: Sequence[str], *, known: Callable[[str], bool]
) -> tuple[str, ...]:
    """Make `names` (in this order, each once) the personas of the user layer.

    Every name must be a plain name (all are checked first, before `known` is asked) that `known`
    accepts, or nothing is touched. An empty `names`
    clears the key.
    """
    wanted = tuple(dict.fromkeys(names))
    for name in wanted:
        _require_plain(name)
    for name in wanted:
        if not known(name):
            raise _unknown(name, "is not a known persona")
    return _edit(user_file, lambda _current: wanted)


def unset_persona(user_file: Path, name: str) -> tuple[str, ...]:
    """Take `name` out of the personas of the user layer; a name that is not set is a no-op."""
    _require_plain(name)

    def without(current: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(item for item in current if item != name)

    return _edit(user_file, without)


def _unknown(name: str, why: str) -> InstallError:
    shown = shown_key(name)
    return install_error("E_UNKNOWN_PERSONA", f"persona {shown!r} {why}", {"persona": shown})


def _require_plain(name: str) -> None:
    if not persona.valid_name(name):
        raise _unknown(name, "is not a plain persona name")


def _read_text(user_file: Path) -> str | None:
    """The text of the user file, None when there is none; a file that is not safe to read is
    E_CONFIG_PARSE (the same error as a bad layer)."""
    try:
        os.lstat(user_file)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise fail(
            "E_CONFIG_PARSE", USER_REF, "the file cannot be read", reason="unreadable"
        ) from exc
    from yakiire.install.layers import MAX_LAYER_BYTES

    try:
        return read_untrusted_text(user_file, max_bytes=MAX_LAYER_BYTES)
    except UnsafeFile as exc:
        raise fail(
            "E_CONFIG_PARSE", USER_REF, f"the file is not usable ({exc.reason})", reason=exc.reason
        ) from exc


def _others(text: str) -> Mapping[str, object]:
    """Every top-level key of `text` but `personas`, as the strict loader reads them."""
    loaded = load_mapping(text)
    mapping = loaded.mapping
    return {} if mapping is None else {k: v for k, v in mapping.items() if k != PERSONAS_KEY}


def _render(text: str | None, wanted: tuple[str, ...]) -> str:
    """`text` with the `personas` key set to `wanted` (removed when empty), by a round trip."""
    from ruamel.yaml import YAML
    from ruamel.yaml.comments import CommentedMap

    yaml = YAML(typ="rt")
    yaml.indent(mapping=2, sequence=BLOCK_SEQUENCE_INDENT, offset=BLOCK_SEQUENCE_OFFSET)
    yaml.width = YAML_WIDTH
    data = None if text is None else yaml.load(text)
    if data is None:
        data = CommentedMap()
        data["version"] = LAYER_VERSION
    if wanted:
        data[PERSONAS_KEY] = list(wanted)
    elif PERSONAS_KEY in data:
        del data[PERSONAS_KEY]
    out = StringIO()
    yaml.dump(data, out)
    return out.getvalue()


def _check_round_trip(before: str | None, produced: str, wanted: tuple[str, ...]) -> None:
    """Refuse text that is not a valid user layer, holds other personas than `wanted`, or changed
    any other key."""
    doc = parse_layer_text(produced, "user", USER_REF)
    if doc.personas != wanted or (before is not None and _others(before) != _others(produced)):
        raise fail(
            "E_CONFIG_PARSE",
            USER_REF,
            "the edit would change more than the personas",
            reason="round_trip",
        )


def _write(user_file: Path, produced: str) -> None:
    try:
        user_file.parent.mkdir(mode=USER_FOLDER_MODE, parents=True, exist_ok=True)
        write_private_file(user_file, produced.encode("utf-8"))
    except UnsafeFile as exc:
        raise fail(
            "E_CONFIG_PARSE",
            USER_REF,
            f"the file cannot be replaced ({exc.reason})",
            reason=exc.reason,
        ) from exc
    except OSError as exc:
        raise fail(
            "E_CONFIG_PARSE", USER_REF, "the file cannot be written", reason="unwritable"
        ) from exc


def _edit(user_file: Path, change: Callable[[tuple[str, ...]], tuple[str, ...]]) -> tuple[str, ...]:
    text = _read_text(user_file)
    current = () if text is None else parse_layer_text(text, "user", USER_REF).personas
    wanted = change(current)
    if wanted == current:
        return current
    produced = _render(text, wanted)
    _check_round_trip(text, produced, wanted)
    _write(user_file, produced)
    return wanted

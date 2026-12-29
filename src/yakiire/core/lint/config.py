"""`yakiire-lint.toml`: the settings of a project for `lint check` (S01 4.2, D-S01-20).

Three keys, all optional: `targets` (a list of targets), `tier` (one tier) and `ignore` (a list of
rule ids; the command honours it at tier domain only). The file is found by walking up from the
first path (the nearest file wins) or named with `--config`, which replaces the search. It is the
author's own text, so it is read through `safeio` (no link, no pipe, at most `MAX_CONFIG_BYTES`,
strict UTF-8) and parsed with `tomllib`; a key that is not one of the three, a value of a wrong
type and text that is not TOML are a usage error that names the file (exit 2). What the file says
about the command line is not decided here: the flags win, and the command makes that so.
A key, a rule id or an error text that a message quotes from the file is redacted.
Standard library plus the base modules; no YAML or Markdown library.
"""

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final

from yakiire.core.redact_quoted import redact_quoted
from yakiire.core.safeio import UnsafeFile, read_untrusted_text
from yakiire.core.skillfmt.constants import TARGETS, TIERS, Target, Tier
from yakiire.core.skillfmt.errors import UsageError
from yakiire.core.terminal import printable

CONFIG_FILE_NAME: Final = "yakiire-lint.toml"
MAX_CONFIG_BYTES: Final = 65_536
SHOWN_KEY_CHARS: Final = (
    80  # a key longer than this is cut in a message (the file is at most 64 KiB)
)
_ELLIPSIS: Final = "..."

_TARGET_BY_NAME: Final[Mapping[str, Target]] = MappingProxyType({name: name for name in TARGETS})
_TIER_BY_NAME: Final[Mapping[str, Tier]] = MappingProxyType({name: name for name in TIERS})
_KEYS: Final = ("targets", "tier", "ignore")


@dataclass(frozen=True, slots=True)
class LintConfig:
    """What the file says: `targets` and `tier` are None when it does not say, `ignore` is empty
    then. `source` is the file the values came from."""

    targets: tuple[Target, ...] | None = None
    tier: Tier | None = None
    ignore: tuple[str, ...] = ()
    source: Path | None = None


def load_config(first_path: Path, explicit: Path | None) -> LintConfig | None:
    """The config named by `explicit`, else the nearest `yakiire-lint.toml` at or above the folder
    of `first_path`, else None.

    Raises UsageError for a named file that cannot be read, a file that is a link, a pipe or a
    folder, one over the size cap, text that is not UTF-8 or not TOML, an unknown key or a value
    that is not allowed.
    """
    if explicit is not None:
        return _read(explicit, required=True)
    for folder in _folders_up(first_path):
        found = _read(folder / CONFIG_FILE_NAME, required=False)
        if found is not None:
            return found
    return None


def _folders_up(first_path: Path) -> tuple[Path, ...]:
    """The folder of the path, then each parent up to the root. The path is made absolute and its
    dots folded without asking the disk, so a link in it is not followed."""
    start = Path(os.path.abspath(first_path))
    begin = start if start.is_dir() else start.parent
    return (begin, *begin.parents)


def _read(path: Path, *, required: bool) -> LintConfig | None:
    try:
        text = read_untrusted_text(path, max_bytes=MAX_CONFIG_BYTES)
    except UnsafeFile as error:
        if not required and isinstance(error.__cause__, FileNotFoundError | NotADirectoryError):
            return None
        raise UsageError(f"cannot read the config file {error}") from error
    return _parse(text, path)


def _parse(text: str, path: Path) -> LintConfig:
    label = printable(os.fspath(path))
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        detail = printable(redact_quoted(str(error)))
        raise UsageError(f"{label}: not valid TOML: {detail}") from error
    except RecursionError:
        raise UsageError(f"{label}: the TOML is nested too deeply") from None
    for key in document:
        if key not in _KEYS:
            raise UsageError(
                f"{label}: unknown key '{printable(_cut(redact_quoted(key)))}'; "
                "the keys are targets, tier and ignore"
            )
    return LintConfig(
        targets=_targets(document, label),
        tier=_tier(document, label),
        ignore=_ignore(document, label),
        source=path,
    )


def _cut(text: str) -> str:
    """`text` as a message shows it: at most `SHOWN_KEY_CHARS` characters, then an ellipsis."""
    return text if len(text) <= SHOWN_KEY_CHARS else text[:SHOWN_KEY_CHARS] + _ELLIPSIS


def _tier(document: Mapping[str, object], label: str) -> Tier | None:
    if "tier" not in document:
        return None
    value = document["tier"]
    chosen = _TIER_BY_NAME.get(value) if isinstance(value, str) else None
    if chosen is None:
        raise UsageError(f"{label}: tier must be one of {', '.join(TIERS)}")
    return chosen


def _targets(document: Mapping[str, object], label: str) -> tuple[Target, ...] | None:
    if "targets" not in document:
        return None
    value = document["targets"]
    named = value if isinstance(value, list) else []
    chosen = [_TARGET_BY_NAME.get(item) if isinstance(item, str) else None for item in named]
    if not chosen or None in chosen:
        raise UsageError(
            f"{label}: targets must be a non-empty list of names from {', '.join(TARGETS)}"
        )
    return tuple(dict.fromkeys(item for item in chosen if item is not None))


def _ignore(document: Mapping[str, object], label: str) -> tuple[str, ...]:
    if "ignore" not in document:
        return ()
    value = document["ignore"]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise UsageError(f"{label}: ignore must be a list of rule ids")
    # an id that is not known is named in a message, so each one is redacted here
    return tuple(dict.fromkeys(redact_quoted(item) for item in value))

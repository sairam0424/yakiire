"""Reading `$YAKIIRE_HOME/config.yaml` (OD-X2, OD13, OD18): one file, in one place.

`load_settings(home)` returns the `Settings` of `<home>/config.yaml`, or the defaults when there is
no such file. Nothing else is read: not a `config.yaml` in the working folder, in the skill folder
that is being scanned, in `<repo>/.yakiire/` or in a parent folder (D-S12-11: a project file cannot
set what only the state folder's file may set), and not one that `$YAKIIRE_HOME` or `~` would point
to either. The caller says where the state folder is (`--home`, `$YAKIIRE_HOME`, `~/.yakiire`); a
relative folder is refused, since it would mean the working folder.

The file is as hostile as a skill. It is read with `safeio.read_untrusted_text`, which refuses a
link, a pipe, a folder and a file that is not UTF-8 text without a NUL byte, and one over 256 KiB
(262,144 bytes, inclusive, counted in bytes); only then does `strictyaml` read the text and
`settings` check it. A missing file is not an error (`FileNotFoundError`, or `NotADirectoryError`
when the state folder is not a folder at all). Every other failure to read it is one, so a file that
cannot be read never passes for "no file, so the defaults".

Every refusal is one `ConfigError` (exit code 2) whose message starts with the path of the file,
shown with its control characters escaped, and says why: the reason of `safeio`, the place and the
fixed reason of `strictyaml`, or the dotted key and the expected kind of value of `settings`. The
text of the YAML library and the lines of the file are never in it. The YAML library is imported
only when a file that may be parsed has been read, so a missing or an oversized file costs no
import.
"""

from pathlib import Path
from typing import Final

from yakiire.core.errors import ConfigError
from yakiire.core.safeio import UnsafeFile, read_untrusted_text
from yakiire.core.settings import Settings, SettingsError, settings_from_mapping
from yakiire.core.strictyaml import Problem, load_mapping
from yakiire.core.terminal import printable

CONFIG_FILENAME: Final = "config.yaml"
_KIB: Final = 1024
MAX_CONFIG_BYTES: Final = 256 * _KIB  # BUILD-SPEC 3.1; OD13: at most this many bytes, inclusive
_MISSING: Final = (FileNotFoundError, NotADirectoryError)


def config_path(home: Path) -> Path:
    """The one place the settings file may be: `config.yaml` directly inside `home`."""
    return home / CONFIG_FILENAME


def load_settings(home: Path) -> Settings:
    """The settings in `<home>/config.yaml`; the defaults when that file is not there.

    `home` must be an absolute path. Raises `ConfigError` (exit code 2) for a relative `home` and
    for a file that is there and cannot be used. Reads nothing but that file and writes nothing.
    """
    if not home.is_absolute():
        raise ConfigError(
            f"the state folder must be an absolute path, got '{printable(str(home))}'"
        )
    path = config_path(home)
    text = _read(path)
    if text is None:
        return Settings()
    return _settings_of(text, printable(str(path)))


def _read(path: Path) -> str | None:
    """The text of the file, or None when it is not there."""
    try:
        return read_untrusted_text(path, max_bytes=MAX_CONFIG_BYTES)
    except UnsafeFile as error:
        if _is_missing(error):
            return None
        raise _refusal(error) from error


def _is_missing(error: UnsafeFile) -> bool:
    """Whether the file was not there (safeio reports a failed open as `unreadable`, with the
    operating system's error as the cause)."""
    return error.reason == "unreadable" and isinstance(error.__cause__, _MISSING)


def _refusal(error: UnsafeFile) -> ConfigError:
    if error.reason == "too_large":
        limit = f"{MAX_CONFIG_BYTES} bytes ({MAX_CONFIG_BYTES // _KIB} KiB)"
        return ConfigError(f"{error.label}: larger than {limit}")
    return ConfigError(str(error))


def _settings_of(text: str, label: str) -> Settings:
    loaded = load_mapping(text)
    if loaded.mapping is None:
        raise ConfigError(_yaml_refusal(label, loaded.problem))
    try:
        return settings_from_mapping(loaded.mapping)
    except SettingsError as error:
        raise ConfigError(f"{label}: {error}") from error


def _yaml_refusal(label: str, problem: Problem | None) -> str:
    """`load_mapping` gives a mapping or a problem; should it ever give neither, that is refused
    too, so that nothing turns a gate on or off by default."""
    if problem is None:
        return f"{label}: the text could not be read as a mapping"
    return f"{label}: line {problem.line}, column {problem.col}: {problem.message}"

"""The checks of the module `core` for `yakiire doctor`: state folder, `config.yaml`, database.

Three checks, with the ids `home`, `config` and `db`. They are designer proposals (OD13, OD14,
OD18; CLI.md section 13 names no check), and read only:

    core.home    the state folder (`--home`, `$YAKIIRE_HOME`, `~/.yakiire`): skip when it is not
                 there yet, fail when it is not a folder, warn when group or others have any
                 right on it (BUILD-SPEC 3.1: "state root; dirs 0700"), else pass
    core.config  `config.yaml` in that folder, read through `load_settings`: pass when there is none
                 ("the defaults apply") or it is valid, warn when group or others can write it (it
                 can switch on network use and weaken an approval gate, OD13), fail with the
                 message of `ConfigError` (the file, the dotted key, the kind of value) when it is
                 refused
    core.db      `yakiire.db`: skip when it is not there, pass when it is a regular file that is
                 not a link and its first 16 bytes are the SQLite header, else fail

The database check reads 16 bytes and nothing more, and imports no `sqlite3`. A check that opened
the database would be wrong or would write: with `mode=ro` SQLite makes the -shm and -wal files
beside a WAL database, and with `immutable=1` it ignores the -wal file, so a healthy database whose
newest rows are not yet checkpointed would be reported as broken (the probe of the plan's reviser,
sqlite 3.54.1). The `schema_version` and integrity checks wait for a wave that can open the
database properly, and the pass says so: "schema not checked in this version".

A state folder that cannot be worked out (a relative `$YAKIIRE_HOME`, which `core.config` refuses,
or a `~user` that does not exist) is one `fail` for `home`, and a `skip` for the other two, which
have nowhere to look. A path that cannot be looked at (no right to search a parent folder) is a
`fail` that names the kind of error and nothing else, as the runner does for an exception.
"""

import os
import shlex
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Final

from yakiire.core.config import DB_FILENAME, db_path, home_dir
from yakiire.core.doctor import DoctorContext, Outcome, Status
from yakiire.core.errors import ConfigError
from yakiire.core.safeio import UnsafeFile, read_untrusted_prefix
from yakiire.core.settings_file import CONFIG_FILENAME, config_path, load_settings

HOME_CHECK: Final = "home"
CONFIG_CHECK: Final = "config"
DB_CHECK: Final = "db"

SQLITE_HEADER: Final = b"SQLite format 3\x00"  # the 16 bytes that start every SQLite database file
GROUP_OR_OTHERS: Final = 0o077  # any right of the group or of others
GROUP_OR_OTHERS_WRITE: Final = 0o022
_ABSENT: Final = (FileNotFoundError, NotADirectoryError)

NO_FOLDER_MESSAGE: Final = "no state folder to look in"
HOME_UNKNOWN_MESSAGE: Final = "the home directory of the user cannot be worked out"
GIVE_ABSOLUTE_HINT: Final = "give an absolute path in --home or $YAKIIRE_HOME"
NOT_A_FOLDER_HINT: Final = "move it away, or point --home or $YAKIIRE_HOME at a folder"
CONFIG_FAIL_HINT: Final = "fix the file as described, or move it away to use the defaults"
DB_FAIL_HINT: Final = (
    "yakiire does not repair it: restore a backup, or move it away so that a new one is created"
)
DB_OK_MESSAGE: Final = "header ok; schema not checked in this version"


def run_checks(context: DoctorContext) -> tuple[Outcome, ...]:
    """The outcomes of the three checks of `core`; the registry of `doctor` points here."""
    try:
        home = _state_folder(context)
    except ConfigError as error:
        return _without_folder(str(error))
    except RuntimeError:  # `~user` of a user that does not exist, in `$YAKIIRE_HOME`
        return _without_folder(HOME_UNKNOWN_MESSAGE)
    return (
        _guarded(HOME_CHECK, home, lambda: _check_home(home)),
        _guarded(CONFIG_CHECK, config_path(home), lambda: _check_config(home)),
        _guarded(DB_CHECK, db_path(home), lambda: _check_db(home)),
    )


def _state_folder(context: DoctorContext) -> Path:
    """`--home` if it was given, else what the environment says; always an absolute path."""
    if context.home is None:
        return home_dir(context.environ)
    if not context.home.is_absolute():
        raise ConfigError(f"the state folder must be an absolute path, got '{context.home}'")
    return context.home


def _without_folder(reason: str) -> tuple[Outcome, ...]:
    return (
        Outcome(HOME_CHECK, Status.FAIL, reason, GIVE_ABSOLUTE_HINT),
        Outcome(CONFIG_CHECK, Status.SKIP, NO_FOLDER_MESSAGE),
        Outcome(DB_CHECK, Status.SKIP, NO_FOLDER_MESSAGE),
    )


def _guarded(check: str, path: Path, inspect: Callable[[], Outcome]) -> Outcome:
    """`inspect()`, or a `fail` naming only the kind of error when `path` cannot be looked at."""
    try:
        return inspect()
    except OSError as error:
        return Outcome(check, Status.FAIL, f"{path} cannot be looked at ({type(error).__name__})")


def _lstat(path: Path) -> os.stat_result | None:
    """What `path` is, without following a link; None when there is nothing there."""
    try:
        return os.lstat(path)
    except _ABSENT:
        return None


# --- core.home ---------------------------------------------------------------------------------


def _check_home(home: Path) -> Outcome:
    try:
        info = os.stat(home)  # a link to a folder is followed: the folder is what matters
    except FileNotFoundError:
        return _home_not_found(home)
    if not stat.S_ISDIR(info.st_mode):
        return Outcome(
            HOME_CHECK, Status.FAIL, f"{home} exists and is not a folder", NOT_A_FOLDER_HINT
        )
    mode = stat.S_IMODE(info.st_mode)
    if mode & GROUP_OR_OTHERS:
        return Outcome(
            HOME_CHECK,
            Status.WARN,
            f"{home} can be used by group or others (mode {mode:04o})",
            f"it holds usage data; run: chmod 700 {shlex.quote(str(home))}",
        )
    return Outcome(HOME_CHECK, Status.PASS, f"{home} is a folder that only its owner can use")


def _home_not_found(home: Path) -> Outcome:
    if home.is_symlink():
        return Outcome(
            HOME_CHECK, Status.FAIL, f"{home} is a link that leads nowhere", NOT_A_FOLDER_HINT
        )
    message = f"no state folder at {home} yet; a command that records something creates it"
    return Outcome(HOME_CHECK, Status.SKIP, message)


# --- core.config -------------------------------------------------------------------------------


def _check_config(home: Path) -> Outcome:
    path = config_path(home)
    info = _lstat(path)
    if info is None:
        return Outcome(CONFIG_CHECK, Status.PASS, f"no {CONFIG_FILENAME}; the defaults apply")
    try:
        load_settings(home)
    except ConfigError as error:
        return Outcome(CONFIG_CHECK, Status.FAIL, str(error), CONFIG_FAIL_HINT)
    mode = stat.S_IMODE(info.st_mode)
    if mode & GROUP_OR_OTHERS_WRITE:
        return Outcome(
            CONFIG_CHECK,
            Status.WARN,
            f"{path} can be changed by group or others (mode {mode:04o})",
            "it can switch on network use and weaken an approval gate; "
            f"run: chmod go-w {shlex.quote(str(path))}",
        )
    return Outcome(CONFIG_CHECK, Status.PASS, f"{path} is valid")


# --- core.db: the header and nothing else ------------------------------------------------------


def _check_db(home: Path) -> Outcome:
    path = db_path(home)
    if _lstat(path) is None:
        message = f"no {DB_FILENAME} yet; a command that records something creates it"
        return Outcome(DB_CHECK, Status.SKIP, message)
    try:
        header = read_untrusted_prefix(path, n=len(SQLITE_HEADER))
    except UnsafeFile as error:
        return Outcome(DB_CHECK, Status.FAIL, str(error), DB_FAIL_HINT)
    if header != SQLITE_HEADER:
        message = (
            f"{path} is not a SQLite database "
            f"(its first {len(SQLITE_HEADER)} bytes are not the SQLite header)"
        )
        return Outcome(DB_CHECK, Status.FAIL, message, DB_FAIL_HINT)
    return Outcome(DB_CHECK, Status.PASS, DB_OK_MESSAGE)

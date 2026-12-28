"""The file-only checks of the module `telemetry` for `yakiire doctor` (OD-W2-10 A).

    db-modes       `yakiire.db`, its `-wal` or its `-shm` with group or other bits: fail when
                   the state folder has such bits too or the file is a link, else warn
    pseudonym-key  fail when the key is not a regular file or has group or other bits; skip
                   when there is no database or no key
    otel-log-env   warn when a variable named `OTEL_LOG_*` is set; only the NAMES are listed

They are the three checks of `yakiire telemetry doctor` that need no database connection. The
verdicts are softer here: without a connection a missing key cannot be told from a database that
holds no telemetry (`scan --record` and `sync` make one too), those two commands give the
database the mode of the umask (others cannot reach it inside an owner-only folder), and a
variable of the reader's own environment breaks nothing of yakiire. They look at names and
permission bits only: no file is opened or read, nothing is written, this module imports no
`sqlite3`, and no message holds a path or a value.
"""

import os
import stat
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

from yakiire.core.config import DB_FILENAME, home_dir
from yakiire.core.doctor import DoctorContext, Outcome, Status
from yakiire.core.errors import ConfigError
from yakiire.telemetry.pseudonym import key_path

CHECK_IDS: Final = ("db-modes", "pseudonym-key", "otel-log-env")
DB_MODES, PSEUDONYM_KEY, OTEL_LOG_ENV = CHECK_IDS
TELEMETRY_DIR_NAME: Final = "telemetry"
OTEL_LOG_PREFIX: Final = "OTEL_LOG_"
NO_HOME_MESSAGE: Final = "no state folder to look in"
NO_DATABASE_MESSAGE: Final = "no database yet"
NO_KEY_MESSAGE: Final = (
    "no pseudonym key yet; yakiire telemetry doctor says whether stored events lack one"
)

_GROUP_OTHER_BITS: Final = 0o077
_DB_SIDE_SUFFIXES: Final = ("", "-wal", "-shm")


def run_checks(context: DoctorContext) -> tuple[Outcome, ...]:
    """The three outcomes, in the order of `CHECK_IDS`."""
    environ = os.environ if context.environ is None else context.environ
    home = _state_home(context)
    if home is None:
        stored = tuple(
            Outcome(item, Status.SKIP, NO_HOME_MESSAGE) for item in (DB_MODES, PSEUDONYM_KEY)
        )
    else:
        stored = (
            _guarded(DB_MODES, lambda: _db_modes(home)),
            _guarded(PSEUDONYM_KEY, lambda: _pseudonym_key(home)),
        )
    return (*stored, _otel_log_env(environ))


def _state_home(context: DoctorContext) -> Path | None:
    if context.home is not None:
        return context.home if context.home.is_absolute() else None
    try:
        return home_dir(context.environ)
    except ConfigError:
        return None


def _guarded(check: str, probe: Callable[[], Outcome]) -> Outcome:
    try:
        return probe()
    except OSError as error:
        # the class name only: the text of the error holds a path
        return Outcome(check, Status.FAIL, f"cannot look at a file ({type(error).__name__})")


def _present(path: Path, *, follow: bool) -> os.stat_result | None:
    try:
        return path.stat() if follow else path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return None


def _db_modes(home: Path) -> Outcome:
    names = tuple(DB_FILENAME + suffix for suffix in _DB_SIDE_SUFFIXES)
    states = tuple((name, _present(home / name, follow=True)) for name in names)
    modes = tuple((name, stat.S_IMODE(found.st_mode)) for name, found in states if found)
    if not modes:
        return Outcome(DB_MODES, Status.SKIP, NO_DATABASE_MESSAGE)
    loose = tuple((name, mode) for name, mode in modes if mode & _GROUP_OTHER_BITS)
    if not loose:
        return Outcome(DB_MODES, Status.PASS, "the database files are owner-only")
    listed = ", ".join(f"{name} {mode:#o}" for name, mode in loose)
    if _others_can_reach(home, tuple(name for name, _ in loose)):
        message = f"group or other can reach: {listed}"
        return Outcome(DB_MODES, Status.FAIL, message, "chmod 600 the files")
    message = f"group or other bits on {listed}; the state folder keeps others out"
    return Outcome(DB_MODES, Status.WARN, message, "chmod 600 the files")


def _others_can_reach(home: Path, names: tuple[str, ...]) -> bool:
    """A closed state folder keeps others out of its files, not out of the target of a link."""
    if stat.S_IMODE(home.stat().st_mode) & _GROUP_OTHER_BITS:
        return True
    return any((home / name).is_symlink() for name in names)


def _pseudonym_key(home: Path) -> Outcome:
    if _present(home / DB_FILENAME, follow=True) is None:
        return Outcome(PSEUDONYM_KEY, Status.SKIP, NO_DATABASE_MESSAGE)
    key = key_path(home / TELEMETRY_DIR_NAME)
    found = _present(key, follow=False)  # the key reader refuses a link, so a link is a problem
    if found is None:
        return Outcome(PSEUDONYM_KEY, Status.SKIP, NO_KEY_MESSAGE)
    if not stat.S_ISREG(found.st_mode):
        return Outcome(PSEUDONYM_KEY, Status.FAIL, f"{key.name} is not a regular file")
    mode = stat.S_IMODE(found.st_mode)
    if mode & _GROUP_OTHER_BITS:
        message = f"{key.name} has mode {mode:#o}: group or other can read it"
        return Outcome(PSEUDONYM_KEY, Status.FAIL, message, "chmod 600 the file")
    return Outcome(PSEUDONYM_KEY, Status.PASS, f"{key.name} is owner-only")


def _otel_log_env(environ: Mapping[str, str]) -> Outcome:
    names = sorted(name for name in environ if name.startswith(OTEL_LOG_PREFIX))
    if not names:
        return Outcome(OTEL_LOG_ENV, Status.PASS, f"no {OTEL_LOG_PREFIX}* variable is set")
    message = f"set (names only): {', '.join(names)}; they can add prompt or tool text"
    return Outcome(OTEL_LOG_ENV, Status.WARN, message)

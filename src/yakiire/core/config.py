"""Where yakiire keeps its state: `$YAKIIRE_HOME`, default `~/.yakiire` (D-GLOBAL-state)."""

import os
from collections.abc import Mapping
from pathlib import Path

from yakiire.core.errors import ConfigError

HOME_ENV = "YAKIIRE_HOME"
DB_FILENAME = "yakiire.db"


def home_dir(environ: Mapping[str, str] | None = None) -> Path:
    """The state directory. A relative `$YAKIIRE_HOME` is refused: it would depend on the cwd."""
    env = os.environ if environ is None else environ
    raw = env.get(HOME_ENV)
    if not raw:
        return Path("~/.yakiire").expanduser()
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise ConfigError(f"{HOME_ENV} must be an absolute path, got {raw!r}")
    return path


def db_path(home: Path | None = None) -> Path:
    """The one SQLite database, `yakiire.db`, inside the state directory."""
    return (home if home is not None else home_dir()) / DB_FILENAME

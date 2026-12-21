"""The environment of a `gh` child, the folder it keeps state in, and the GitHub port from env.

`gh_env` builds the WHOLE environment of one `gh` call and inherits nothing: HOME,
GIT_CONFIG_GLOBAL, GH_CONFIG_DIR, PATH and GH_TOKEN from the caller, plus the values `core.proc`
pins for `git` and `gh` (GIT_CONFIG_NOSYSTEM=1, GIT_TERMINAL_PROMPT=0), GH_PROMPT_DISABLED=1 and
NO_COLOR=1. GH_HOST is never set, so the host stays github.com. It starts no process and never
reads the environment of this process; `core.proc` (the only module that starts a process) checks
the same rules again when the real runner calls it.

`temp_gh_config_dir` answers who cleans up GH_CONFIG_DIR: it makes a fresh empty private folder
and removes it, with everything in it, when the block ends, also when the block raised.

`github_from_env` turns an environment mapping the CALLER hands over (this module never touches
`os.environ`) into a `GitHubPort`, or into None when GitHub cannot be asked: the event is local,
the run is offline, no usable token is set, or `gh` is not on a PATH of absolute folders. The
callers turn None into a missing-capability skip. The token is read by variable name, GH_TOKEN
first and GITHUB_TOKEN second, and is never printed, returned in a text or put in an error text.

PROPOSAL: the frozen signature has no place for the folder `gh` keeps its state in, and the port
this function returns cannot clean one up, so the caller passes `config_dir` (from
`temp_gh_config_dir`, kept open for as long as the port is used). HOME and GH_CONFIG_DIR are that
folder and GIT_CONFIG_GLOBAL is a file inside it, so neither `git` nor `gh` reads the home or the
configuration of the person running the CI.
"""

import os
import shutil
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Final, Protocol

from yakiire.market.ci_model import CiEvent
from yakiire.market.gh_port import GitHubPort
from yakiire.market.github import TOKEN_ENV_KEY, GhCliGitHub, GhRunner

__all__ = ["Which", "gh_env", "github_from_env", "temp_gh_config_dir"]

GH_PROGRAM: Final = "gh"
PRIMARY_TOKEN_NAME: Final = TOKEN_ENV_KEY
FALLBACK_TOKEN_NAME: Final = "GITHUB_TOKEN"
TEMP_PREFIX: Final = "yakiire-gh-"
GIT_CONFIG_FILE_NAME: Final = "gitconfig"
_PINNED_VALUES: Final = (
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GH_PROMPT_DISABLED", "1"),
    ("NO_COLOR", "1"),
)


class Which(Protocol):
    """Finds a program on the PATH text it is given (`shutil.which` is one)."""

    def __call__(self, cmd: str, *, path: str | None = None) -> str | None: ...


def _is_plain_token(text: str) -> bool:
    return bool(text) and text.isprintable() and not any(char.isspace() for char in text)


def _require_absolute(name: str, folder: Path) -> None:
    if not folder.is_absolute():
        raise ValueError(f"{name} must be an absolute path")


def _absolute_folders(path: str) -> list[str]:
    return [folder for folder in path.split(os.pathsep) if folder and os.path.isabs(folder)]


def gh_env(
    *,
    home: Path,
    config_global: Path,
    config_dir: Path,
    path: str,
    token: str,
) -> dict[str, str]:
    """The whole environment of a `gh` call, built and never inherited.

    `core.proc` refuses a `gh` call whose HOME, GIT_CONFIG_GLOBAL or GH_CONFIG_DIR is relative or
    whose PATH holds a relative folder, so the same rule is applied here, with a text that never
    holds the token. The result is a new dict on every call.
    """
    _require_absolute("home", home)
    _require_absolute("config_global", config_global)
    _require_absolute("config_dir", config_dir)
    folders = path.split(os.pathsep)
    if not path or not all(os.path.isabs(folder) for folder in folders):
        raise ValueError("path must name absolute folders only")
    if not _is_plain_token(token):
        raise ValueError("token must be a non-empty text without spaces")
    return {
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": str(config_global),
        "GH_CONFIG_DIR": str(config_dir),
        "PATH": path,
        PRIMARY_TOKEN_NAME: token,
        **dict(_PINNED_VALUES),
    }


@contextmanager
def temp_gh_config_dir() -> Iterator[Path]:
    """A fresh empty private folder for `gh`, removed with its contents when the block ends."""
    folder = Path(tempfile.mkdtemp(prefix=TEMP_PREFIX))
    try:
        yield folder
    finally:
        with suppress(FileNotFoundError):
            shutil.rmtree(folder)


def _token_from(env_source: Mapping[str, str]) -> str | None:
    """The first token variable that is set to something; None when it is missing or malformed.

    A set but malformed GH_TOKEN does not fall through to GITHUB_TOKEN: the person set one
    credential on purpose, and quietly using another one would be a surprise.
    """
    for name in (PRIMARY_TOKEN_NAME, FALLBACK_TOKEN_NAME):
        value = env_source.get(name)
        if isinstance(value, str) and value.strip():
            token = value.strip()
            return token if _is_plain_token(token) else None
    return None


def github_from_env(
    env_source: Mapping[str, str],
    *,
    runner: GhRunner,
    config_dir: Path,
    event: CiEvent,
    offline: bool,
    which: Which = shutil.which,
) -> GitHubPort | None:
    """A `GitHubPort` over `runner`, or None when GitHub cannot be asked (never raises for that).

    None for: event `local`, `offline`, no usable token in `env_source`, or no `gh` on the
    absolute folders of its PATH. Only `env_source` is read, never `os.environ`.
    """
    if offline or event == CiEvent.LOCAL:
        return None
    token = _token_from(env_source)
    if token is None:
        return None
    path = os.pathsep.join(_absolute_folders(env_source.get("PATH", "")))
    if not path or which(GH_PROGRAM, path=path) is None:
        return None
    child_env = gh_env(
        home=config_dir,
        config_global=config_dir / GIT_CONFIG_FILE_NAME,
        config_dir=config_dir,
        path=path,
        token=token,
    )
    # The port adds GH_TOKEN itself on every call, so the token is kept out of its stored mapping.
    stored = {name: value for name, value in child_env.items() if name != PRIMARY_TOKEN_NAME}
    return GhCliGitHub(runner, token=token, env=stored)

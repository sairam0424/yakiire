"""The one place of the marketplace package that starts git (contracts C2, C3 and C10).

`GitExec` runs `git --git-dir=<absolute> <args>` through `yakiire.core.proc.run`, which vets the
program, the environment and every argument (PROC-1..3) before anything starts. This is the only
module of the package that reads `proc.run`, and it reads it once; a static test pins both facts.

Three rules keep the call hermetic:

- The environment is built, never inherited. `git_env` pins HOME, PATH, GIT_CONFIG_GLOBAL,
  GIT_CONFIG_NOSYSTEM=1 and GIT_TERMINAL_PROMPT=0 and nothing else; `default_git_env` takes only
  HOME, PATH and GIT_CONFIG_GLOBAL from the real environment, so an ambient GIT_DIR,
  GIT_INDEX_FILE, GIT_WORK_TREE or YAKIIRE_* variable never reaches git (LENS-7).
- A call may add variables (a temporary GIT_INDEX_FILE, a commit identity) but may not replace a
  pinned one or name GIT_DIR or GIT_WORK_TREE: the repository is `--git-dir`, nothing else.
- A failure never carries what was asked. A non-zero exit and every refusal of `proc` (refused,
  program not found, timeout, output cap) become `GitError('git <verb> failed (exit N)')`; the
  first stderr line, or the text of the `proc` error, is sanitized and kept on `GitError.detail`,
  never in `str(error)`. A call that did not end with an exit status has the exit number -1.

Every ref and path is checked by the validators of `git_port` before a caller gets here, so this
module passes `args` on as they are.
"""

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from yakiire.core import proc
from yakiire.market.errors import ConfigError, GitError

__all__ = [
    "DEFAULT_LIMITS",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_TIMEOUT_S",
    "NOT_COMPLETED_RETURNCODE",
    "GitExec",
    "GitLimits",
    "default_git_env",
    "git_env",
]

GIT_PROGRAM: Final = "git"
DEFAULT_TIMEOUT_S: Final = 30.0
DEFAULT_MAX_OUTPUT_BYTES: Final = 64 * 1024 * 1024
NOT_COMPLETED_RETURNCODE: Final = -1
FALLBACK_VERB: Final = "command"

_PICKED_NAMES: Final = ("HOME", "PATH", "GIT_CONFIG_GLOBAL")
_PINNED_VALUES: Final = (("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_TERMINAL_PROMPT", "0"))
_PINNED_NAMES: Final = frozenset((*_PICKED_NAMES, *(name for name, _ in _PINNED_VALUES)))
# The repository is `--git-dir`; a variable that names another one is never passed on.
_REFUSED_EXTRA_NAMES: Final = _PINNED_NAMES | {"GIT_DIR", "GIT_WORK_TREE"}
_MK_VERB: Final = re.compile(r"[a-z][a-z-]{0,31}")


@dataclass(frozen=True, slots=True)
class GitLimits:
    """How long one git call may run and how much it may print (stdout and stderr together)."""

    timeout_s: float = DEFAULT_TIMEOUT_S
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES

    def __post_init__(self) -> None:
        if not (math.isfinite(self.timeout_s) and self.timeout_s > 0):
            raise ValueError("timeout_s must be positive and finite")
        if self.max_output_bytes < 1:
            raise ValueError("max_output_bytes must be positive")


DEFAULT_LIMITS: Final = GitLimits()


def _checked_extra(extra: Mapping[str, str] | None) -> dict[str, str]:
    """A copy of the extra variables, refused when it would replace a pinned one or name GIT_DIR
    or GIT_WORK_TREE. The error names the variables, never their values."""
    checked = dict(extra) if extra is not None else {}
    clashes = sorted(name for name in checked if name in _REFUSED_EXTRA_NAMES)
    if clashes:
        raise ValueError(f"the environment variable(s) {', '.join(clashes)} may not be set here")
    return checked


def git_env(
    *,
    home: Path,
    config_global: Path,
    path: str,
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """The whole environment of a git call: the five pinned variables plus the extra ones.

    `core.proc` refuses a call whose HOME or GIT_CONFIG_GLOBAL is relative or whose PATH holds a
    relative folder, so the caller passes absolute values.
    """
    return {
        **_checked_extra(extra),
        "HOME": str(home),
        "PATH": path,
        "GIT_CONFIG_GLOBAL": str(config_global),
        **dict(_PINNED_VALUES),
    }


def default_git_env(source: Mapping[str, str] | None = None) -> dict[str, str]:
    """`git_env` from the real environment (or `source`): HOME, PATH and GIT_CONFIG_GLOBAL only.

    GIT_CONFIG_GLOBAL defaults to `$HOME/.gitconfig`, which is where git looks without it, so the
    pin changes no behaviour of a normal setup. Raises ConfigError when HOME or PATH is not set.
    """
    picked = proc.pick_env(_PICKED_NAMES, source=source)
    missing = [name for name in ("HOME", "PATH") if not picked.get(name)]
    if missing:
        raise ConfigError(f"{', '.join(missing)} is not set, so git cannot be started")
    home = Path(picked["HOME"])
    config_global = Path(picked.get("GIT_CONFIG_GLOBAL") or home / ".gitconfig")
    return git_env(home=home, config_global=config_global, path=picked["PATH"])


def _verb_of(args: Sequence[str]) -> str:
    """The subcommand for an error text: the first argument when it looks like one, else a word."""
    first = args[0] if args else ""
    return first if _MK_VERB.fullmatch(first) else FALLBACK_VERB


class GitExec:
    """Runs git against one repository folder with a fixed environment and limits.

    `cwd` defaults to the repository folder itself, which `proc` needs to exist; a repository
    that does not exist is therefore a `GitError`, as is a relative `git_dir` (proc refuses it).
    """

    __slots__ = ("_cwd", "_env", "_git_dir", "_limits")

    def __init__(
        self,
        git_dir: Path,
        *,
        env: Mapping[str, str] | None = None,
        limits: GitLimits = DEFAULT_LIMITS,
        cwd: Path | None = None,
    ) -> None:
        self._git_dir = str(git_dir)
        self._env = dict(env) if env is not None else default_git_env()
        self._limits = limits
        self._cwd = Path(git_dir if cwd is None else cwd)

    def run(
        self,
        args: Sequence[str],
        *,
        stdin: bytes | None = None,
        env_extra: Mapping[str, str] | None = None,
    ) -> bytes:
        """Run `git --git-dir=<dir> <args>` and return its stdout.

        `env_extra` is added for this call only (the folder of a temporary index, a commit
        identity). Raises `GitError` for a non-zero exit and for every refusal of `proc`.
        """
        verb = _verb_of(args)
        env = {**self._env, **_checked_extra(env_extra)}
        argv = [GIT_PROGRAM, f"--git-dir={self._git_dir}", *args]
        try:
            result = proc.run(
                argv,
                cwd=self._cwd,
                env=env,
                timeout_s=self._limits.timeout_s,
                max_output_bytes=self._limits.max_output_bytes,
                stdin=stdin,
            )
        except proc.ProcError as exc:
            raise GitError(verb, NOT_COMPLETED_RETURNCODE, str(exc)) from exc
        if result.returncode != 0:
            detail = result.stderr.decode("utf-8", errors="replace")
            raise GitError(verb, result.returncode, detail)
        return result.stdout

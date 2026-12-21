"""The context of a lock command: home, policy, scope paths, dependencies, ledger (wave 2, S12-C).

Contract sections 3 and 4. A command resolves its home (`resolve_home`), checks it (`read_home`
for a read, `write_home` for a write), and only then reads a policy or opens the ledger.

HOME. A READ (`read_home`) uses `require_safe_home`: it creates nothing and repairs nothing. A
missing home (reason `home_missing`) is not an error here: it is an EMPTY store, so on a fresh
machine `lock status` says that nothing is locked. This differs on purpose from the baseline read of
`scan --baseline`, where a missing home is exit 2. Every other reason raises `HomeUnsafe` (the
commands print it as `unsafe_home` with the reason as detail). A WRITE (`write_home`) uses
`ensure_safe_home`: a missing home is created with mode 0700, every other problem is refused. This
closes S12G-2 for the new commands only; the other callers of the home (`scan --record`, the
installer, `doctor`) are a documented known limit.

POLICY. The user policy is `<home>/security/policy.json`; the project policy is
`<cwd>/.yakiire/security-policy.json` and can only tighten it (`policy.merge_project`; one warning
per ignored key). A missing file is the default policy, a present invalid file is `PolicyError`
(exit 2, `policy_invalid`). `load_effective_policy` checks the home itself before it reads either
file, so an order mistake in a caller cannot read a policy out of a home that is not trusted. A
`home` of None (a read of a missing home) means the default user policy; the project policy still
applies, because it can only tighten (PROPOSAL, reversible).

NO CONFIG. Nothing here reads a settings or configuration file of the home or of the project, so a
project cannot turn the approval off (R-INERT, contract section 11). The scope root of both scopes
is `deps.cwd`; the project folder is made only by `ensure_project_folder`, and only a write command
calls it.

Engine modules are imported inside the functions (contract section 10): importing this module loads
neither `sqlite3`, `typer` nor `ruamel`, starts no process and opens no connection.
"""

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from yakiire.supplychain.errors import PolicyError
from yakiire.supplychain.lock_errors import BadUsage, LockWriteFailed

if TYPE_CHECKING:
    from yakiire.core.clock import Clock
    from yakiire.core.events import EventSink
    from yakiire.supplychain.baseline_event import LedgerHandle
    from yakiire.supplychain.dbguard import IdSource
    from yakiire.supplychain.policy import Policy
    from yakiire.supplychain.resolver import LockResolver
    from yakiire.supplychain.terminal_gate import Terminal
    from yakiire.supplychain.views import LedgerEventView

__all__ = [
    "LOCK_FILE",
    "PROJECT_FOLDER",
    "PROJECT_POLICY_FILE",
    "SCOPES",
    "USER_POLICY_PARTS",
    "EmptyApprovals",
    "LockDeps",
    "default_deps",
    "ensure_project_folder",
    "load_effective_policy",
    "lock_path",
    "open_ledger",
    "read_home",
    "resolve_home",
    "write_home",
]

SCOPES: Final = ("user", "project")
LOCK_FILE: Final = "skills.lock"
PROJECT_FOLDER: Final = ".yakiire"
PROJECT_POLICY_FILE: Final = "security-policy.json"
USER_POLICY_PARTS: Final = ("security", "policy.json")
PROJECT_FOLDER_MODE: Final = 0o777
_HOME_MISSING: Final = "home_missing"
_USER_POLICY: Final = "user policy"
_PROJECT_POLICY: Final = "project policy"
_PROJECT_WHERE: Final = f"project folder {PROJECT_FOLDER}"


@dataclass(frozen=True, slots=True)
class LockDeps:
    """Everything a lock command takes from the outside, so a test can give each part.

    `euid` is the effective user id the home check compares with (None: the real one), and
    `resolver` is the installer seam of `lock verify` (None: no resolver was given).
    """

    clock: "Clock"
    ids: "IdSource"
    environ: Mapping[str, str]
    terminal: "Terminal"
    sink: "EventSink"
    cwd: Path
    euid: int | None = None
    resolver: "LockResolver | None" = None


def default_deps() -> LockDeps:
    """The real parts: system clock, ULIDs, a COPY of the environment, the terminal, no listener."""
    from yakiire.core.clock import SystemClock
    from yakiire.core.events import NullSink
    from yakiire.core.ids import UlidGenerator
    from yakiire.supplychain.terminal_gate import SystemTerminal

    clock = SystemClock()
    return LockDeps(
        clock=clock,
        ids=UlidGenerator(clock),
        environ=dict(os.environ),
        terminal=SystemTerminal(),
        sink=NullSink(),
        cwd=Path.cwd(),
    )


def resolve_home(home_opt: Path | str | None, deps: LockDeps) -> Path:
    """`--home`, else `$YAKIIRE_HOME`, else `~/.yakiire`.

    A relative `$YAKIIRE_HOME` is a `ConfigError` (exit 2). The value of `--home` is taken as given:
    a relative one fails the home check (`home_relative`).
    """
    if home_opt is not None:
        return Path(home_opt)
    from yakiire.core.config import home_dir

    return home_dir(deps.environ)


def read_home(home: Path, deps: LockDeps) -> Path | None:
    """`home` when it is safe, None when it does not exist (an empty store), else `HomeUnsafe`."""
    from yakiire.supplychain.homecheck import HomeUnsafe, require_safe_home

    try:
        return require_safe_home(home, euid=deps.euid)
    except HomeUnsafe as error:
        if error.reason == _HOME_MISSING:
            return None
        raise


def write_home(home: Path, deps: LockDeps) -> Path:
    """`home` when it is safe, created with mode 0700 when it is missing, else `HomeUnsafe`."""
    from yakiire.supplychain.homecheck import ensure_safe_home

    return ensure_safe_home(home, euid=deps.euid)


def lock_path(scope: str, home: Path, cwd: Path) -> Path:
    """`<home>/skills.lock` for the user scope, `<cwd>/.yakiire/skills.lock` for the project."""
    if scope == "user":
        return home / LOCK_FILE
    if scope == "project":
        return cwd / PROJECT_FOLDER / LOCK_FILE
    raise BadUsage("scope", "must be user or project")


def load_effective_policy(
    home: Path | None, cwd: Path, *, euid: int | None = None
) -> "tuple[Policy, tuple[str, ...]]":
    """The user policy tightened by the project policy, and the warnings of the merge.

    `home` is a home that `read_home` or `write_home` returned, or None for a missing one (the
    default user policy). It is checked here once more, before any file is read.
    """
    from yakiire.supplychain.homecheck import require_safe_home
    from yakiire.supplychain.policy import Policy, load_policy, merge_project

    if home is None:
        user = Policy()
    else:
        require_safe_home(home, euid=euid)
        user_file = home.joinpath(*USER_POLICY_PARTS)
        user = load_policy(user_file, source=_USER_POLICY) if _present(user_file) else Policy()
    project_file = cwd / PROJECT_FOLDER / PROJECT_POLICY_FILE
    if not _present(project_file):
        return user, ()
    return merge_project(user, load_policy(project_file, source=_PROJECT_POLICY))


def _present(path: Path) -> bool:
    """Whether something is there (a link counts: the loader then refuses it). Not a swallow."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (OSError, ValueError):
        raise PolicyError("policy", "cannot be read") from None
    return True


def open_ledger(home: Path, deps: LockDeps, *, write: bool) -> "LedgerHandle | None":
    """The ledger of `home` (`baseline_event.ledger_for`); a read of a missing store is None."""
    from yakiire.supplychain.baseline_event import ledger_for

    return ledger_for(home, deps.clock, deps.ids, write=write)


class EmptyApprovals:
    """The approval source of a home with no store: no approval exists and none is invented."""

    def approvals_for(self, folder_hash: str, tier_class: str) -> "tuple[LedgerEventView, ...]":
        return ()


def ensure_project_folder(cwd: Path) -> Path:
    """`<cwd>/.yakiire`, made with mode 0777 minus the umask (a repository folder) when missing.

    An existing real folder is left as it is; a link or a file in its place is refused.
    """
    folder = cwd / PROJECT_FOLDER
    try:
        os.mkdir(folder, PROJECT_FOLDER_MODE)
    except FileExistsError:
        pass
    except OSError:
        raise LockWriteFailed(_PROJECT_WHERE, "cannot be created") from None
    try:
        info = os.lstat(folder)
    except OSError:
        raise LockWriteFailed(_PROJECT_WHERE, "cannot be examined") from None
    if not stat.S_ISDIR(info.st_mode):
        raise LockWriteFailed(_PROJECT_WHERE, "is not a real folder")
    return folder

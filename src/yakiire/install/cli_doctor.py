"""The entry of `yakiire doctor` to the module `install`: find the state folder, then check it.

`install.doctor_checks` never reads the real process: with neither `--home` nor an environment in
the context, all of its checks skip. The command passes only `--home`, so this module works the
folder out the way the rest of the tool does (`--home`, else `$YAKIIRE_HOME`, else `~/.yakiire`).
It is named `cli_*` because those are the modules of this package that may read the process.

Some checks give a hint that says to run `yakiire install`. That command is not wired in this
version, so those hints are dropped here: they would send the reader to a command that refuses.
"""

from dataclasses import replace
from typing import Final

from yakiire.core.config import home_dir
from yakiire.core.doctor import DoctorContext, Outcome
from yakiire.core.errors import ConfigError
from yakiire.install.doctor_checks import LOOK_FIRST_HINT, RESTORE_HINT, RUN_INSTALL_HINT
from yakiire.install.doctor_checks import run_checks as file_checks

_INSTALL_HINTS: Final = frozenset({RUN_INSTALL_HINT, RESTORE_HINT, LOOK_FIRST_HINT})


def run_checks(context: DoctorContext) -> tuple[Outcome, ...]:
    """The outcomes of `doctor_checks.run_checks` over the state folder of this run."""
    return tuple(_without_install_hint(item) for item in file_checks(_with_home(context)))


def _with_home(context: DoctorContext) -> DoctorContext:
    if context.home is not None:
        return context
    try:
        return replace(context, home=home_dir(context.environ))
    except ConfigError:
        # a relative $YAKIIRE_HOME: core.home reports it, and every check here is a skip
        return context


def _without_install_hint(outcome: Outcome) -> Outcome:
    return replace(outcome, hint=None) if outcome.hint in _INSTALL_HINTS else outcome

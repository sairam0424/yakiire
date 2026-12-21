"""core.proc_env: the environment rules of core.proc that name variables (PROC-5, PROC-10).

core.proc starts programs, so the rules about which variables may reach one are kept here, in a
module that starts nothing and imports nothing but the standard library.

PROC-5. `pick_env` copies named variables out of the real environment, so a caller that lists a
variable that makes a program load code or run another program would hand the owner's value to a
child. `DENIED_ENV_NAMES` and `DENIED_ENV_PREFIXES` list those variables: the dynamic loader
(LD_*, DYLD_*), the shell (BASH_ENV, BASH_FUNC_*, ENV, PROMPT_COMMAND, IFS, SHELLOPTS), the
interpreters (PYTHON*, NODE_*) and git's own switches for another program, another config or
another repository (GIT_SSH*, GIT_ASKPASS, GIT_EXTERNAL_DIFF, GIT_CONFIG_*, GIT_DIR, ...). The
names are compared exactly (the environment of a POSIX system is case sensitive). The list is a
deny-list on purpose: it is a floor that a mistaken caller cannot go below, not a promise that
every other name is harmless. PATH, HOME, GIT_CONFIG_GLOBAL, GIT_OPTIONAL_LOCKS and LC_ALL are not
on it.

PROC-10. `cosign_env_violation` is the environment rule of `cosign`: HOME is set and absolute,
TUF_ROOT (when present) is absolute, and no COSIGN_* or SIGSTORE_* variable is present, because
those carry configuration, passwords and tokens that belong in argv under the caller's control, not
in an environment that a parent may have filled. The variable semantics are from general knowledge
of cosign and were not checked against its documentation (a proposal of wave 5).
"""

import os
from collections.abc import Mapping
from typing import Final

DENIED_ENV_NAMES: Final[frozenset[str]] = frozenset(
    {
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONINSPECT",
        "NODE_OPTIONS",
        "NODE_PATH",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
        "IFS",
        "SHELLOPTS",
        "GIT_EXEC_PATH",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_PROXY_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SEQUENCE_EDITOR",
        "PAGER",
        "EDITOR",
        "VISUAL",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_SYSTEM",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    }
)
DENIED_ENV_PREFIXES: Final[tuple[str, ...]] = (
    "LD_",
    "DYLD_",
    "BASH_FUNC_",
    "GIT_CONFIG_KEY_",
    "GIT_CONFIG_VALUE_",
)

COSIGN_PROGRAM: Final = "cosign"
COSIGN_HOME_NAME: Final = "HOME"
COSIGN_TUF_ROOT_NAME: Final = "TUF_ROOT"
COSIGN_DENIED_PREFIXES: Final[tuple[str, ...]] = ("COSIGN_", "SIGSTORE_")


def is_denied_env_name(name: str) -> bool:
    """True when `pick_env` must not hand over the variable `name` (PROC-5)."""
    return name in DENIED_ENV_NAMES or name.startswith(DENIED_ENV_PREFIXES)


def cosign_env_violation(env: Mapping[str, str]) -> str | None:
    """The rule of the cosign environment that `env` breaks, as a sentence that holds no variable
    name and no value, or None when it breaks none (PROC-10)."""
    if COSIGN_HOME_NAME not in env:
        return f"env must set {COSIGN_HOME_NAME}"
    if not os.path.isabs(env[COSIGN_HOME_NAME]):
        return f"{COSIGN_HOME_NAME} must be an absolute path"
    if COSIGN_TUF_ROOT_NAME in env and not os.path.isabs(env[COSIGN_TUF_ROOT_NAME]):
        return f"{COSIGN_TUF_ROOT_NAME} must be an absolute path"
    if any(name.startswith(COSIGN_DENIED_PREFIXES) for name in env):
        prefixes = " or ".join(f"{prefix}*" for prefix in COSIGN_DENIED_PREFIXES)
        return f"env must hold no {prefixes} variable (configuration goes in argv)"
    return None

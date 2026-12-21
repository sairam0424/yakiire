"""The one scope rule of the MCP commands: a `ScopeRef` must name the root its scope stands for.

`user` is the home and `project` is the project root of the injected `Roots`; a command that is
handed any other directory under either name refuses before it reads or writes anything.
"""

from pathlib import Path

from yakiire.core.errors import ConfigError
from yakiire.install.errors import InstallError, install_error
from yakiire.install.roots import Roots, is_within
from yakiire.install.seam import ScopeRef


def check_scope(scope: ScopeRef, roots: Roots) -> Path:
    """The expected root of `scope`, when `scope.scope_root` is that same directory.

    The comparison goes both ways through `is_within` (which resolves symlinks), so a macOS
    `/var` versus `/private/var` alias passes while a parent, a child or a sibling does not. A
    project scope without a project root is refused like any other mismatch. The refusal is
    `E_PATH_ESCAPE` with reason `scope_root` and never prints a path.
    """
    try:
        expected = roots.scope_root(scope.scope)
    except ConfigError:
        raise _scope_root_error() from None
    given = scope.scope_root
    if not given.is_absolute():
        raise _scope_root_error()
    if not (is_within(expected, given) and is_within(given, expected)):
        raise _scope_root_error()
    return expected


def _scope_root_error() -> InstallError:
    return install_error(
        "E_PATH_ESCAPE",
        "the scope root is not the root of the requested scope",
        {"reason": "scope_root"},
    )

"""Shared builders of the tests of the code, Python, dependency and secret rules.

Not a test module (pytest collects only `test_*.py`). `rule_helpers` builds a context with the
default limits only; the rules of this step read three more options (`max_ast_bytes`,
`secret_check` and a deadline on a counting clock), so the builders here take them.
"""

from collections.abc import Callable
from dataclasses import replace

from tests.security.rule_helpers import FakeClock
from yakiire.security.models import ScanOptions, TargetKind
from yakiire.security.rules.view import FileView, ScanContext

CODE_FILE = "scripts/run.py"


def make_options(
    *,
    max_ast_bytes: int | None = None,
    secret_check: Callable[[str], bool] | None = None,
    no_secret_check: bool = False,
    clock: Callable[[], float] | None = None,
    budget_s: float = 60.0,
) -> ScanOptions:
    """Options with the defaults of the scan, except what is given.

    `secret_check` stays the real check unless one is given; `no_secret_check` makes it None."""
    options = ScanOptions(time_budget_s=budget_s, clock=clock or FakeClock())
    if max_ast_bytes is not None:
        options = replace(options, max_ast_bytes=max_ast_bytes)
    if secret_check is not None:
        options = replace(options, secret_check=secret_check)
    if no_secret_check:
        options = replace(options, secret_check=None)
    return options


def ctx_of(options: ScanOptions, kind: TargetKind = "skill") -> ScanContext:
    return ScanContext.start(options, kind)


def code_view(text: str, rel: str = CODE_FILE, *, executable: bool = True) -> FileView:
    """A view of a file that is an executable component: the code surface."""
    return FileView.of(rel, text, surface="code", executable=executable)

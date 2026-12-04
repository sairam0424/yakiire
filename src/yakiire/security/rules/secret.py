"""SCAN-SECRET-001 (S12 5.3, decision D-S12-12): a line that holds a secret-shaped string.

A line is a hit when `ScanOptions.secret_check` says that the redaction layer would change it
(the real check asks `core.redact.redact_text` and compares). The check gets one window of at most
`LINE_WINDOW` characters at a time, so the redactor's own input limit (above which it answers with
an oversize marker, which would read as a hit) is never reached, and a secret of 512 characters
or fewer lies whole in one window. The finding is on the line (at the start of the first window
that is a hit: the check says whether, not where) and shows `<redacted>` as its excerpt, never
the value.

Fail closed. A scan that cannot ask the question must not report that a file holds no secret:
with no check (`secret_check=None`), or with a check that raises, the rule raises
`SecretRuleUnavailable`, and the scan reports itself incomplete with the reason
`secret_rule_unavailable` and goes on without this rule. The error names the kind of failure and
holds neither the line nor the message of the cause, which may quote it; the cause stays on the
chain. An interrupt (`KeyboardInterrupt`, `SystemExit`) is not a failure of the check and goes up.

An empty line is not asked (nothing in it can be redacted). The fingerprint of a finding is made
from the sha256 of its line like any other, so a report lets anyone who holds it test guesses at a
secret of low entropy against that digest: the spec's own rule, kept as it is. Standard library
only.
"""

from collections.abc import Callable
from typing import ClassVar, Final

from yakiire.security.errors import SecurityError
from yakiire.security.models import MAX_FINDINGS, RawFinding, Severity
from yakiire.security.rules.view import FileView, ScanContext, make_finding
from yakiire.security.text import iter_windows

REDACTED_EXCERPT: Final = "<redacted>"
REASON_UNAVAILABLE: Final = "secret_rule_unavailable"

type SecretCheck = Callable[[str], bool]


class SecretRuleUnavailable(SecurityError):
    """The secret rule cannot run: no check was given, or the check failed."""

    reason: ClassVar[str] = REASON_UNAVAILABLE

    def __init__(self, detail: str) -> None:
        super().__init__(f"{REASON_UNAVAILABLE}: {detail}")


def secret_001(view: FileView, ctx: ScanContext) -> tuple[RawFinding, ...]:
    """SCAN-SECRET-001: a finding for each line of `view` that holds a secret-shaped string.

    Raises SecretRuleUnavailable (no check, or a check that failed) and DeadlineExpired.
    """
    check = ctx.opts.secret_check
    if check is None:
        raise SecretRuleUnavailable("no check was given")
    found: list[RawFinding] = []
    for number, line in enumerate(view.lines, start=1):
        if not line:
            continue
        start = _first_window_with_a_secret(ctx, check, line)
        if start is None:
            continue
        found.append(
            make_finding(
                view,
                "SCAN-SECRET-001",
                Severity.HIGH,
                0.9,
                line=number,
                col=start + 1,
                digest_of=line,
                excerpt=REDACTED_EXCERPT,
            )
        )
        if len(found) >= MAX_FINDINGS:
            break
    return tuple(found)


def _first_window_with_a_secret(ctx: ScanContext, check: SecretCheck, line: str) -> int | None:
    """The offset at which the first window of `line` that `check` flags starts, or None."""
    for start, end in iter_windows(line):
        ctx.deadline.check()
        if _asks(check, line[start:end]):
            return start
    return None


def _asks(check: SecretCheck, window: str) -> bool:
    try:
        return check(window)
    except Exception as error:
        raise SecretRuleUnavailable(f"the check failed with {type(error).__name__}") from error

"""MK-021 claude validate (S02 5.1): the generated marketplace passes `claude plugin validate`.

The check asks the injected `ctx.claude_validator` (the real one is `core.lint.claude_validate`
`run_validate`, wired in a later wave) to validate the marketplace the index builds for ALL plugins
at head, with the metadata of the HEAD configuration; `claude_check.validate_marketplace` does the
staging and the strict emulation (a warning from the validator fails too). The check reads no
environment variable and starts no process.

By `ctx.claude_validate`:
- `never`: one `not-applicable` skip, and the validator is not called;
- `auto`: with no validator, or when the adapter says it could not run, one `missing-capability`
  skip (`--strict-skips` turns it into an error), so a CI that forgot to inject the validator is
  loud and never a silent pass;
- `always`: the same two cases raise `ClaudeUnavailable` (exit 2), because the caller insisted;
- a validator that ran: one error finding for each message, and none when it found nothing.

PROPOSAL where the spec is silent: when the marketplace cannot be generated at all (an
`IndexBuildError`), MK-025 already reports why, so this check gives one `not-applicable` skip
instead of a second error; nothing was validated, and the skip says so.

An exception of the validator is not caught here: the engine ends the run with exit 2.
"""

from collections.abc import Sequence
from typing import Final

from yakiire.market.checks.generated import generate_marketplace
from yakiire.market.ci_model import CheckContext, ClaudeMode, ClaudeUnavailable
from yakiire.market.claude_check import STATUS_FAILED, STATUS_MISSING, validate_marketplace
from yakiire.market.index import IndexBuildError, marketplace_to_bytes
from yakiire.market.report import CheckFinding, Severity, SkipKind, finding, skipped

__all__ = ["CHECK_ID", "NEVER_MESSAGE", "NOT_GENERATED_MESSAGE", "ClaudeValidateCheck"]

CHECK_ID: Final = "MK-021"
NEVER_MESSAGE: Final = "claude validation was not asked for (--claude-validate never)"
NOT_GENERATED_MESSAGE: Final = (
    "the marketplace cannot be generated, so claude validate did not run; MK-025 says why"
)
_UNAVAILABLE_PREFIX: Final = "claude-validate-unavailable: "
_ALWAYS_PREFIX: Final = "claude validation was required (--claude-validate always) but "
_FAILED_PREFIX: Final = "claude plugin validate (strict) failed: "
_FIX: Final = (
    "Fix what `claude plugin validate` reports; in this check its warnings count as errors."
)


def _unavailable(ctx: CheckContext, reason: str) -> Sequence[CheckFinding]:
    if ctx.claude_validate is ClaudeMode.ALWAYS:
        raise ClaudeUnavailable(f"{_ALWAYS_PREFIX}{reason}")
    return (skipped(CHECK_ID, SkipKind.MISSING_CAPABILITY, f"{_UNAVAILABLE_PREFIX}{reason}"),)


class ClaudeValidateCheck:
    """MK-021: the validator of Claude Code accepts the generated marketplace, warnings included."""

    id = CHECK_ID
    name = "claude-validate"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        if ctx.claude_validate is ClaudeMode.NEVER:
            return (skipped(CHECK_ID, SkipKind.NOT_APPLICABLE, NEVER_MESSAGE),)
        if ctx.claude_validator is None:
            return _unavailable(ctx, "no validator was injected")
        try:
            document = generate_marketplace(ctx)
        except IndexBuildError:
            return (skipped(CHECK_ID, SkipKind.NOT_APPLICABLE, NOT_GENERATED_MESSAGE),)
        outcome = validate_marketplace(
            ctx.root,
            marketplace_to_bytes(document),
            validator=ctx.claude_validator,
            claude_bin=ctx.claude_bin,
            limits=ctx.cfg.limits,
            plugin_count=len(ctx.plugins),
        )
        if outcome.status == STATUS_MISSING:
            return _unavailable(ctx, outcome.messages[0])
        if outcome.status == STATUS_FAILED:
            return tuple(
                finding(CHECK_ID, Severity.ERROR, f"{_FAILED_PREFIX}{message}", fix=_FIX)
                for message in outcome.messages
            )
        return ()

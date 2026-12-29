"""`market ci`: the checks of the marketplace on a checkout and two refs.

The event, the base and the head come from the flags and from the three GitHub variables with the
event payload. It fails closed: a pull request, a merge group or a push without a base is refused
before git is asked anything, so a change is never judged by the rules it brings. No GitHub client
is given to the engine, so the checks that need one are skips (errors under `--strict-skips`). The
processes of a run are git and, unless `--claude-validate never`, `claude plugin validate`, both
started by the library.
"""

import os
import warnings
from collections.abc import Callable
from dataclasses import replace
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

import typer

from yakiire.core.redact import redact_text
from yakiire.marketcli import common, ports

if TYPE_CHECKING:
    from yakiire.market.ci_model import CiEvent, ValidatorOutcomeLike
    from yakiire.market.report import ChangedPlugin, CheckFinding, CiReport

STDOUT: Final = "-"
# The report is written into a checkout that a pull request controls, so no link of it is followed:
# `_emit` writes there without following one, and outside it the file itself is opened so.
_WRITE_FLAGS: Final = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_TRUNC
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NONBLOCK", 0)
)


class ClaudeChoice(StrEnum):
    AUTO = "auto"
    ALWAYS = "always"
    NEVER = "never"


def _event(text: str | None) -> "CiEvent | None":
    from yakiire.market.ci_model import CiEvent

    if text is None:
        return None
    try:
        return CiEvent(text)
    except ValueError:
        common.usage("--event must be one of " + ", ".join(event.value for event in CiEvent))


def _claude_validator(
    path: Path, claude_bin: str | None, timeout_s: float
) -> "ValidatorOutcomeLike":
    from yakiire.core.lint.claude_validate import run_validate

    outcome = run_validate(path, claude_bin=claude_bin, timeout_s=timeout_s)
    # Redacted here, before the check cuts each message short.
    said = tuple(replace(item, message=redact_text(item.message)) for item in outcome.findings)
    reason = None if outcome.reason is None else redact_text(outcome.reason)
    return replace(outcome, findings=said, reason=reason)


def _safe_path(path: str) -> str:
    """`path`, or a ref, with each segment redacted on its own, so that no slash is lost."""
    return "/".join(redact_text(part) for part in path.split("/"))


def _safe_line(text: str, limit: int) -> str:
    """One text of a finding, redacted and still within `limit` characters.

    The report cuts a long text to `limit` and marks it with an ellipsis. The cut can leave the
    start of a secret that no rule knows any more, so the last word of a cut text goes too.
    """
    from yakiire.market.report import ELLIPSIS

    if len(text) >= limit and text.endswith(ELLIPSIS):
        kept = text.removesuffix(ELLIPSIS).rpartition(" ")[0]
        text = f"{kept} {ELLIPSIS}" if kept else ELLIPSIS
    return redact_text(text, limit)


def _safe_optional(text: str | None, limit: int) -> str | None:
    return None if text is None else _safe_line(text, limit)


def _safe_finding(item: "CheckFinding") -> "CheckFinding":
    from yakiire.market.report import MAX_MESSAGE_CHARS, MAX_NAME_CHARS

    return replace(
        item,
        plugin=_safe_optional(item.plugin, MAX_NAME_CHARS),
        path=None if item.path is None else _safe_path(item.path),
        message=_safe_line(item.message, MAX_MESSAGE_CHARS),
        fix=_safe_optional(item.fix, MAX_MESSAGE_CHARS),
    )


def _safe_change(item: "ChangedPlugin") -> "ChangedPlugin":
    from yakiire.market.report import MAX_NAME_CHARS

    return replace(
        item,
        name=redact_text(item.name, MAX_NAME_CHARS),
        path=_safe_path(item.path),
        area=_safe_optional(item.area, MAX_NAME_CHARS),
        version_before=_safe_optional(item.version_before, MAX_NAME_CHARS),
        version_after=_safe_optional(item.version_after, MAX_NAME_CHARS),
    )


def _withheld(report: "CiReport") -> "CiReport":
    """The report with what looks like a secret withheld from every text it quotes."""
    return replace(
        report,
        base=None if report.base is None else _safe_path(report.base),
        head=_safe_path(report.head),
        changed_plugins=tuple(_safe_change(item) for item in report.changed_plugins),
        checks=tuple(_safe_finding(item) for item in report.checks),
    )


def _emit(target: str, text: str, root: Path, show: Callable[..., None]) -> None:
    """Write `text` to standard output for `-` (through `show`), else to the file `target`.

    The path is read as written (`..` collapses as text) and, when it is in the checkout, the file
    is written by the writer that follows no link.
    """
    if target == STDOUT:
        show(text, nl=False)
        return
    from yakiire.market.scaffold_io import replace_generated

    path = Path(os.path.abspath(target))
    below = common.in_checkout(root, path)
    if below is not None:
        replace_generated(root, str(below), text.encode("utf-8"))
        return
    try:
        handle = os.open(path, _WRITE_FLAGS, 0o666)
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
    except OSError as error:
        common.usage(f"cannot write {target}: {error.strerror}")


@common.guard
def ci(
    root: Annotated[
        Path, typer.Option("--root", help="The folder of the marketplace repository.")
    ] = Path("."),
    base: Annotated[
        str | None, typer.Option("--base", help="The commit the change is compared with.")
    ] = None,
    head: Annotated[
        str | None, typer.Option("--head", help="The commit that is judged (default: HEAD).")
    ] = None,
    event: Annotated[
        str | None,
        typer.Option("--event", help="pull_request, merge_group, push or local."),
    ] = None,
    pr: Annotated[
        int | None, typer.Option("--pr", min=1, help="Number of the pull request.")
    ] = None,
    all_plugins: Annotated[
        bool, typer.Option("--all", help="Check every plugin, not only the changed ones.")
    ] = False,
    jobs: Annotated[int, typer.Option("--jobs", help="How many checks run at once.")] = 4,
    report: Annotated[
        str | None,
        typer.Option("--report", metavar="PATH", help="Write the JSON report; - is stdout."),
    ] = None,
    summary_md: Annotated[
        str | None,
        typer.Option("--summary-md", metavar="PATH", help="Write a Markdown summary."),
    ] = None,
    claude_validate: Annotated[
        ClaudeChoice,
        typer.Option("--claude-validate", help="Whether to run claude plugin validate."),
    ] = ClaudeChoice.AUTO,
    offline: Annotated[bool, typer.Option("--offline", help="Skip what needs a network.")] = False,
    strict_skips: Annotated[
        bool,
        typer.Option("--strict-skips", help="A check that lacks a capability is an error."),
    ] = False,
) -> None:
    """Run the checks of the marketplace and report what they find."""
    from yakiire.core.mcpsurfaces import find_mcp_surfaces
    from yakiire.market import ci as engine
    from yakiire.market import events_in
    from yakiire.market.ci_model import CiEvent, CiOptions, ClaudeMode, PullContext
    from yakiire.market.gh_port import is_repo_slug
    from yakiire.market.git_port import HEAD_REF, validate_ref
    from yakiire.market.report import render_summary_md, render_text, report_to_json

    names = (events_in.ENV_EVENT_NAME, events_in.ENV_EVENT_PATH, events_in.ENV_REPOSITORY)
    env = {name: os.environ[name] for name in names if name in os.environ}
    info = events_in.read_event(env)
    chosen = _event(event)
    flags = events_in.FlagValues(event=chosen, base=base, head=head, pr=pr)
    resolved = events_in.resolve(flags=flags, info=info)
    if resolved.event is not CiEvent.LOCAL and resolved.base is None:
        common.usage(
            f"a {resolved.event.value} run needs a base commit: give --base, "
            "or run it where the event payload names one"
        )
    for ref in (base, head):
        if ref is not None:
            validate_ref(ref)
    if report == STDOUT and summary_md == STDOUT:
        common.usage("only one of --report and --summary-md can be standard output")
    for target in (report, summary_md):
        if target in (None, STDOUT):
            continue
        if common.linked_below(root, Path(os.path.abspath(target))):
            common.usage(f"cannot write {target}: a link in its path leaves the checkout")
    options = CiOptions(
        jobs=jobs, all_plugins=all_plugins, offline=offline, strict_skips=strict_skips
    )

    git = ports.open_git(root)
    judging, head_cfg = engine.load_ci_config(root, base=resolved.base, git=git)
    pull = None
    # The event reader accepts owner names (with `_`, say) that the pull context refuses. No
    # GitHub client would use the context here, so such a run goes on without one.
    repo = resolved.repo if resolved.repo and is_repo_slug(resolved.repo) else None
    if repo and resolved.pr and resolved.pr_author and resolved.head != HEAD_REF:
        pull = PullContext(
            repo=repo,
            number=resolved.pr,
            head_sha=resolved.head,
            author=resolved.pr_author,
        )
    # The YAML readers drop a warning of their library with a filter that is not safe across
    # the check threads; one that gets through quotes lines of a checked file on standard error.
    with warnings.catch_warnings(action="ignore"):
        result = engine.run_ci(
            root,
            judging,
            head_cfg=head_cfg,
            base=resolved.base,
            head=resolved.head,
            event=resolved.event,
            pr=pull,
            ports=ports.build_ports(git),
            claude_validate=ClaudeMode(claude_validate.value),
            github=None,
            options=options,
            claude_bin=None,
            mcp_finder=find_mcp_surfaces,
            claude_validator=_claude_validator,
        )
    result = _withheld(result)

    if report is not None:
        _emit(report, report_to_json(result), root, common.echo_json)
    if summary_md is not None:
        _emit(summary_md, render_summary_md(result), root, common.echo)
    # Standard output carries one thing: a document that was sent there, else the findings.
    if STDOUT not in (report, summary_md):
        common.echo(render_text(result), nl=False)
    raise typer.Exit(engine.ci_exit_code(result))


def register(app: typer.Typer) -> None:
    """Add `ci` to the `market` group."""
    app.command("ci")(ci)

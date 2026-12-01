"""`top --all --only typed-not-chosen`: the skills you type that the model does not choose.

A row is kept when it is a skill found on disk (it has an origin) that was typed in the window and
was neither completed nor attempted by the model. Names with no origin that would otherwise match
(a built-in or plugin command, a plugin skill typed by its bare name, a switched-off skill, a
project skill without `--skills-dir`) are not listed but are counted, so a short or empty list is
never read as "nothing was typed". The notes about names that are not among the skills found are
computed from the unfiltered rows and stay as they are.
"""

from collections.abc import Mapping

import typer

from yakiire.telemetry.derive import SkillUsage

TYPED_NOT_CHOSEN = "typed-not-chosen"
ONLY_VALUES: tuple[str, ...] = (TYPED_NOT_CHOSEN,)

HELP = (
    "With --all: keep only the skills found on disk that you typed in the window and the model "
    f"did not choose (no completed or attempted call). The one value is `{TYPED_NOT_CHOSEN}`. "
    "Applied before --limit."
)
FOOTER = (
    "(typed in the last {window}, not chosen or attempted by the model; typing takes the choice "
    "from the model, so this alone does not show a weak description, and skills you are meant "
    "to run yourself are listed too; counts of two or three say little: a lead, not a verdict)"
)
NO_MATCH = "(no skill found on disk matches --only {only} in the last {window})"
NOT_LISTED = (
    "(not listed because they are not among the skills found: {count} typed name(s) the model "
    "did not choose, such as built-in or plugin commands, switched-off skills, project skills "
    "without --skills-dir)"
)


def _require_known(only: str) -> None:
    if only not in ONLY_VALUES:
        raise ValueError(f"unknown --only value; the known one is: {', '.join(ONLY_VALUES)}")


def _typed_not_chosen(item: SkillUsage) -> bool:
    return item.user > 0 and item.agent == 0 and item.attempts == 0


def check(only: str | None, show_all: bool) -> None:
    """Refuse a bad `--only` before anything is read; the bad value is never echoed."""
    if only is None:
        return
    if only not in ONLY_VALUES:
        raise typer.BadParameter(f"--only must be one of: {', '.join(ONLY_VALUES)}")
    if not show_all:
        raise typer.BadParameter("--only needs --all: it filters the skills that --all finds")


def keep(
    rows: list[SkillUsage], only: str | None, origins: Mapping[str, str] | None
) -> tuple[list[SkillUsage], int]:
    """The rows to show, and how many matching names were left out for having no origin.

    Without `only` this is `(rows, 0)` and the very same list.
    """
    if only is None:
        return rows, 0
    _require_known(only)
    if origins is None:
        raise ValueError("--only needs the origins of the skills found")
    candidates = [item for item in rows if _typed_not_chosen(item)]
    shown = [item for item in candidates if item.skill in origins]
    return shown, len(candidates) - len(shown)


def json_head(only: str | None, unlisted: int) -> dict[str, object]:
    """The two JSON keys the filter adds, or nothing without it."""
    if only is None:
        return {}
    _require_known(only)
    return {"only": only, "only_without_origin": unlisted}


def footer_lines(matched: bool, unlisted: int, window: str) -> list[str]:
    """What is said under the table: the reading caveat, or that nothing matched, then the count."""
    first = (
        FOOTER.format(window=window)
        if matched
        else NO_MATCH.format(only=TYPED_NOT_CHOSEN, window=window)
    )
    return [first, NOT_LISTED.format(count=unlisted)] if unlisted else [first]


def echo_footer(only: str | None, matched: bool, unlisted: int, window: str) -> None:
    if only is None:
        return
    for line in footer_lines(matched, unlisted, window):
        typer.echo(line)

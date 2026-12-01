"""The `scan` commands that live in this package.

`yakiire scan hash` stays in cli.py. `register_scan_commands` attaches the commands of this
package to the same group after it, so they list after `hash`: `rules` and `explain` here, and
`skill`, `plugin` and `text` once the scanner behind them lands. Heavy modules (the regexes, the
printing helpers) are imported inside the command that needs them, so `import yakiire.cli` stays
as cheap as it was.

A typed error inside a command is caught here and raised again as `typer.Exit(code)`: under
`CliRunner` only an `Exit` carries the code, and `main()` is not on the path.
"""

from typing import Annotated

import typer

from yakiire.cli_common import FormatOption, JsonOption, OutputFormat, resolve_format
from yakiire.core.exitcodes import ExitCode
from yakiire.core.terminal import printable
from yakiire.security.catalog import CATALOG, rule_by_id

LINT_RULE_PREFIX = "SK-"

RuleArgument = Annotated[
    str, typer.Argument(help="A rule id such as SCAN-EXEC-001, in any letter case.")
]


def register_scan_commands(scan_app: typer.Typer) -> None:
    """Attach this package's commands to the `scan` group."""
    scan_app.command("rules")(scan_rules)
    scan_app.command("explain")(scan_explain)


def scan_rules(fmt: FormatOption = None, as_json: JsonOption = False) -> None:
    """List the static scan rules, with severity, confidence and where each one looks.

    This prints the built-in catalogue of ruleset 1.0.0. It reads no folder and writes nothing;
    the scan itself is static, offline and never runs the code it reads.
    """
    chosen = resolve_format(fmt, as_json)
    from yakiire.security.rules_view import rules_json, rules_text

    typer.echo(rules_json(CATALOG) if chosen is OutputFormat.JSON else rules_text(CATALOG))


def scan_explain(rule: RuleArgument, fmt: FormatOption = None, as_json: JsonOption = False) -> None:
    """Explain one scan rule: what it detects and how, its regexes, its examples.

    A static, read-only description from the built-in catalogue: it reads no folder and writes
    nothing. An id that is not a scan rule exits with 2.
    """
    chosen = resolve_format(fmt, as_json)
    spec = rule_by_id(_catalogue_id(rule))
    if spec is None:
        typer.echo(_unknown_rule_message(rule), err=True)
        raise typer.Exit(int(ExitCode.USAGE))
    from yakiire.security.rules_view import explain_json, explain_text

    typer.echo(explain_json(spec) if chosen is OutputFormat.JSON else explain_text(spec))


def _catalogue_id(rule: str) -> str:
    """The id as the catalogue spells it: ASCII letters fold, nothing else does.

    `str.upper` would also fold look-alikes (a long s becomes S), so a name that is not ASCII is
    left alone and simply fails the lookup.
    """
    candidate = rule.strip()
    return candidate.upper() if candidate.isascii() else candidate


def _unknown_rule_message(rule: str) -> str:
    shown = printable(rule)
    message = f"error: unknown rule '{shown}'"
    if _catalogue_id(rule).startswith(LINT_RULE_PREFIX):
        return f"{message}: that is a lint rule, see 'yakiire lint explain {shown}'"
    return f"{message}: run 'yakiire scan rules' for the list"

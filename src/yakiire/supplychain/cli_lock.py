"""The `lock` command group of yakiire: `build_lock_app` makes the Typer app (wave 2, S12-C).

DECLARED AND NOT REGISTERED: the root CLI does not import this module, and registration is a later
step of the plan. `typer` is imported inside the factories only, so importing this module loads
neither `typer`, `sqlite3` nor `ruamel` (contract section 10).

Each command is a thin wrapper: it builds the dependencies when the command RUNS (so the
environment and the current folder are read at that moment, never at import or build time), calls
one function of `lock_read` (or of a later `lock_*_cmd` module) inside `lock_read.run`, and prints
the `CommandResult` with `emit`. The app is assembled from `register_*` functions, one per unit of
the wave; every later unit adds one line to `build_lock_app`.

Every help string is a `Final` of `lock_help`. No command has `--yes`, `--force`, `--output` or an
approval switch: an unknown option is exit 2 and nothing is written.
"""

from pathlib import Path
from typing import TYPE_CHECKING, Annotated

if TYPE_CHECKING:
    import typer

    from yakiire.supplychain.lock_context import LockDeps
    from yakiire.supplychain.lock_read import CommandResult

__all__ = ["build_lock_app", "emit", "group_help", "register_read", "resolve_deps"]


def group_help() -> str:
    """The help of the `lock` group: the shared paragraphs of `lock_help`, one per paragraph."""
    from yakiire.supplychain import lock_help

    return "\n\n".join(
        (
            lock_help.GROUP_HELP,
            lock_help.TERMINAL_RULE_NOTE,
            lock_help.INERT_KEY_NOTE,
            lock_help.HOME_NOTE,
            lock_help.REVOKE_REMOVE_NOTE,
            lock_help.WRITE_ORDER_NOTE,
            lock_help.EXIT_CODE_PARAGRAPH,
        )
    )


def resolve_deps(deps: "LockDeps | None") -> "LockDeps":
    """`deps` as given, or the real parts, built now (a command calls this when it runs)."""
    from yakiire.supplychain.lock_context import default_deps

    return deps if deps is not None else default_deps()


def emit(result: "CommandResult") -> None:
    """Print a result (output as it is, each error line on standard error), then exit with it."""
    import typer

    if result.out:
        typer.echo(result.out, nl=False)
    for line in result.err:
        typer.echo(line, err=True)
    if result.exit_code != 0:
        raise typer.Exit(code=result.exit_code)


def build_lock_app(deps: "LockDeps | None" = None) -> "typer.Typer":
    """The `lock` app with every command built so far. `deps=None` means the real parts."""
    import typer

    from yakiire.supplychain import (
        lock_add_cmd,
        lock_check_cmd,
        lock_diff_cmd,
        lock_help,
        lock_revoke_cmd,
        lock_verify_cmd,
        lock_write_cmd,
    )

    app = typer.Typer(
        name=lock_help.LOCK_APP_NAME,
        help=group_help(),
        no_args_is_help=True,
        add_completion=False,
        context_settings={"help_option_names": ["-h", "--help"]},
    )
    register_read(app, deps)
    lock_check_cmd.register(app, deps)
    lock_write_cmd.register(app, deps)
    lock_add_cmd.register(app, deps)
    lock_verify_cmd.register(app, deps)
    lock_diff_cmd.register(app, deps)
    lock_revoke_cmd.register(app, deps)
    return app


def register_read(app: "typer.Typer", deps: "LockDeps | None") -> None:
    """Add `status`, `ledger show|verify` and `policy show|check` to `app`."""
    import typer

    from yakiire.supplychain import lock_help, lock_read

    ledger_app = typer.Typer(
        help=lock_help.LEDGER_GROUP_HELP, no_args_is_help=True, add_completion=False
    )
    policy_app = typer.Typer(
        help=lock_help.POLICY_GROUP_HELP, no_args_is_help=True, add_completion=False
    )

    @app.command("status", help=lock_help.STATUS_HELP, short_help=lock_help.STATUS_SUMMARY)
    def status_command(
        scope: Annotated[str, typer.Option("--scope", help=lock_help.OPT_SCOPE)] = "user",
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: lock_read.status(
                    resolve_deps(deps), scope=scope, home_opt=home, as_json=as_json
                ),
                as_json=as_json,
            )
        )

    @ledger_app.command(
        "show", help=lock_help.LEDGER_SHOW_HELP, short_help=lock_help.LEDGER_SHOW_SUMMARY
    )
    def ledger_show_command(
        limit: Annotated[int, typer.Option("--limit", help=lock_help.OPT_LIMIT)] = 20,
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: lock_read.ledger_show(
                    resolve_deps(deps), limit=limit, home_opt=home, as_json=as_json
                ),
                as_json=as_json,
            )
        )

    @ledger_app.command(
        "verify", help=lock_help.LEDGER_VERIFY_HELP, short_help=lock_help.LEDGER_VERIFY_SUMMARY
    )
    def ledger_verify_command(
        anchor: Annotated[str | None, typer.Option("--anchor", help=lock_help.OPT_ANCHOR)] = None,
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: lock_read.ledger_verify(
                    resolve_deps(deps), anchor=anchor, home_opt=home, as_json=as_json
                ),
                as_json=as_json,
            )
        )

    @policy_app.command(
        "show", help=lock_help.POLICY_SHOW_HELP, short_help=lock_help.POLICY_SHOW_SUMMARY
    )
    def policy_show_command(
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: lock_read.policy_show(resolve_deps(deps), home_opt=home, as_json=as_json),
                as_json=as_json,
            )
        )

    @policy_app.command(
        "check", help=lock_help.POLICY_CHECK_HELP, short_help=lock_help.POLICY_CHECK_SUMMARY
    )
    def policy_check_command(
        file: Annotated[Path, typer.Argument(help=lock_help.ARG_POLICY_FILE)],
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(lock_read.run(lambda: lock_read.policy_check(file, as_json=as_json), as_json=as_json))

    app.add_typer(ledger_app, name=lock_help.LEDGER_GROUP_NAME, help=lock_help.LEDGER_GROUP_HELP)
    app.add_typer(policy_app, name=lock_help.POLICY_GROUP_NAME, help=lock_help.POLICY_GROUP_HELP)

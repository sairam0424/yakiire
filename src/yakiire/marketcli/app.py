"""The `market` command group. Each `cmd_*` module adds its own commands through `register`."""

from typing import Final

import typer

from yakiire.marketcli import (
    cmd_ci,
    cmd_files,
    cmd_gates,
    cmd_moves,
    cmd_release,
    cmd_scaffold,
    cmd_store,
)

__all__ = ["MARKET_HELP", "market_app"]

MARKET_HELP: Final = (
    "Manage a skills marketplace repository: scaffold, check, graduate and release plugins."
)

market_app = typer.Typer(help=MARKET_HELP, no_args_is_help=True)
cmd_scaffold.register(market_app)
cmd_ci.register(market_app)
cmd_files.register(market_app)
cmd_gates.register(market_app)
cmd_moves.register(market_app)
cmd_store.register(market_app)
cmd_release.register(market_app)

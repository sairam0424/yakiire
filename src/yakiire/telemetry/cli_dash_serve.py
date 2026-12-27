"""`dash serve --dir DIR`: a built dashboard on this machine, read-only (S05 2.4; S05-9).

`build_dash_app` is the dashboard group with `serve` beside `build`. `dash_cli.dash_app` stays as it
is, and neither is registered in the root CLI.

The listening module is imported inside the command, so importing this one loads no server. The URL
holds a secret path prefix: it is printed once, on standard output, and never logged.

Exit codes: 0 when stopped with Ctrl-C; 2 for a usage error, a folder that cannot be served and a
busy port; 1 for another operating system error. On a refusal stdout is empty.
"""

from __future__ import annotations

import contextlib
import sys
from pathlib import Path
from typing import Annotated, Final, NoReturn

import typer

from yakiire.core.errors import ConfigError
from yakiire.core.exitcodes import ExitCode
from yakiire.core.terminal import printable
from yakiire.dash import cli as dash_cli
from yakiire.telemetry import dash_static
from yakiire.telemetry.receiver_guard import BIND_ADDRESS

__all__ = ["build_dash_app"]

DEFAULT_PORT: Final[int] = 8767


def _fail(message: str, code: ExitCode) -> NoReturn:
    typer.echo(message, err=True)
    raise typer.Exit(int(code))


def _report(line: str) -> None:
    sys.stderr.write(f"yakiire dash: {line}\n")


def serve(
    folder: Annotated[
        Path,
        typer.Option("--dir", help="The folder an earlier `dash build --out` wrote."),
    ],
    port: Annotated[
        int,
        typer.Option("--port", min=0, max=65535, help="Port on 127.0.0.1; 0 takes a free one."),
    ] = DEFAULT_PORT,
) -> None:
    """Serve the built dashboard of --dir on this machine, read-only, until Ctrl-C."""
    from yakiire.telemetry.receiver import LocalServer

    prefix = dash_static.new_prefix()
    try:
        routes = dash_static.site_routes(dash_static.load_site(folder), prefix)
        router = dash_static.make_router(routes, lambda: server.server_port)
        server = LocalServer(router, port=port, report=_report)
    except ConfigError as exc:
        _fail(str(exc), ExitCode.USAGE)  # both refusals already show the path escaped
    except OSError as exc:
        reason = printable(exc.strerror or type(exc).__name__)
        _fail(f"cannot serve the dashboard: {reason}", ExitCode.NEGATIVE)
    server.reclaim_waiting = True  # at the limit a newcomer may take a slot outside the router
    with server, contextlib.suppress(KeyboardInterrupt):
        typer.echo(
            f"dashboard: http://{BIND_ADDRESS}:{server.server_port}/{prefix}/ (Ctrl-C stops it)"
        )
        server.serve_forever()


def build_dash_app() -> typer.Typer:
    """A new dashboard group: `build` as `dash_cli` has it, and `serve`."""
    app = typer.Typer(
        help="A local dashboard over the telemetry pipeline.",
        no_args_is_help=True,
        add_completion=False,
    )
    app.command()(dash_cli.build)
    app.command()(serve)
    return app

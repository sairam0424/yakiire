"""The `yakiire doctor` command: its options and its help (CLI.md section 13).

This module only declares the command. What it does is in `core.doctor` (the runner and the two
renderers) and `core.doctor_core` (the checks of the module `core`), imported inside the command
body, so that `import yakiire.cli` loads neither of them, nor the YAML library, nor `sqlite3`.

`--json` is a flag that takes no value (IC-10): `--json out.json` is a usage error, since `out.json`
is one argument too many. The report goes to standard output whatever the exit code, and a usage
error (a module that is unknown or not built) goes to standard error as `error: <message>` with
exit code 2 and nothing on standard output. The test runner bypasses `main()`, so a typed error is
turned into `typer.Exit` here, as `cli_common` asks.

Exit codes: 0 when no check fails (a `warn` or a `skip` does not change it), 1 when a check fails,
2 for a usage error. The status words, the module `core` and the shape of the JSON are designer
proposals (OD14); CLI.md section 13 gives only the three exit codes and the two options.
"""

from pathlib import Path
from typing import Annotated

import typer

ModuleOption = Annotated[
    list[str] | None,
    typer.Option(
        "--module",
        metavar="NAME",
        help=(
            "Run only the checks of this module; repeat it for more. "
            "core, install and telemetry have checks."
        ),
    ),
]
JsonOption = Annotated[
    bool,
    typer.Option("--json", help="Print the report as JSON on one line. A flag: it takes no value."),
]
HomeOption = Annotated[
    Path | None,
    typer.Option(
        "--home",
        metavar="PATH",
        # Typer would refuse an unreadable path as a usage error (exit 2) before the check
        # core.home could report it; what the user can read is exactly what doctor tells them.
        readable=False,
        help="The state folder, an absolute path (default: $YAKIIRE_HOME, else ~/.yakiire).",
    ),
]


def doctor(
    module: ModuleOption = None, as_json: JsonOption = False, home: HomeOption = None
) -> None:
    """Check yakiire's own state folder, config.yaml and database. Reads only.

    Prints one line for each check, with the status pass, warn, fail or skip. A skip means that
    there is nothing to check yet or that the module is not built, and a warn is counted and is
    not a failure. Exit status 0 when no check fails, 1 when one does and 2 for a usage error.
    The modules core, install and telemetry have checks; gateway, papercut and scan are listed
    as not built, and asking for one of them with --module is a usage error.

    It reads config.yaml, the first bytes of yakiire.db, the files under state/ and the folders
    they record as installed, and looks at permission bits and at the names of the OTEL_LOG_*
    variables. It reads no session file and no settings.json. It opens no database, writes
    nothing and makes no network connection. The names of the checks, the status words and the
    JSON are this project's own proposal.
    """
    from yakiire.core.doctor import (
        DoctorContext,
        ModuleRequestError,
        render_json,
        render_text,
        run_doctor,
    )

    try:
        report = run_doctor(tuple(module or ()), context=DoctorContext(home=home))
    except ModuleRequestError as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(int(error.exit_code)) from error
    typer.echo(render_json(report) if as_json else render_text(report))
    raise typer.Exit(int(report.exit_code))

"""The `scan` commands that live in this package.

`yakiire scan hash` stays in cli.py. The scan lane fills `register_scan_commands` in with
`skill`, `plugin`, `text`, `rules` and `explain`, and cli.py calls it once after `scan hash` is
defined, so those commands list after it.
"""

import typer


def register_scan_commands(scan_app: typer.Typer) -> None:
    """Attach this package's commands to the `scan` group. Adds nothing at the base."""

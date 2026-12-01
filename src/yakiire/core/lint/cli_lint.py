"""The `yakiire lint` command group.

An empty group at the base, registered in cli.py so the lint lane adds `check`, `rules`,
`explain` and `stages` here and never edits cli.py. Heavy imports (the engine, ruamel,
markdown_it) belong inside the command bodies, so `import yakiire.cli` stays light.
"""

import typer

lint_app = typer.Typer(help="Check a skill against the format rules.", no_args_is_help=True)

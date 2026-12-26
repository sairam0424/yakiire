"""`market init`, `new-area` and `new-plugin`: thin commands over the scaffolding library.

Each command checks its arguments, calls the library and prints one `wrote <path>` line, relative
to the root, for every file that was created or regenerated. The library judges every value and
writes nothing when it refuses. No process is started and no network is used.
"""

from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from yakiire.marketcli import common


class OwnerType(StrEnum):
    ORG = "org"
    USER = "user"


class PluginTier(StrEnum):
    CORE = "core"
    ALWAYS_ON = "always-on"


RootOption = Annotated[
    Path, typer.Option("--root", help="The folder of the marketplace repository.")
]


def _report(written: Sequence[str]) -> None:
    for name in written:
        common.echo(f"wrote {name}")


@common.guard
def init(
    name: Annotated[str, typer.Option("--name", help="Name of the marketplace, in kebab case.")],
    owner_name: Annotated[str, typer.Option("--owner-name", help="Who owns the marketplace.")],
    yakiire_spec: Annotated[
        str,
        typer.Option(
            "--yakiire-spec",
            metavar="SPEC",
            help="The checker the workflows run: a git repository pinned to a commit.",
        ),
    ],
    platform: Annotated[
        list[str] | None,
        typer.Option(
            "--platform",
            metavar="OWNER",
            help="A team or user that owns the platform files; repeatable.",
        ),
    ] = None,
    owner_type: Annotated[
        OwnerType,
        typer.Option("--owner-type", help="The kind of GitHub account that owns the repository."),
    ] = OwnerType.ORG,
    default_branch: Annotated[
        str, typer.Option("--default-branch", help="The branch that pull requests target.")
    ] = "main",
    root: RootOption = Path("."),
) -> None:
    """Create the files of a new marketplace repository. Nothing is overwritten."""
    from yakiire.market.scaffold import InitOptions, init_repo
    from yakiire.market.workflows import parse_yakiire_spec

    options = InitOptions(
        marketplace_name=name,
        owner_name=owner_name,
        owner_type="user" if owner_type is OwnerType.USER else "org",
        platform_owners=tuple(platform or ()),
        yakiire_spec=parse_yakiire_spec(yakiire_spec),
        default_branch=default_branch,
    )
    _report(init_repo(root, options).written)


@common.guard
def new_area(
    name: Annotated[str, typer.Argument(metavar="NAME", help="Name of the area, in kebab case.")],
    reviewer: Annotated[
        list[str],
        typer.Option("--reviewer", metavar="OWNER", help="A code owner of the area; repeatable."),
    ],
    title: Annotated[str | None, typer.Option("--title", help="Title of the area.")] = None,
    root: RootOption = Path("."),
) -> None:
    """Create a domain area and regenerate the CODEOWNERS file."""
    from yakiire.market import scaffold_new

    cfg = common.load(root)
    result = scaffold_new.new_area(root, name, tuple(reviewer), title=title, cfg=cfg)
    _report(result.written)


@common.guard
def new_plugin(
    name: Annotated[str, typer.Argument(metavar="NAME", help="Name of the plugin, in kebab case.")],
    area: Annotated[
        str | None, typer.Option("--area", help="Put the plugin in this domain area.")
    ] = None,
    tier: Annotated[
        PluginTier | None,
        typer.Option("--tier", help="Put the plugin in this tier instead of an area."),
    ] = None,
    skill: Annotated[
        str | None, typer.Option("--skill", help="Name of the skill (default: the plugin name).")
    ] = None,
    root: RootOption = Path("."),
) -> None:
    """Create a plugin with one skill, in a domain area or in a tier."""
    if (area is None) == (tier is None):
        common.usage("give exactly one of --area and --tier")

    from yakiire.market import scaffold_new
    from yakiire.market.models import Tier

    result = scaffold_new.new_plugin(
        root,
        name,
        area=area,
        tier=None if tier is None else Tier(tier.value),
        skill=skill,
        cfg=common.load(root),
    )
    _report(result.written)


def register(app: typer.Typer) -> None:
    """Add the scaffolding commands to the `market` group."""
    app.command("init")(init)
    app.command("new-area")(new_area)
    app.command("new-plugin")(new_plugin)

"""`market codeowners`, `market ruleset print` and `market index`: the generated files.

`codeowners` and `ruleset print` read the configuration and start no process. `index` asks git for
the commit of HEAD. A file is written through the writer of the scaffolding library, which follows
no link below the folder it starts in. `--check` writes nothing.
"""

import json
import os
from pathlib import Path
from typing import Annotated, Final, NoReturn

import typer

from yakiire.marketcli import common, indexing, ports
from yakiire.marketcli.cmd_scaffold import OwnerType, RootOption

HEAD: Final = indexing.HEAD
DEFAULT_OUT: Final = "dist"
FAILED_EXIT: Final = 1


def _read(path: Path, max_bytes: int) -> bytes | None:
    """The bytes of a regular file of at most `max_bytes`, else None."""
    from yakiire.market.safe_io import UnsafeFile, read_regular_file

    try:
        return read_regular_file(path, max_bytes=max_bytes)
    except UnsafeFile:
        return None


def _stale(path: str, command: str) -> NoReturn:
    message = f"error: {path} is missing, unreadable or out of date; run `{command}`"
    common.echo(message, err=True)
    raise typer.Exit(FAILED_EXIT)


@common.guard
def codeowners(
    root: RootOption = Path("."),
    write: Annotated[bool, typer.Option("--write", help="Write the file.")] = False,
    check: Annotated[
        bool, typer.Option("--check", help="Fail when the file is not the generated one.")
    ] = False,
) -> None:
    """Write or check the generated CODEOWNERS file."""
    if write == check:
        common.usage("give exactly one of --write and --check")

    from yakiire.market.codeowners import CODEOWNERS_PATH, codeowners_matches, render_codeowners
    from yakiire.market.scaffold_io import replace_generated
    from yakiire.market.scaffold_new import read_areas

    cfg = common.load(root)
    areas = read_areas(root)
    data = render_codeowners(areas, cfg).encode("utf-8")
    if write:
        replace_generated(root, CODEOWNERS_PATH, data)
        common.echo(f"wrote {CODEOWNERS_PATH}")
        return
    # git keeps a linked folder as a link, so such a tree holds no CODEOWNERS of its own.
    linked = (root / CODEOWNERS_PATH).parent.is_symlink()
    committed = None if linked else _read(root / CODEOWNERS_PATH, len(data))
    # A byte that is not UTF-8 becomes a replacement character, so it can only be a difference.
    if committed is None or not codeowners_matches(committed.decode(errors="replace"), areas, cfg):
        _stale(CODEOWNERS_PATH, "yakiire market codeowners --write")


@common.guard
def ruleset_print(
    root: RootOption = Path("."),
    owner_type: Annotated[
        OwnerType | None,
        typer.Option("--owner-type", help="Override the kind of owner of the configuration."),
    ] = None,
    integration_id: Annotated[
        int | None,
        typer.Option("--integration-id", metavar="N", help="The app that reports the CI check."),
    ] = None,
    merge_queue: Annotated[
        bool, typer.Option("--merge-queue", help="Add the merge queue rule.")
    ] = False,
) -> None:
    """Print the ruleset of the default branch as JSON. Nothing is sent to GitHub."""
    from yakiire.market.ruleset import render_ruleset

    body = render_ruleset(
        common.load(root),
        merge_queue=merge_queue,
        integration_id=integration_id,
        owner_type=None if owner_type is None else owner_type.value,
    )
    common.echo_json(json.dumps(body, indent=2))


def _write(root: Path, folder: Path, name: str, data: bytes) -> None:
    """Write `folder/name`, `folder` being normalized. Inside the checkout the write starts at
    its root, so that a linked `dist` of a pull request cannot take the file somewhere else.
    """
    from yakiire.market.scaffold_io import replace_generated

    below = common.in_checkout(root, folder)
    if below is not None:
        rel = str(below / name)
        replace_generated(root, rel, data)
        common.echo(f"wrote {rel}")
        return
    try:
        folder.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        common.usage(f"cannot write {folder}: {error.strerror}")
    replace_generated(folder, name, data)
    common.echo(f"wrote {folder / name}")


@common.guard
def index(
    root: RootOption = Path("."),
    ref: Annotated[
        str, typer.Option("--ref", help="The commit to index; only HEAD in this build.")
    ] = HEAD,
    out: Annotated[
        Path | None,
        typer.Option("--out", metavar="DIR", help="Where to write (default: dist in the root)."),
    ] = None,
    check: Annotated[
        bool, typer.Option("--check", help="Compare the files with a new build; write nothing.")
    ] = False,
) -> None:
    """Generate the index and the marketplace file of the plugins of the checkout."""
    if ref != HEAD:
        raise common.Unavailable(f"--ref other than {HEAD}")

    from yakiire.market.errors import LayoutError
    from yakiire.market.index import index_to_bytes, marketplace_to_bytes, render_marketplace_json
    from yakiire.market.index_read import (
        INDEX_PATH,
        MARKETPLACE_PATH,
        MAX_INDEX_BYTES,
        IndexReadError,
        parse_index,
    )
    from yakiire.market.snapshot import read_retired_file

    named = root / DEFAULT_OUT if out is None else out
    # read as written: the path that is judged, the one a check reads and the one written
    folder = Path(os.path.abspath(named))
    again = "yakiire market index"
    cfg = common.load(root)
    retired = read_retired_file(root, max_bytes=cfg.limits.max_config_bytes)
    if retired.error is not None:
        raise LayoutError(retired.error)

    # A check rebuilds with the commit and the time of the index it judges.
    existing, stored = None, None
    if check:
        # git keeps a linked folder as a link, so such a tree holds no index of its own
        for path in (INDEX_PATH, MARKETPLACE_PATH):
            if common.linked_below(root, folder / path):
                _stale(str(named / path), again)
        existing = _read(folder / INDEX_PATH, MAX_INDEX_BYTES)
        if existing is None:
            _stale(str(named / INDEX_PATH), again)
        try:
            stored = parse_index(existing)
        except IndexReadError:
            _stale(str(named / INDEX_PATH), again)

    built = indexing.build_head_index(
        root,
        cfg,
        ports.build_ports(ports.open_git(root)),
        source_commit=None if stored is None else stored.source_commit,
        generated_at=None if stored is None else stored.generated_at,
    )
    index_data = index_to_bytes(built)
    market_data = marketplace_to_bytes(render_marketplace_json(built, cfg, retired.entries))

    if not check:
        _write(root, folder, INDEX_PATH, index_data)
        _write(root, folder, MARKETPLACE_PATH, market_data)
        return
    if existing != index_data:
        _stale(str(named / INDEX_PATH), again)
    if _read(folder / MARKETPLACE_PATH, len(market_data)) != market_data:
        _stale(str(named / MARKETPLACE_PATH), again)


def register(app: typer.Typer) -> None:
    """Add `codeowners`, `ruleset print` and `index` to the `market` group."""
    ruleset = typer.Typer(help="The branch ruleset of the repository.", no_args_is_help=True)
    ruleset.command("print")(ruleset_print)
    app.command("codeowners")(codeowners)
    app.add_typer(ruleset, name="ruleset")
    app.command("index")(index)

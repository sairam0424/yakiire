"""`market gates`: does one plugin pass the graduation gates?

It reads and prints only, and starts no process. No signal adapter is wired in this build, so the
evidence is the file of `--signals-file`. A usage error and whatever needs a missing input are
refused before anything is read, and are never shown as a failed gate.

Exit codes: 0 every gate passed, 1 a gate failed, 2 a usage error or a refusal.
"""

import dataclasses
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Final

import typer

from yakiire.marketcli import common, inputs, ports

STAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
TARGETS: Final = ("core", "always-on")


def _instant(text: str | None) -> datetime | None:
    if text is None:
        return None
    try:
        return datetime.strptime(text, STAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        common.usage("--now must be a UTC time like 2026-12-20T00:00:00Z")


def _plain(value: object) -> object:
    """A result record as plain JSON containers."""
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: _plain(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_plain(item) for item in value]
    return value


@common.guard
def gates(
    plugin: Annotated[
        str | None, typer.Argument(metavar="[PLUGIN]", help="The name of one plugin.")
    ] = None,
    all_plugins: Annotated[
        bool, typer.Option("--all", help="Judge every plugin; needs live signals.")
    ] = False,
    to: Annotated[
        str | None,
        typer.Option("--to", metavar="TIER", help="The tier to graduate into: core or always-on."),
    ] = None,
    signals_file: Annotated[
        Path | None,
        typer.Option("--signals-file", metavar="FILE", help="The evidence, as a JSON file."),
    ] = None,
    now: Annotated[
        str | None,
        typer.Option("--now", metavar="T", help="The instant, like 2026-12-20T00:00:00Z."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
    root: Annotated[
        Path, typer.Option("--root", help="The folder of the marketplace repository.")
    ] = Path("."),
) -> None:
    """Evaluate the graduation gates of a plugin against a signals file."""
    if (plugin is None) is not all_plugins:
        common.usage("give a plugin name or --all, one of the two")
    if plugin is not None and to is None:
        common.usage("--to is needed with a plugin name: " + " or ".join(TARGETS))
    if to is not None and to not in TARGETS:
        common.usage("--to must be " + " or ".join(TARGETS))
    instant = _instant(now)
    if plugin is None:
        raise common.Unavailable("a gates scan needs live signals")
    if signals_file is None:
        raise common.Unavailable("live signals")
    if to == "always-on":
        raise common.Unavailable("the always-on budget input")

    from yakiire.market.config_hash import config_sha256
    from yakiire.market.evidence_write import render_evidence_file
    from yakiire.market.gate_evidence import build_graduation_payload
    from yakiire.market.gates import evaluate_gates
    from yakiire.market.gates_render import render_gate_lines
    from yakiire.market.models import Tier

    built = ports.build_ports(None)
    moment = instant or built.clock().replace(microsecond=0)
    cfg = common.load(root)
    record = inputs.find_record(root, cfg, built, plugin)
    evidence = inputs.anchored(record, signals_file, now=moment)
    result = evaluate_gates(Tier.CORE, evidence, cfg, now=moment, budget=None)

    if as_json:
        common.echo_json(json.dumps(_plain(result)))
    else:
        payload = build_graduation_payload(
            result,
            evidence,
            config_sha256=config_sha256(cfg),
            evaluated_at=moment.strftime(STAMP_FORMAT),
        )
        digest = render_evidence_file(payload).sha256
        common.echo(render_gate_lines(result, evidence_sha256=digest))
    raise typer.Exit(0 if result.passed else 1)


def register(app: typer.Typer) -> None:
    """Add `gates` to the `market` group."""
    app.command("gates")(gates)

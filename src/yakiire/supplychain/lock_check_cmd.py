"""`lock check PATH`: what would the install gate do with this folder (wave 2, S12-C, unit U6).

The command scans the folder, builds the candidate, and prints the answer of the gate:

    exit 0   allow
    exit 1   deny
    exit 3   ask: nobody answered, so there is no approval (stderr `reason: security_refusal`)
    exit 2   a usage error or any typed refusal (a bad option text, a PATH that is not a folder, an
             unsafe home, a corrupt policy, a store that cannot be read)

Standard output holds the decision in both modes. `--json` prints `GateDecision.to_dict()` as ONE
compact ASCII line with its five keys (`decision`, `reason`, `required`, `observed`,
`scanned_hash`); the library shape is a superset of the four keys of the spec example and is the
golden. The text form is `decision:` and `reason:` lines, the `required:` and `observed:` blocks and
`scanned_hash:`, every value made printable. `--as NAME` is checked like any text option and echoed,
redacted, as `as: NAME` in the text form only (a PROPOSAL: a check records nobody).

The command only reads. The home is opened with `read_home` (a missing home is an empty store and is
not created), the ledger and the store are opened read-only, no ledger row, lock file, folder or
event is written, and no approval is asked for. A ledger that does not verify is not an error here:
the gate turns an ask into a deny `ledger_tampered` (exit 1), and a store that cannot be read at all
is `StoreError` (exit 2). The command never reads a configuration file, so no project can switch the
gate off (R-INERT).

Standard library, `lock_errors`, `lock_read`, `render` and `lock_gate` at the top level; the engine
and `typer` are imported inside the functions (contract section 10).
"""

from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

from yakiire.supplychain.lock_read import CommandResult
from yakiire.supplychain.render import compact_json, safe

if TYPE_CHECKING:
    import typer

    from yakiire.supplychain.gate import GateDecision
    from yakiire.supplychain.lock_context import LockDeps

__all__ = [
    "EXIT_ALLOW",
    "EXIT_ASK",
    "EXIT_DENY",
    "REFUSAL_LINE",
    "decision_json",
    "decision_text",
    "register",
    "run_check",
]

EXIT_ALLOW: Final = 0
EXIT_DENY: Final = 1
EXIT_ASK: Final = 3
REFUSAL_LINE: Final = "reason: security_refusal"
_ABSENT: Final = "-"


def run_check(
    deps: "LockDeps",
    *,
    path: Path,
    tier: str,
    origin: str,
    version: str | None,
    as_name: str | None,
    home_opt: Path | None,
    as_json: bool,
) -> CommandResult:
    """Check `path` at `tier`: validate the texts, open the home to read, scan, decide, report."""
    from yakiire.supplychain.lock_context import load_effective_policy, read_home, resolve_home
    from yakiire.supplychain.lock_gate import (
        decide,
        scan_candidate,
        valid_origin,
        valid_text,
        valid_tier,
    )

    chosen_tier = valid_tier(tier)
    chosen_origin = valid_origin(origin)
    chosen_version = None if version is None else valid_text("--version", version)
    chosen_actor = None if as_name is None else valid_text("--as", as_name)
    checked = read_home(resolve_home(home_opt, deps), deps)
    policy, warnings = load_effective_policy(checked, deps.cwd, euid=deps.euid)
    scan, candidate = scan_candidate(
        path, tier=chosen_tier, origin=chosen_origin, version=chosen_version, deps=deps
    )
    decision = decide(candidate, scan, home=checked, deps=deps, write_ledger=False, policy=policy)
    notes = tuple(f"note: {safe(each)}" for each in warnings)
    out = decision_json(decision) if as_json else decision_text(decision, chosen_actor)
    if decision.decision == "allow":
        return CommandResult(EXIT_ALLOW, out, notes)
    if decision.decision == "deny":
        return CommandResult(EXIT_DENY, out, notes)
    return CommandResult(EXIT_ASK, out, (*notes, REFUSAL_LINE))


def decision_json(decision: "GateDecision") -> str:
    """The decision as the library builds it, on ONE compact ASCII line (the golden)."""
    return compact_json(decision.to_dict())


def decision_text(decision: "GateDecision", actor: str | None = None) -> str:
    """The decision as lines of text, each value made printable once."""
    from yakiire.core.redact import redact_text

    lines = [
        f"decision: {safe(decision.decision)}",
        f"reason: {safe(decision.reason)}",
        "required:",
    ]
    lines.extend(f"  {safe(str(key))}: {_shown(value)}" for key, value in decision.required.items())
    lines.append("observed:")
    lines.extend(f"  {safe(str(key))}: {_shown(value)}" for key, value in decision.observed.items())
    scanned = _ABSENT if decision.scanned_hash is None else safe(decision.scanned_hash)
    lines.append(f"scanned_hash: {scanned}")
    if actor is not None:
        lines.append(f"as: {safe(redact_text(actor))}")
    return "\n".join(lines) + "\n"


def _shown(value: object) -> str:
    if value is None:
        return _ABSENT
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, tuple | list):
        return ",".join(_shown(each) for each in value) or _ABSENT
    return safe(str(value))


def register(app: "typer.Typer", deps: "LockDeps | None") -> None:
    """Add `check` to the `lock` app."""
    import typer

    from yakiire.supplychain import lock_gate, lock_help, lock_read
    from yakiire.supplychain.cli_lock import emit, resolve_deps

    @app.command("check", help=lock_help.CHECK_HELP, short_help=lock_help.CHECK_SUMMARY)
    def check_command(
        path: Annotated[Path, typer.Argument(help=lock_help.ARG_CHECK_PATH)],
        tier: Annotated[
            str, typer.Option("--tier", help=lock_help.OPT_TIER)
        ] = lock_gate.DEFAULT_TIER,
        origin: Annotated[
            str, typer.Option("--origin", help=lock_help.OPT_ORIGIN)
        ] = lock_gate.DEFAULT_ORIGIN,
        version: Annotated[
            str | None, typer.Option("--version", help=lock_help.OPT_VERSION)
        ] = None,
        as_name: Annotated[str | None, typer.Option("--as", help=lock_help.OPT_AS_CHECK)] = None,
        home: Annotated[Path | None, typer.Option("--home", help=lock_help.OPT_HOME)] = None,
        as_json: Annotated[bool, typer.Option("--json", help=lock_help.OPT_JSON)] = False,
    ) -> None:
        emit(
            lock_read.run(
                lambda: run_check(
                    resolve_deps(deps),
                    path=path,
                    tier=tier,
                    origin=origin,
                    version=version,
                    as_name=as_name,
                    home_opt=home,
                    as_json=as_json,
                ),
                as_json=as_json,
            )
        )

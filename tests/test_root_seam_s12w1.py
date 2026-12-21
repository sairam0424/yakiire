"""The root command puts the scan extension in `ctx.obj`, for `scan` only (step 10, unit G3c).

`yakiire.cli._root` runs before any sub-command. When the sub-command is `scan` it calls
`yakiire.supplychain.bridge.context_for` (imported inside the function) and stores the answer in
`ctx.obj`; the child contexts copy it, so `scan skill` and `scan plugin` find the extension there.
Every other command, `--version`, `--help` and a shell-completion run (`resilient_parsing`) leave
`ctx.obj` alone and import nothing of the supply-chain package. Pinned here, through the real root
application: an extension injected with `obj={EXTENSION_KEY: fake}` is the one the scan uses (the
root callback keeps it); with no `obj` the real bridge is installed, so an option that needs the
extension is answered by it and not by `extension_unavailable`; with every option off the
extension is never entered. In fresh interpreters (`python -I`): `import yakiire.cli` and the
other commands load no `yakiire.supplychain` module, and `scan` loads the bridge and nothing else
of the package.
"""

import json
import os
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest
import typer
from typer.testing import CliRunner

import yakiire
from tests.contracts.test_docs_support import help_text, squash
from tests.security.cli_helpers import F01_DIR, F02_DIR
from tests.support.paths import FIXTURES
from yakiire.cli import _root, app
from yakiire.security.extension import EXTENSION_KEY, Finished, Kind, Prepared, ScanExtras
from yakiire.security.models import ScanResult
from yakiire.supplychain.bridge import LazyScanExtension

RUNNER: Final = CliRunner()
PLUGIN: Final = FIXTURES / "plugins" / "minimal"
SEAM_MODULES: Final = frozenset({"yakiire.supplychain", "yakiire.supplychain.bridge"})
CHILD_TIMEOUT_S: Final = 120
PROBE: Final = (
    "import contextlib, json, sys\n"
    "import yakiire.cli\n"
    "args = {args!r}\n"
    "if args is not None:\n"
    "    with contextlib.suppress(SystemExit):\n"
    "        yakiire.cli.app(args, prog_name='yakiire')\n"
    "print(json.dumps(sorted(\n"
    "    name for name in sys.modules\n"
    "    if name == 'yakiire.supplychain' or name.startswith('yakiire.supplychain.')\n"
    ")))\n"
)


@dataclass(frozen=True)
class FinishCall:
    extras: ScanExtras
    rendered: str
    exit_code: int
    target_kind: Kind


class Recorder:
    """A stand-in extension: it records what the command line hands it and changes nothing."""

    def __init__(self) -> None:
        self.prepare_calls: list[ScanExtras] = []
        self.finish_calls: list[FinishCall] = []

    def prepare(self, extras: ScanExtras, *, ruleset_version: str) -> Prepared:
        self.prepare_calls.append(extras)
        return Prepared(extras.tier, None, None, None, (), 0)

    def finish(
        self,
        extras: ScanExtras,
        prepared: Prepared,
        results: Sequence[ScanResult],
        *,
        folders: Sequence[Path],
        rendered: str,
        exit_code: int,
        target_kind: Kind,
    ) -> Finished:
        self.finish_calls.append(FinishCall(extras, rendered, exit_code, target_kind))
        return Finished((), exit_code)


class Forbidden:
    """An extension that must never be entered."""

    def prepare(self, extras: ScanExtras, *, ruleset_version: str) -> Prepared:
        raise AssertionError("prepare was called")

    def finish(
        self,
        extras: ScanExtras,
        prepared: Prepared,
        results: Sequence[ScanResult],
        *,
        folders: Sequence[Path],
        rendered: str,
        exit_code: int,
        target_kind: Kind,
    ) -> Finished:
        raise AssertionError("finish was called")


def context_of(
    subcommand: str | None, *, obj: object = None, resilient: bool = False
) -> typer.Context:
    """A real context of the root command, as Click makes it just before the callback runs."""
    ctx = typer.Context(typer.main.get_command(app), obj=obj, resilient_parsing=resilient)
    ctx.invoked_subcommand = subcommand
    return ctx


def supplychain_modules(args: list[str] | None, tmp_path: Path) -> frozenset[str]:
    """The `yakiire.supplychain` modules a fresh interpreter holds after `yakiire ARGS`."""
    done = subprocess.run(
        [sys.executable, "-I", "-c", PROBE.format(args=args)],
        cwd=tmp_path,
        env={
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(tmp_path),
            "YAKIIRE_HOME": str(tmp_path / "state"),
        },
        capture_output=True,
        text=True,
        timeout=CHILD_TIMEOUT_S,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return frozenset(json.loads(done.stdout.splitlines()[-1]))


# --- the callback itself -----------------------------------------------------------------------


def test_for_scan_the_root_callback_stores_the_lazy_extension_in_ctx_obj() -> None:
    ctx = context_of("scan")
    _root(ctx, False)
    assert isinstance(ctx.obj, dict)
    assert list(ctx.obj) == [EXTENSION_KEY]
    assert isinstance(ctx.obj[EXTENSION_KEY], LazyScanExtension)


@pytest.mark.parametrize("subcommand", [None, "top", "unused", "lint", "telemetry", "doctor"])
def test_for_every_other_command_ctx_obj_is_left_alone(subcommand: str | None) -> None:
    ctx = context_of(subcommand)
    _root(ctx, False)
    assert ctx.obj is None


def test_a_shell_completion_run_does_not_set_ctx_obj() -> None:
    ctx = context_of("scan", resilient=True)
    _root(ctx, False)
    assert ctx.obj is None


def test_an_extension_already_in_ctx_obj_is_kept_and_the_other_entries_too() -> None:
    held = Recorder()
    original: dict[str, object] = {"keep": 1, EXTENSION_KEY: held}
    ctx = context_of("scan", obj=original)
    _root(ctx, False)
    assert isinstance(ctx.obj, dict)
    assert ctx.obj[EXTENSION_KEY] is held
    assert ctx.obj["keep"] == 1
    assert original == {"keep": 1, EXTENSION_KEY: held}


def test_an_obj_that_is_not_a_mapping_is_replaced_by_the_extension_alone() -> None:
    ctx = context_of("scan", obj="not a mapping")
    _root(ctx, False)
    assert isinstance(ctx.obj, dict)
    assert list(ctx.obj) == [EXTENSION_KEY]


# --- through the real root application ---------------------------------------------------------


@pytest.mark.parametrize(("kind", "folder"), [("skill", F02_DIR), ("plugin", PLUGIN)])
def test_an_injected_extension_is_the_one_scan_uses_through_the_root_app(
    kind: str, folder: Path, tmp_path: Path
) -> None:
    plain = RUNNER.invoke(app, ["scan", kind, str(folder)])
    held = Recorder()
    target = tmp_path / "report.txt"
    result = RUNNER.invoke(
        app, ["scan", kind, str(folder), "--output", str(target)], obj={EXTENSION_KEY: held}
    )
    assert [extras.output for extras in held.prepare_calls] == [target]
    assert len(held.finish_calls) == 1
    call = held.finish_calls[0]
    assert call.target_kind == kind
    assert call.rendered == plain.stdout
    assert result.stdout == ""
    assert result.exit_code == plain.exit_code == call.exit_code


@pytest.mark.parametrize(("kind", "folder"), [("skill", F01_DIR), ("plugin", PLUGIN)])
def test_with_every_option_off_the_extension_is_never_entered(kind: str, folder: Path) -> None:
    bare = RUNNER.invoke(app, ["scan", kind, str(folder)])
    held = RUNNER.invoke(app, ["scan", kind, str(folder)], obj={EXTENSION_KEY: Forbidden()})
    assert held.exit_code == bare.exit_code
    assert held.stdout == bare.stdout
    assert held.stderr == bare.stderr


def test_with_no_obj_the_real_extension_answers_and_not_extension_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("YAKIIRE_HOME", raising=False)
    not_a_folder = tmp_path / "state"
    not_a_folder.write_text("a file, not a state folder", encoding="utf-8")
    result = RUNNER.invoke(
        app, ["scan", "skill", str(F01_DIR), "--record", "--home", str(not_a_folder)]
    )
    assert result.exit_code == 2
    assert "extension_unavailable" not in result.stderr
    assert "home_not_directory" in result.stderr
    assert result.stdout == ""
    assert not_a_folder.read_text(encoding="utf-8") == "a file, not a state folder"
    assert [path.name for path in tmp_path.iterdir()] == ["state"]


def test_version_prints_and_exits_before_the_seam() -> None:
    result = RUNNER.invoke(app, ["--version"], obj={EXTENSION_KEY: Forbidden()})
    assert result.exit_code == 0
    assert result.stdout == f"yakiire {yakiire.__version__}\n"


def test_the_root_help_does_not_claim_that_nothing_ever_leaves_the_machine() -> None:
    sentence = (
        "nothing leaves the machine unless you pass --skillspector to scan skill or scan plugin, "
        "which may send hashes to OSV."
    )
    assert squash(sentence) in help_text()


# --- the import cost, in fresh interpreters ----------------------------------------------------

NO_SEAM: Final = {
    "import": None,
    "version": ["--version"],
    "version-before-scan": ["--version", "scan", "hash", "."],
    "root-help": ["--help"],
    "top-help": ["top", "--help"],
    "unused-help": ["unused", "--help"],
    "lint-help": ["lint", "--help"],
    "telemetry-help": ["telemetry", "--help"],
    "doctor-help": ["doctor", "--help"],
}


@pytest.mark.parametrize("args", NO_SEAM.values(), ids=NO_SEAM.keys())
def test_no_command_but_scan_loads_any_supplychain_module(
    args: list[str] | None, tmp_path: Path
) -> None:
    assert supplychain_modules(args, tmp_path) == frozenset()


SCAN_ARGS: Final = {
    "scan-hash-help": ["scan", "hash", "--help"],
    "scan-skill-help": ["scan", "skill", "--help"],
    "scan-plugin-help": ["scan", "plugin", "--help"],
    "scan-skill-plain": ["scan", "skill", str(F01_DIR)],
    "scan-plugin-plain": ["scan", "plugin", str(PLUGIN)],
}


@pytest.mark.parametrize("args", SCAN_ARGS.values(), ids=SCAN_ARGS.keys())
def test_scan_loads_the_bridge_and_nothing_else_of_the_package(
    args: list[str], tmp_path: Path
) -> None:
    assert supplychain_modules(args, tmp_path) == SEAM_MODULES

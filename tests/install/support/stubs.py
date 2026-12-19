"""Executable stand-ins for the agent binaries: a short `#!/bin/sh` wrapper around a Python file
(a long shebang breaks on Linux, the wave-A lesson). Never the real `claude` (OD-W2-14)."""

import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from tests.install.support.env import TempWorld

Behaviour = Literal["ok", "exit137", "selfkill"]
SHEBANG: Final = "#!/bin/sh"

_BODY: Final = """import json, os, signal, sys
VERSION = __VERSION__
BEHAVIOUR = __BEHAVIOUR__
LOG = __LOG__
if BEHAVIOUR == "exit137":
    sys.exit(137)
if BEHAVIOUR == "selfkill":
    os.kill(os.getpid(), signal.SIGKILL)
if LOG:
    with open(LOG, "a") as handle:
        handle.write(json.dumps({"argv": sys.argv[1:], "cwd": os.getcwd()}) + "\\n")
if sys.argv[1:] == ["--version"]:
    print(VERSION)
sys.exit(0)
"""


@dataclass(frozen=True, slots=True)
class StubSpec:
    name: str
    version_line: str
    behaviour: Behaviour = "ok"


DEFAULT_STUBS: Final = (
    StubSpec("claude", "2.1.332 (Claude Code)"),
    StubSpec("codex", "codex-cli 0.167.1"),
    StubSpec("opencode", "1.14.33"),
    StubSpec("cursor-agent", "2026.04.17-787b533"),
    StubSpec("gemini", "0.30.0"),
)


def install_stubs(
    world: TempWorld, specs: Sequence[StubSpec] = DEFAULT_STUBS, log: Path | None = None
) -> dict[str, Path]:
    """Write one wrapper per spec into the tmp bin; returns name -> wrapper path."""
    source_dir = world.root / "stub-src"
    source_dir.mkdir(exist_ok=True)
    wrappers: dict[str, Path] = {}
    for spec in specs:
        body = (
            _BODY.replace("__VERSION__", repr(spec.version_line))
            .replace("__BEHAVIOUR__", repr(spec.behaviour))
            .replace("__LOG__", repr(None if log is None else str(log)))
        )
        script = source_dir / f"{spec.name}.py"
        script.write_text(body)
        wrapper = world.bin_dir / spec.name
        wrapper.write_text(f'{SHEBANG}\nexec "{sys.executable}" -I "{script}" "$@"\n')
        os.chmod(wrapper, 0o755)
        wrappers[spec.name] = wrapper
    return wrappers

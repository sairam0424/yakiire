"""A made-up process for the wiring tests: a decoy "real" home with moved agent folders, and a
fake `claude` that writes down the environment it was started with."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from yakiire.install.roots import AGENT_DIR_DEFAULTS, Roots
from yakiire.wiring.ambient import Ambient

# The agent folders the decoy home's user moved.
MOVED: Mapping[str, str] = MappingProxyType(
    {"CLAUDE_CONFIG_DIR": "moved-claude", "CODEX_HOME": "moved-codex"}
)
# A variable no child has a use for.
UNPICKED = "EXAMPLE_SETTING"


@dataclass(frozen=True)
class World:
    base: Path
    real_home: Path
    temp_home: Path
    work: Path
    claude: Path
    record: Path
    cwd_record: Path
    ambient: Ambient

    def recorded(self) -> Mapping[str, str]:
        """The environment the last fake `claude` was started with."""
        lines = self.record.read_text(encoding="utf-8").splitlines()
        return dict(line.split("=", 1) for line in lines if "=" in line)

    def recorded_cwd(self) -> Path:
        """The working folder the last fake `claude` was started in."""
        return Path(self.cwd_record.read_text(encoding="utf-8").rstrip("\n"))


def _fake_claude(folder: Path, record: Path, cwd_record: Path) -> Path:
    folder.mkdir()
    program = folder / "claude"
    program.write_text(
        f'#!/bin/sh\n/usr/bin/env > "{record}"\n/bin/pwd -P > "{cwd_record}"\n'
        'echo "2.1.0 (Claude Code)"\n',
        encoding="utf-8",
    )
    program.chmod(0o755)
    return program


def build_world(
    base: Path,
    *,
    extra: Mapping[str, str] | None = None,
    is_terminal: bool = False,
    answers: tuple[str, ...] = (),
) -> World:
    """Folders under `base` and an `Ambient` that stands for the process of `real_home`."""
    base = base.resolve()
    real_home, temp_home, work = base / "real-home", base / "temp-home", base / "work"
    for folder in (real_home, temp_home, work, base / "tmp"):
        folder.mkdir()
    record = base / "claude-env.txt"
    cwd_record = base / "claude-cwd.txt"
    claude = _fake_claude(base / "bin", record, cwd_record)
    environ = {
        "HOME": str(real_home),
        "PATH": f"{claude.parent}:/usr/bin:/bin",
        "LANG": "C",
        "YAKIIRE_HOME": str(real_home / "state"),
        UNPICKED: "kept-to-this-process",
        **{name: str(real_home / below) for name, below in MOVED.items()},
        **(extra or {}),
    }
    roots = Roots(
        home=real_home,
        state_home=Path(environ["YAKIIRE_HOME"]),
        cwd=work,
        tmp=base / "tmp",
        agent_dirs=tuple(
            (name, Path(environ[name]) if name in environ else real_home / below)
            for name, below in AGENT_DIR_DEFAULTS.items()
        ),
    )
    replies = iter(answers)

    def read_line(prompt: str) -> str:
        reply = next(replies, None)
        if reply is None:
            raise EOFError
        return reply

    ambient = Ambient(
        environ=MappingProxyType(environ),
        roots=roots,
        is_terminal=is_terminal,
        read_line=read_line,
    )
    return World(base, real_home, temp_home, work, claude, record, cwd_record, ambient)

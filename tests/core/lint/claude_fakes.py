"""A stand-in `claude` program for the adapter tests.

`install_fake` writes a small shell script into a folder. It records every call it gets (the
words it was given, the folder it runs in, the configuration folder, what its standard input is,
the names of the variables it sees and the values of the ones the adapter may pass) in
`calls/<n>.txt` next to itself, then answers `--version` with `version` and anything else with
`validate`: two pieces of shell the test chooses. The canned JSON of the adapter tests lives in
`tests/fixtures/claude-validate`; `canned` puts a real plugin root where the fixture says
`@ROOT@`.

Nothing here starts a process but the fake itself, and the fake only reads and writes below its
own folder.
"""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tests.support.paths import FIXTURES

FIXTURE_FOLDER: Final = FIXTURES / "claude-validate"
ROOT_MARK: Final = "@ROOT@"
VERSION_OUTPUT: Final = "2.1.337 (Claude Code)"
ANSWER_FILE: Final = "answer.json"
CALLS_FOLDER: Final = "calls"
NAMED_VALUES: Final = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "CLAUDE_CONFIG_DIR")

_RECORDER: Final = """
here=${0%/*}
n=0
for item in "$here"/calls/*; do [ -e "$item" ] && n=$((n + 1)); done
entries=0
if [ -n "$CLAUDE_CONFIG_DIR" ]; then
  for item in "$CLAUDE_CONFIG_DIR"/* "$CLAUDE_CONFIG_DIR"/.[!.]* "$CLAUDE_CONFIG_DIR"/..?*; do
    if [ -e "$item" ] || [ -L "$item" ]; then entries=$((entries + 1)); fi
  done
fi
{
  for arg in "$@"; do printf 'arg=%s\\n' "$arg"; done
  printf 'pwd=%s\\n' "$(pwd -P)"
  printf 'config_entries=%s\\n' "$entries"
  if [ -p /dev/stdin ]; then echo stdin=fifo; else echo stdin=other; fi
  printf 'PATH=%s\\n' "$PATH"
  printf 'HOME=%s\\n' "$HOME"
  printf 'LANG=%s\\n' "$LANG"
  printf 'LC_ALL=%s\\n' "$LC_ALL"
  printf 'TMPDIR=%s\\n' "$TMPDIR"
  printf 'CLAUDE_CONFIG_DIR=%s\\n' "$CLAUDE_CONFIG_DIR"
  printf 'names='
  env | while IFS= read -r line; do printf '%s ' "${line%%=*}"; done
  echo
} > "$here/calls/$n.txt"
"""

PRINT_ANSWER: Final = f'cat "$here/{ANSWER_FILE}"\nexit 0'
PRINT_ANSWER_AND_FAIL: Final = f'cat "$here/{ANSWER_FILE}"\nexit 1'
PRINT_VERSION: Final = f"printf '%s\\n' '{VERSION_OUTPUT}'\nexit 0"


def canned(name: str, root: Path) -> str:
    """The fixture `name` with `root` where it says `@ROOT@`."""
    text = (FIXTURE_FOLDER / f"{name}.json").read_text(encoding="utf-8")
    return text.replace(ROOT_MARK, os.fspath(root))


def exits_with(status: int) -> str:
    """Shell that ends the call with `status` and prints nothing."""
    return f"exit {status}"


def install_fake(
    folder: Path,
    *,
    validate: str = PRINT_ANSWER,
    version: str = PRINT_VERSION,
    answer: str | bytes | None = None,
) -> Path:
    """Write the fake `claude` into `folder` and return its path.

    `validate` and `version` are shell, run for a call that is not `--version` and for one that
    is. `answer` (written as `answer.json` beside the script) is what `PRINT_ANSWER` prints.
    """
    folder.mkdir(parents=True, exist_ok=True)
    (folder / CALLS_FOLDER).mkdir(exist_ok=True)
    if answer is not None:
        data = answer.encode() if isinstance(answer, str) else answer
        (folder / ANSWER_FILE).write_bytes(data)
    script = (
        "#!/bin/sh\n"
        + _RECORDER
        + f'\nif [ "$1" = "--version" ]; then\n{version}\nfi\n{validate}\n'
    )
    path = folder / "claude"
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


@dataclass(frozen=True, slots=True)
class Call:
    """What the fake saw of one call."""

    args: tuple[str, ...]
    pwd: str
    config_entries: int
    stdin: str
    values: dict[str, str]
    names: frozenset[str]


def calls(fake: Path) -> tuple[Call, ...]:
    """The calls the fake got, in order."""
    folder = fake.parent / CALLS_FOLDER
    files = sorted(folder.glob("*.txt"), key=lambda item: int(item.stem))
    return tuple(_parse(item.read_text(encoding="utf-8")) for item in files)


def _parse(text: str) -> Call:
    args: list[str] = []
    values: dict[str, str] = {}
    fields: dict[str, str] = {}
    for line in text.split("\n"):
        key, _, value = line.partition("=")
        if key == "arg":
            args.append(value)
        elif key in NAMED_VALUES:
            values[key] = value
        elif key:
            fields[key] = value
    return Call(
        args=tuple(args),
        pwd=fields["pwd"],
        config_entries=int(fields["config_entries"]),
        stdin=fields["stdin"],
        values=values,
        names=frozenset(fields["names"].split()),
    )

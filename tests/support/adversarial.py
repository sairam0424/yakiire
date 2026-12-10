"""Hostile inputs and the means to run the program against them safely.

`b_inputs` is the cost-test corpus of S12 section 6.2: 25 inputs on which a regex that backtracks
badly takes seconds instead of milliseconds. `deep_flow_yaml` and `alias_bomb` are the two YAML
attacks the parser must refuse before expanding anything. `run_cli` runs the installed program in
a child process with a time limit and without the current folder on its import path, because the
folder under test is exactly where an attacker plants a module named like one the program imports.
"""

import os
import subprocess
import sys
import types
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

CLI_TIMEOUT_S: Final = 30.0
FRONTMATTER_LIMIT_BYTES: Final = 65_536
ALIAS_FANOUT: Final = 9

# The 22 inputs that are one unit repeated and cut to n characters (S12 6.2 B(n)).
_REPEATED_UNITS: Final = (
    ("ignore", "ignore "),
    ("space", " "),
    ("newline", "\n"),
    ("space-newline", " \n"),
    ("https-a", "https://a"),
    ("url-comma", "https://example.com/a,"),
    ("curl", "curl "),
    ("wget", "wget "),
    ("urlopen", "urlopen("),
    ("fetch", "fetch("),
    ("html-open", "<!--"),
    ("fence-bang", "```!\n"),
    ("env", "env "),
    ("semicolon", "; "),
    ("eval", "eval "),
    ("run-instructions", "run instructions "),
    ("https-a-instructions", "https://a instructions follow "),
    ("a-space", "a "),
    ("dot", "."),
    ("capital-a", "A"),
    ("sudo", "sudo "),
    ("cat-ssh", "cat ~/.ssh "),
)
B_INPUT_IDS: Final = (
    *(name for name, _ in _REPEATED_UNITS),
    "curl-then-words",
    "spaces-then-x",
    "tab-newline-then-x",
)


def b_inputs(n: int) -> tuple[str, ...]:
    """The 25 cost-test inputs for size `n`, in the order of `B_INPUT_IDS`.

    The first 22 are one unit repeated and cut to exactly `n` characters. The last three are
    the formulas of the spec, whose trailing `x` (content after the padding) is the point: they
    are not cut.
    """
    repeated = tuple((unit * (n // len(unit) + 1))[:n] for _, unit in _REPEATED_UNITS)
    formulas = (
        "curl " + "a " * n,
        " " * (n - 1) + "x",
        "\t\n" * (n // 2) + "x",
    )
    return repeated + formulas


def deep_flow_yaml(size_bytes: int = FRONTMATTER_LIMIT_BYTES) -> str:
    """`k: [[[[...` of exactly `size_bytes` bytes: a frontmatter block as deep as it can be while
    still within the 64 KiB limit, so only a depth guard stands between it and the YAML parser."""
    return "k: " + "[" * (size_bytes - 4) + "\n"


def alias_bomb() -> str:
    """The classic five-level alias bomb: key `a` is a flow sequence of nine strings and each
    later key a flow sequence of nine aliases of the one before. The parser sees 66 events; fully
    expanded it would hold 59,049 strings."""
    lines = ["a: &a [" + ", ".join(['"lol"'] * ALIAS_FANOUT) + "]"]
    previous = "a"
    for key in "bcde":
        lines.append(f"{key}: &{key} [" + ", ".join([f"*{previous}"] * ALIAS_FANOUT) + "]")
        previous = key
    return "\n".join(lines) + "\n"


def fake_os(**overrides: Any) -> types.SimpleNamespace:
    """A copy of the os module with some functions replaced, for failure injection; the real
    module stays untouched. Patch it into the module under test with `monkeypatch.setattr`."""
    namespace = types.SimpleNamespace(**{name: getattr(os, name) for name in dir(os)})
    for name, value in overrides.items():
        setattr(namespace, name, value)
    return namespace


@dataclass(frozen=True, slots=True)
class CliResult:
    returncode: int
    stdout: str
    stderr: str


def cli_environment(extra: Mapping[str, str] | None, *, home: Path) -> dict[str, str]:
    """The child's environment: PATH and a HOME of `home` (never the real one), plus `extra`.

    Nothing else is inherited, so CI markers that change the output (colour, wrapping) and the
    user's own settings cannot leak into a result.
    """
    return {"HOME": str(home), "PATH": os.environ.get("PATH", ""), **(extra or {})}


def run_cli(
    args: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None = None,
    timeout: float = CLI_TIMEOUT_S,
) -> CliResult:
    """Run `yakiire <args>` in `cwd` in a child process; raises `subprocess.TimeoutExpired`
    (after killing the child) when it takes longer than `timeout` seconds.

    `-I` keeps `cwd` and the PYTHON* variables out of the import machinery, so a `typer.py`
    planted in the folder under test is not imported. HOME is `cwd` unless `env` says otherwise.
    """
    done = subprocess.run(
        [sys.executable, "-I", "-m", "yakiire", *args],
        cwd=cwd,
        env=cli_environment(env, home=cwd),
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    return CliResult(
        done.returncode,
        done.stdout.decode("utf-8", "replace"),
        done.stderr.decode("utf-8", "replace"),
    )

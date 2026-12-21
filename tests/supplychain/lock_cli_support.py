"""Shared support of the lock and baseline command tests (wave 2, S12-C): constants and fakes.

Every unit of the wave imports what it needs from here, explicitly (no `conftest.py`). This module
imports no guard module of `tests/contracts` and none of the new source modules, so a source
module that is missing fails the test that needs it and nothing else.

Held here: the closed reason table (`REASONS`) and the exit codes (`EXIT`) of the frozen contract;
`FakeTerminal` (scripted tty flags and answers, every write and read recorded in order);
`RecordingSink` (an `EventSink` that keeps what it was given); `make_home` (a private home);
`loaded_after_import` (the cold-import probe); and `inert_rule_violations`, the R-INERT check of
contract section 11, written once.

R-INERT, over every file that matches `NEW_MODULE_GLOBS` in `src/yakiire/supplychain`:

    (i)   no import whose module path contains `settings`;
    (ii)  the token `approve_without_tty` is in no name, attribute, keyword, argument, definition
          or import name, and in no string constant of code (a docstring and a comment are not
          code); the one exception is a module-level `Final` string constant of `lock_help.py`,
          where the help text may say that the key is accepted and inert;
    (iii) no string constant that holds `config.yaml`, outside `lock_help.py`.
"""

import ast
import json
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Final

SRC_PACKAGE: Final = Path(__file__).resolve().parents[2] / "src" / "yakiire" / "supplychain"
NEW_MODULE_GLOBS: Final = (
    "terminal_gate.py",
    "render.py",
    "lock_*.py",
    "cli_lock.py",
    "cli_baseline.py",
)
HELP_MODULE: Final = "lock_help.py"
INERT_TOKEN: Final = "approve_without_tty"
CONFIG_TOKEN: Final = "config.yaml"
HEAVY_MODULES: Final = ("typer", "sqlite3", "ruamel")
PROBE_TIMEOUT_S: Final = 60

EXIT: Final = {"ok": 0, "negative": 1, "usage": 2, "refusal": 3}
# The closed table of reasons printed on exit 2 (contract section 2).
REASONS: Final = (
    "approval_requires_terminal",
    "approval_challenge_failed",
    "unsafe_home",
    "lock_corrupt",
    "lock_version_unsupported",
    "lock_busy",
    "lock_write_failed",
    "ledger_write_failed",
    "ledger_tampered",
    "store_error",
    "policy_invalid",
    "bad_text",
    "bad_usage",
    "unknown_key",
    "hash_mismatch",
    "resolver_unavailable",
    "rescan_unavailable",
    "diff_hex_unavailable",
    "plugin_unsupported",
    "source_path_unsupported",
    "feed_rejected",
)

Answer = str | None | Callable[[Sequence[str]], str | None]


class FakeTerminal:
    """A terminal with scripted tty flags and answers; `events` records writes and reads in order.

    An answer is a line without its newline (as `readline` would return it, the newline is added
    and the whole is cut at the limit), None for end of input, or a function of the text written
    so far, for a program that reads the prompt before it answers.
    """

    def __init__(
        self,
        *,
        stdin_tty: bool = True,
        stdout_tty: bool = True,
        answers: Sequence[Answer] = (),
    ) -> None:
        self._stdin_tty = stdin_tty
        self._stdout_tty = stdout_tty
        self._answers = list(answers)
        self.events: list[tuple[str, str | int]] = []

    @property
    def writes(self) -> list[str]:
        return [str(value) for kind, value in self.events if kind == "write"]

    @property
    def read_limits(self) -> list[int]:
        return [int(value) for kind, value in self.events if kind == "read"]

    def stdin_is_tty(self) -> bool:
        return self._stdin_tty

    def stdout_is_tty(self) -> bool:
        return self._stdout_tty

    def read_line(self, limit: int) -> str | None:
        self.events.append(("read", limit))
        if not self._answers:
            return None
        answer = self._answers.pop(0)
        if callable(answer):
            answer = answer(self.writes)
        return None if answer is None else f"{answer}\n"[:limit]

    def write(self, text: str) -> None:
        self.events.append(("write", text))


class RecordingSink:
    """An `EventSink` that keeps every `(name, payload)` it was given, in order."""

    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, object]]] = []

    def emit(self, name: str, payload: Mapping[str, object]) -> None:
        self.events.append((name, dict(payload)))


def make_home(tmp_path: Path, name: str = "home") -> Path:
    """A yakiire home that passes the home check: a real folder of this user with mode 0700."""
    home = tmp_path / name
    home.mkdir()
    home.chmod(0o700)
    return home


def challenge_from_writes(writes: Sequence[str]) -> str:
    """The challenge a person would read in the prompt that was written."""
    text = "".join(writes)
    marker = "Type "
    start = text.rindex(marker) + len(marker)
    return text[start:].split(" ", 1)[0]


def loaded_after_import(module: str, *, cwd: Path) -> frozenset[str]:
    """The names in `sys.modules` after `import <module>` in a fresh isolated interpreter."""
    code = f"import sys, json\nimport {module}\nprint(json.dumps(sorted(sys.modules)))\n"
    done = subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        cwd=cwd,
        timeout=PROBE_TIMEOUT_S,
        check=True,
    )
    return frozenset(json.loads(done.stdout))


def new_module_paths(folder: Path = SRC_PACKAGE) -> list[Path]:
    """The files of `folder` that match `NEW_MODULE_GLOBS`, sorted, each once."""
    found = {path for pattern in NEW_MODULE_GLOBS for path in folder.glob(pattern)}
    return sorted(found)


def inert_rule_violations(path: Path) -> list[str]:
    """The R-INERT violations of one source file, as `name:line: text` lines; empty when clean."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    is_help = path.name == HELP_MODULE
    skipped = _docstring_nodes(tree)
    allowed = _final_constant_nodes(tree) if is_help else set()
    found: list[str] = []
    for node in ast.walk(tree):
        for line, text in _import_problems(node):
            found.append(f"{path.name}:{line}: (i) import of {text}")
        for text in _identifiers(node):
            if INERT_TOKEN in text:
                found.append(f"{path.name}:{_line(node)}: (ii) name {text}")
        value = _code_string(node, skipped)
        if value is not None:
            if INERT_TOKEN in value and id(node) not in allowed:
                found.append(f"{path.name}:{_line(node)}: (ii) string holds {INERT_TOKEN}")
            if CONFIG_TOKEN in value and not is_help:
                found.append(f"{path.name}:{_line(node)}: (iii) string holds {CONFIG_TOKEN}")
    return sorted(found)


def _line(node: ast.AST) -> int:
    return int(getattr(node, "lineno", 0))


def _import_problems(node: ast.AST) -> list[tuple[int, str]]:
    if isinstance(node, ast.Import):
        paths = [alias.name for alias in node.names]
    elif isinstance(node, ast.ImportFrom):
        base = "." * node.level + (node.module or "")
        paths = [base, *(f"{base}.{alias.name}" for alias in node.names)]
    else:
        return []
    return [(_line(node), text) for text in paths if "settings" in text]


def _identifiers(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        return [node.attr]
    if isinstance(node, ast.keyword):
        return [node.arg or ""]
    if isinstance(node, ast.arg):
        return [node.arg]
    if isinstance(node, ast.alias):
        return [node.name, node.asname or ""]
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        return [node.name]
    if isinstance(node, ast.Global | ast.Nonlocal):
        return list(node.names)
    return []


def _code_string(node: ast.AST, skipped: set[int]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skipped:
        return node.value
    return None


def _docstring_nodes(tree: ast.Module) -> set[int]:
    skipped: set[int] = set()
    for owner in ast.walk(tree):
        if not isinstance(
            owner, ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
        ):
            continue
        first = owner.body[0] if owner.body else None
        if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
            skipped.add(id(first.value))
    return skipped


def _final_constant_nodes(tree: ast.Module) -> set[int]:
    """The string constants inside module-level `NAME: Final... = <value>` statements."""
    allowed: set[int] = set()
    for statement in tree.body:
        is_final = isinstance(statement, ast.AnnAssign) and _names_final(statement.annotation)
        if is_final and isinstance(statement, ast.AnnAssign) and statement.value is not None:
            allowed.update(id(inner) for inner in ast.walk(statement.value))
    return allowed


def _names_final(annotation: ast.expr) -> bool:
    target = annotation.value if isinstance(annotation, ast.Subscript) else annotation
    if isinstance(target, ast.Attribute):
        return target.attr == "Final"
    return isinstance(target, ast.Name) and target.id == "Final"

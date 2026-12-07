"""The Python rule of S12 5.2 step 7: dynamic execution found in the syntax tree.

`scan_python` reads one `.py` file with `ast.parse` and nothing else: the source is never compiled
to code, run or imported (the parse runs inside `warnings.catch_warnings`, because Python 3.12 and
later print a `SyntaxWarning` for an invalid escape such as `'\\d'`, and a scan must print
nothing a file made it say). The tree is walked once with `ast.walk`, which keeps its own queue,
so a file nested thousands of levels deep needs no recursion here.

SCAN-EXEC-002 (high, 0.8) is reported for a call of

- `eval`, `exec`, `compile` or `__import__` whose first argument is not a literal (`eval('1+1')`
  is no finding, `eval(user_text)` and `exec(f'...')` are). The first argument of `compile` may be
  the keyword `source`, that of `__import__` the keyword `name`;
- `os.system` or `os.popen`, whatever the argument;
- a function of `subprocess` with `shell=` set to a true constant.

Names are resolved through the imports of the file: `import os as o` then `o.system(x)`, and `from
os import system as run` then `run(x)`. Imports anywhere in the file count and a name bound more
than once stands for every module it was bound to, so a harmless rebinding in a function cannot
hide an earlier import. The note of a finding names the call (`eval`, `os.system`, ...).

SCAN-EXEC-003 (medium, 0.5) is reported for a string or bytes constant of 200 characters or more
that is not a statement of its own (a docstring is inert text and would give a finding for each
documented function; a payload a program uses is an assignment, an argument or a return value).

One byte order mark at the very start is left out of what is parsed, as Python leaves it out of the
bytes it reads (`ast.parse` of a string refuses it, which would have made such a file invisible
here); the mark still counts as the first column of the first line of the view. Findings are
anchored where the view has the text: the tree counts bytes in a line and a lone
carriage return as a line break, the view counts characters and breaks lines on the line feed
only, so each position is mapped through the offset of the character. Per line the rule keeps one
finding of each kind, at the first column (the one kept is chosen before any finding is made,
because a finding costs the length of its line). A file that gives no tree (a syntax error, a source
that is too deep or too big for the parser, a lone surrogate) gives no finding and the reason in
`PyScan.error`; so does a file over `max_ast_bytes`, which is not parsed (`ast.parse` cannot be
interrupted and its memory grows with the source). The scan then reads the file with the regex form
of the rule. A file that is not a `.py` file is not read either.

Known gaps, pinned in tests/security/test_pyast.py: `getattr(os, 'system')(x)`, `e = eval; e(x)`,
`builtins.eval(x)`, a star import, a `shell` argument that is not a constant, and
`subprocess.getoutput`. Standard library only.
"""

import ast
import warnings
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Final

from yakiire.security.models import MAX_FINDINGS, RawFinding, Severity
from yakiire.security.rules.code import LONG_LITERAL_CHARS
from yakiire.security.rules.view import FileView, ScanContext, excerpt_at, make_finding
from yakiire.security.text import LineIndex

ERROR_SYNTAX: Final = "syntax_error"
ERROR_VALUE: Final = "value_error"
ERROR_RECURSION: Final = "recursion"
ERROR_MEMORY: Final = "memory"
ERROR_TOO_LARGE: Final = "ast_too_large"
ERROR_NOT_PYTHON: Final = "not_python"

_PYTHON_SUFFIX: Final = ".py"
_ENCODING: Final = "utf-8"
_BYTE_ORDER_MARK: Final = "\ufeff"
_FIRST_ARGUMENT_KEYWORD: Final = {"compile": "source", "__import__": "name"}
_DYNAMIC_BUILTINS: Final = frozenset({"eval", "exec", "compile", "__import__"})
_ALWAYS_A_SHELL: Final = frozenset({"os.system", "os.popen"})
_SUBPROCESS_PREFIX: Final = "subprocess."
_SHELL_KEYWORD: Final = "shell"
_SHELL_NOTE: Final = "subprocess shell=True"
_EXEC_002: Final = "SCAN-EXEC-002"
_EXEC_003: Final = "SCAN-EXEC-003"

type Aliases = dict[str, set[str]]
type Candidate = tuple[str, ast.expr]  # (note, the call or constant the finding is made from)


@dataclass(frozen=True, slots=True)
class PyScan:
    """What reading a Python file gave: its findings, whether a tree was read, and if not why."""

    findings: tuple[RawFinding, ...]
    parsed: bool
    error: str | None


def scan_python(view: FileView, ctx: ScanContext) -> PyScan:
    """Read the `.py` file `view` with the syntax tree. Raises DeadlineExpired."""
    if not view.rel.casefold().endswith(_PYTHON_SUFFIX):
        return PyScan((), False, ERROR_NOT_PYTHON)
    if _is_too_large(view.text, ctx.opts.max_ast_bytes):
        return PyScan((), False, ERROR_TOO_LARGE)
    ctx.deadline.check()
    start = len(_BYTE_ORDER_MARK) if view.text.startswith(_BYTE_ORDER_MARK) else 0
    tree = _parse(view.text[start:])
    if isinstance(tree, str):
        return PyScan((), False, tree)
    ctx.deadline.check()
    return PyScan(_findings(view, tree, start), True, None)


def _is_too_large(text: str, cap: int) -> bool:
    """More than `cap` bytes once encoded; the length in characters is a lower bound."""
    return len(text) > cap or len(text.encode(_ENCODING, errors="surrogatepass")) > cap


def _parse(text: str) -> ast.Module | str:
    """The syntax tree of `text`, or the reason there is none."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return ast.parse(text)
        except SyntaxError:
            return ERROR_SYNTAX
        except ValueError:
            return ERROR_VALUE
        except RecursionError:
            return ERROR_RECURSION
        except MemoryError:
            return ERROR_MEMORY


class _Positions:
    """Maps a node of the tree to the (line, column) of the view, both from 1.

    The tree numbers lines at each line feed and each lone carriage return, and counts a column
    in the bytes of UTF-8; the view numbers lines at the line feed only and counts characters. The
    two agree on an offset into the text, so a node goes through its offset. The tree was made
    from the text after its first `start` characters (a byte order mark), which count as the
    first columns of the first line.
    """

    def __init__(self, text: str, start: int = 0) -> None:
        self._index = LineIndex(text)
        self._rows = text[start:].replace("\r", "\n").split("\n")
        starts = [start]
        for row in self._rows[:-1]:
            starts.append(starts[-1] + len(row) + 1)
        self._starts = starts

    def locate(self, node: ast.expr) -> tuple[int, int]:
        row = self._rows[node.lineno - 1]
        before = row.encode(_ENCODING)[: node.col_offset].decode(_ENCODING, errors="ignore")
        return self._index.locate(self._starts[node.lineno - 1] + len(before))


# --- one walk, then the calls and the constants ---------------------------------------------------


def _findings(view: FileView, tree: ast.Module, start: int) -> tuple[RawFinding, ...]:
    """The findings of `tree`, which was made from the text of `view` after its first `start`
    characters."""
    aliases: Aliases = {}
    calls: list[ast.Call] = []
    constants: list[ast.Constant] = []
    statements: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            _bind_import(aliases, node)
        elif isinstance(node, ast.ImportFrom):
            _bind_import_from(aliases, node)
        elif isinstance(node, ast.Call):
            calls.append(node)
        elif isinstance(node, ast.Constant):
            constants.append(node)
        elif isinstance(node, ast.Expr):
            statements.add(id(node.value))
    positions = _Positions(view.text, start)
    found = [
        *_call_findings(view, positions, aliases, calls),
        *_literal_findings(view, positions, constants, statements),
    ]
    return _first_of_each_kind_per_line(found)


def _bind_import(aliases: Aliases, node: ast.Import) -> None:
    """`import a.b` binds `a`; `import a.b as c` binds `c` to `a.b`."""
    for alias in node.names:
        if alias.asname is None:
            root = alias.name.partition(".")[0]
            aliases.setdefault(root, set()).add(root)
        else:
            aliases.setdefault(alias.asname, set()).add(alias.name)


def _bind_import_from(aliases: Aliases, node: ast.ImportFrom) -> None:
    """`from a import b as c` binds `c` to `a.b`. A relative import binds nothing the walk can
    name; a star import binds the name `*`, which no call can use."""
    if node.module is None or node.level > 0:
        return
    for alias in node.names:
        aliases.setdefault(alias.asname or alias.name, set()).add(f"{node.module}.{alias.name}")


# --- the calls ------------------------------------------------------------------------------------


def _call_findings(
    view: FileView, positions: _Positions, aliases: Aliases, calls: list[ast.Call]
) -> list[RawFinding]:
    found: list[RawFinding] = []
    for note, call in _earliest_per_row(_risky_calls(aliases, calls)):
        line, col = positions.locate(call)
        found.append(_finding(view, _EXEC_002, Severity.HIGH, 0.8, line, col, note))
    return found


def _risky_calls(aliases: Aliases, calls: list[ast.Call]) -> Iterator[Candidate]:
    """Each call that makes a finding, with its note."""
    for call in calls:
        note = _risky_note(call, _qualified_names(call.func, aliases))
        if note is not None:
            yield note, call


def _earliest_per_row(candidates: Iterable[Candidate]) -> list[Candidate]:
    """For each (row of the tree, note) the candidate that starts first in its row.

    Only one finding of each kind is kept per line, and a finding costs the length of its line
    (the digest hashes the line, the column is found by encoding the row), so the ones that would
    be dropped are never made: a line of thousands of calls would otherwise cost the square of
    its length. A line of the view may hold several rows of the tree (a lone carriage return), so
    `_first_of_each_kind_per_line` still picks among the ones kept here.
    """
    first: dict[tuple[int, str], Candidate] = {}
    for note, node in candidates:
        key = (node.lineno, note)
        held = first.get(key)
        if held is None or node.col_offset < held[1].col_offset:
            first[key] = (note, node)
    return list(first.values())


def _qualified_names(func: ast.expr, aliases: Aliases) -> tuple[str, ...]:
    """The dotted names `func` may stand for: its imports followed by its attributes, or the
    bare name when nothing was imported under it. Empty when it does not start at a name."""
    attributes: list[str] = []
    node = func
    while isinstance(node, ast.Attribute):
        attributes.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ()
    suffix = "".join(f".{attribute}" for attribute in reversed(attributes))
    return tuple(f"{root}{suffix}" for root in sorted(aliases.get(node.id, {node.id})))


def _risky_note(call: ast.Call, names: tuple[str, ...]) -> str | None:
    """The note of the finding `call` makes, or None. The first of `names` that is risky wins."""
    for name in names:
        if name in _DYNAMIC_BUILTINS:
            if _first_argument_is_not_a_literal(call, name):
                return name
        elif name in _ALWAYS_A_SHELL:
            return name
        elif name.startswith(_SUBPROCESS_PREFIX) and _shell_is_true(call):
            return _SHELL_NOTE
    return None


def _first_argument_is_not_a_literal(call: ast.Call, builtin: str) -> bool:
    """`call` has a first argument (the keyword the builtin allows for it counts) and it is not a
    constant. `**options` has no name and is no first argument."""
    if call.args:
        first: ast.expr | None = call.args[0]
    else:
        keyword = _FIRST_ARGUMENT_KEYWORD.get(builtin, "")
        first = next((each.value for each in call.keywords if each.arg == keyword), None)
    return first is not None and not isinstance(first, ast.Constant)


def _shell_is_true(call: ast.Call) -> bool:
    return any(
        each.arg == _SHELL_KEYWORD
        and isinstance(each.value, ast.Constant)
        and bool(each.value.value)
        for each in call.keywords
    )


# --- the long constants ---------------------------------------------------------------------------


def _literal_findings(
    view: FileView,
    positions: _Positions,
    constants: list[ast.Constant],
    statements: set[int],
) -> list[RawFinding]:
    found: list[RawFinding] = []
    for _, constant in _earliest_per_row(_long_literals(constants, statements)):
        line, col = positions.locate(constant)
        found.append(_finding(view, _EXEC_003, Severity.MEDIUM, 0.5, line, col, ""))
    return found


def _long_literals(constants: list[ast.Constant], statements: set[int]) -> Iterator[Candidate]:
    """Each long string or bytes constant that is not a statement of its own, with no note."""
    for constant in constants:
        value = constant.value
        if id(constant) in statements:
            continue
        if isinstance(value, str | bytes) and len(value) >= LONG_LITERAL_CHARS:
            yield "", constant


# --- findings -------------------------------------------------------------------------------------


def _finding(
    view: FileView,
    rule_id: str,
    severity: Severity,
    confidence: float,
    line: int,
    col: int,
    note: str,
) -> RawFinding:
    text = view.lines[line - 1]
    return make_finding(
        view,
        rule_id,
        severity,
        confidence,
        line=line,
        col=col,
        digest_of=text,
        excerpt=excerpt_at(text, col - 1),
        note=note,
    )


def _first_of_each_kind_per_line(found: list[RawFinding]) -> tuple[RawFinding, ...]:
    """In file order, one finding for each (rule, line, note), at its first column; at most
    `MAX_FINDINGS`."""
    seen: set[tuple[str, int, str]] = set()
    kept: list[RawFinding] = []
    for finding in sorted(found, key=lambda each: (each.line, each.col, each.rule_id)):
        key = (finding.rule_id, finding.line, finding.note)
        if key not in seen:
            seen.add(key)
            kept.append(finding)
    return tuple(kept[:MAX_FINDINGS])

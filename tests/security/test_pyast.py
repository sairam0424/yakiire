"""The Python rule of S12 5.2 step 7: dynamic execution found in the syntax tree, not by running it.

`scan_python` parses a `.py` file with `ast.parse` and nothing else (it never compiles, executes or
imports what it reads), walks the tree once and reports SCAN-EXEC-002 for `eval`, `exec`, `compile`
and `__import__` called with a first argument that is not a literal, for `os.system` and `os.popen`
always, and for `subprocess` calls with `shell=True`; and SCAN-EXEC-003 (medium) for a string or
bytes constant of 200 characters or more that is not a docstring. A file that does not parse gives
no tree and no finding, only the reason, and the scan then reads it with the regex form instead.

The names the walk does not see are pinned as `test_known_gap_*`: they are the ruleset's, and a
change to one is a ruleset change.
"""

import ast
import subprocess
import sys
import warnings
from pathlib import Path
from typing import Final

import pytest

from tests.security.code_helpers import CODE_FILE, code_view, ctx_of, make_options
from tests.security.rule_helpers import StepClock, make_ctx
from tests.support.paths import SRC
from yakiire.security.models import MAX_FINDINGS, Severity
from yakiire.security.rules.pyast import (
    ERROR_MEMORY,
    ERROR_NOT_PYTHON,
    ERROR_RECURSION,
    ERROR_SYNTAX,
    ERROR_TOO_LARGE,
    ERROR_VALUE,
    PyScan,
    scan_python,
)
from yakiire.security.rules.view import excerpt_at, line_digest
from yakiire.security.text import DeadlineExpired

EXEC_002: Final = "SCAN-EXEC-002"
EXEC_003: Final = "SCAN-EXEC-003"
LITERAL_CHARS: Final = 200
SHELL: Final = "subprocess shell=True"

type Spot = tuple[int, int, str]


def scan(source: str, rel: str = CODE_FILE) -> PyScan:
    return scan_python(code_view(source, rel), make_ctx())


def spots(source: str, rule_id: str = EXEC_002) -> list[Spot]:
    """(line, column, note) of the findings of `rule_id` that `source` gives."""
    return [(f.line, f.col, f.note) for f in scan(source).findings if f.rule_id == rule_id]


# --- the prototype oracle --------------------------------------------------------------------


def test_the_prototype_oracle_gives_one_finding_at_the_eval_call() -> None:
    result = scan("import sys\neval(sys.argv[1])\nexec('print(1)')")
    assert result.parsed is True
    assert result.error is None
    assert [(f.rule_id, f.line, f.col, f.note) for f in result.findings] == [
        (EXEC_002, 2, 1, "eval")
    ]


def test_a_finding_is_high_with_confidence_08_and_carries_the_view() -> None:
    source = "import os\nif x:\n  os.system(cmd)\n"
    (found,) = scan(source).findings
    assert (found.rule_id, found.severity, found.confidence) == (EXEC_002, Severity.HIGH, 0.8)
    assert (found.file, found.surface, found.executable) == (CODE_FILE, "code", True)
    assert (found.line, found.col, found.note) == (3, 3, "os.system")
    line = "  os.system(cmd)"
    assert found.line_digest == line_digest(line)
    assert found.excerpt == excerpt_at(line, 2)


def test_a_view_that_is_not_executable_gives_findings_that_are_not_either() -> None:
    result = scan_python(code_view("eval(x)", executable=False), make_ctx())
    (found,) = result.findings
    assert found.executable is False


def test_a_clean_file_and_an_empty_one_are_parsed_and_give_nothing() -> None:
    for source in ("", "x = 1\nprint(x)\n", "# eval(x)\ntext = 'os.system(x)'\n"):
        result = scan(source)
        assert result == PyScan((), True, None)


def test_the_result_cannot_be_changed_and_carries_no_dictionary() -> None:
    result = scan("")
    attribute = "parsed"
    with pytest.raises(AttributeError):
        setattr(result, attribute, False)
    assert not hasattr(result, "__dict__")


# --- eval, exec, compile and __import__ -------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("eval(x)", [(1, 1, "eval")]),
        ("exec(f'x = {y}')", [(1, 1, "exec")]),
        ("exec('a' + 'b')", [(1, 1, "exec")]),
        ("exec(*args)", [(1, 1, "exec")]),
        ("eval(code, {}, {})", [(1, 1, "eval")]),
        ("compile(src, 'f', 'exec')", [(1, 1, "compile")]),
        ("__import__(name)", [(1, 1, "__import__")]),
        ("compile(source=src, filename='f', mode='exec')", [(1, 1, "compile")]),
        ("__import__(name=module)", [(1, 1, "__import__")]),
        ("eval(source=x)", []),
        ("compile(filename=f, source='1', mode='eval')", []),
        ("x = [eval(a), eval(b)]", [(1, 6, "eval")]),
        ("exec(a); eval(b)", [(1, 1, "exec"), (1, 10, "eval")]),
        (
            "def f(a=eval(x)):\n    return [exec(c) for c in cs]\n",
            [(1, 9, "eval"), (2, 13, "exec")],
        ),
        ("class K:\n    v = eval(x)\n", [(2, 9, "eval")]),
        ("f = lambda: eval(x)\n", [(1, 13, "eval")]),
        ("@decorate(eval(x))\ndef f(): pass\n", [(1, 11, "eval")]),
    ],
)
def test_a_call_with_a_first_argument_that_is_not_a_literal_is_a_finding(
    source: str, expected: list[Spot]
) -> None:
    assert spots(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "eval('1+1')",
        "exec('print(1)')",
        "eval(1)",
        "eval(b'1')",
        "eval(None)",
        "compile('1', 'f', 'eval')",
        "__import__('os')",
        "eval()",
        "exec()",
        "evaluate(x)",
        "obj.eval(x)",
        "self.os.system(x)",
        "get()(x)",
        "print(eval)",
        "x = eval",
    ],
)
def test_a_literal_first_argument_or_another_name_is_not_a_finding(source: str) -> None:
    assert spots(source) == []


# --- os.system and os.popen, with the names an import can give them ----------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import os\nos.system('ls')", [(2, 1, "os.system")]),
        ("import os\nos.system(cmd)", [(2, 1, "os.system")]),
        ("import os\nos.popen('ls')", [(2, 1, "os.popen")]),
        ("import os as o\no.system(x)", [(2, 1, "os.system")]),
        ("import os.path\nos.system(x)", [(2, 1, "os.system")]),
        ("import os, sys as s\nos.popen(x)", [(2, 1, "os.popen")]),
        ("from os import system\nsystem(x)", [(2, 1, "os.system")]),
        ("from os import system as run\nrun(x)", [(2, 1, "os.system")]),
        ("from os import popen as p\np('ls')", [(2, 1, "os.popen")]),
        ("from os import getcwd, system\nsystem('x')", [(2, 1, "os.system")]),
        ("os.system(x)", [(1, 1, "os.system")]),
        ("def f():\n    import os as o\n    o.system(x)\n", [(3, 5, "os.system")]),
    ],
)
def test_os_system_and_os_popen_are_findings_whatever_the_argument_and_the_alias(
    source: str, expected: list[Spot]
) -> None:
    assert spots(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "import os\nos.getcwd()",
        "import os.path as p\np.system(x)",
        "from os import path\npath.system(x)",
        "import os\nos.path.system(x)",
        "from os import getcwd as system\nsystem()",
        "from other import system\nsystem(x)",
        "from . import system\nsystem(x)",
        "from .os import system\nsystem(x)",
        "import json as os\nos.dumps(x)",
        "from foo import eval\neval(x)",
    ],
)
def test_a_name_that_is_not_the_os_function_is_not_a_finding(source: str) -> None:
    assert spots(source) == []


def test_a_name_bound_twice_is_read_as_every_module_it_may_stand_for() -> None:
    """The last import must not hide an earlier one: the walk meets a nested import after the
    top-level ones, so a harmless rebinding inside a function must not win."""
    source = "import os as x\ndef f():\n    from json import dumps as x\nx.system(c)\n"
    assert spots(source) == [(4, 1, "os.system")]


@pytest.mark.parametrize("module", ["os", "os.path"])
def test_an_import_that_binds_the_top_package_is_kept_beside_a_later_rebinding(
    module: str,
) -> None:
    """`import os.path` binds `os`; a name with no import at all reads as itself, so only a second
    binding shows whether the first was kept."""
    source = f"import {module}\nfrom json import dumps as os\nos.system(c)\n"
    assert spots(source) == [(3, 1, "os.system")]


# --- subprocess with shell=True ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import subprocess\nsubprocess.run(c, shell=True)", [(2, 1, SHELL)]),
        ("import subprocess\nsubprocess.Popen(c, shell=True)", [(2, 1, SHELL)]),
        ("import subprocess\nsubprocess.check_output(c, shell=True)", [(2, 1, SHELL)]),
        ("import subprocess\nsubprocess.call(c, stdout=1, shell=True)", [(2, 1, SHELL)]),
        ("import subprocess as sp\nsp.run(c, shell=True)", [(2, 1, SHELL)]),
        ("from subprocess import run\nrun(c, shell=True)", [(2, 1, SHELL)]),
        ("from subprocess import Popen as P\nP(c, shell=True)", [(2, 1, SHELL)]),
        ("import subprocess\nsubprocess.run(c, shell=1)", [(2, 1, SHELL)]),
        ("import subprocess\nsubprocess.run(c, shell='yes')", [(2, 1, SHELL)]),
    ],
)
def test_a_subprocess_call_with_a_true_shell_argument_is_a_finding(
    source: str, expected: list[Spot]
) -> None:
    assert spots(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "import subprocess\nsubprocess.run(c, shell=False)",
        "import subprocess\nsubprocess.run(c, shell=0)",
        "import subprocess\nsubprocess.run(c, shell=None)",
        "import subprocess\nsubprocess.run(c, shell='')",
        "import subprocess\nsubprocess.run(['ls', '-l'])",
        "import subprocess\nsubprocess.run(c, check=True)",
        "import subprocess\nsubprocess.run(c, noshell=True)",
        "from other import run\nrun(c, shell=True)",
        "run(c, shell=True)",
        "import subprocess\nsubprocess.PIPE",
    ],
)
def test_a_subprocess_call_without_a_true_shell_argument_is_not_a_finding(source: str) -> None:
    assert spots(source) == []


# --- what the walk does not see: the known gaps of the ruleset ----------------------------------


def test_known_gap_a_function_fetched_with_getattr_is_not_seen() -> None:
    assert spots("import os\ngetattr(os, 'system')('id')") == []


def test_known_gap_a_builtin_stored_under_another_name_is_not_seen() -> None:
    assert spots("e = eval\ne(x)") == []


def test_known_gap_a_builtin_reached_through_the_builtins_module_is_not_seen() -> None:
    assert spots("import builtins\nbuiltins.eval(x)") == []


def test_known_gap_a_star_import_gives_names_the_walk_cannot_resolve() -> None:
    assert spots("from os import *\nsystem(x)") == []


def test_known_gap_a_first_argument_inside_star_star_options_is_not_seen() -> None:
    """`**options` has no name, so it is no first argument; `eval` takes none by keyword anyway."""
    for call in ("eval(**options)", "compile(**options)", "__import__(**options)"):
        assert spots(call) == []


def test_known_gap_a_shell_argument_that_is_not_a_constant_is_not_seen() -> None:
    assert spots("import subprocess\nsubprocess.run(c, shell=flag)") == []
    assert spots("import subprocess\nsubprocess.run(c, **options)") == []


def test_known_gap_a_subprocess_function_that_always_uses_a_shell_is_not_seen() -> None:
    assert spots("import subprocess\nsubprocess.getoutput(cmd)") == []


# --- the 200-character literal ------------------------------------------------------------------


def _literal(length: int, prefix: str = "") -> str:
    return f'x = {prefix}"' + "A" * length + '"\n'


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (_literal(LITERAL_CHARS), [(1, 5, "")]),
        (_literal(LITERAL_CHARS - 1), []),
        (_literal(LITERAL_CHARS, "b"), [(1, 5, "")]),
        (_literal(LITERAL_CHARS - 1, "b"), []),
        ('x = "' + "é" * LITERAL_CHARS + '"\n', [(1, 5, "")]),
        ('x = "' + "é" * (LITERAL_CHARS - 1) + '"\n', []),
        ('x = "' + "A" * 100 + '" "' + "B" * 100 + '"\n', [(1, 5, "")]),
        ('x = "' + "A" * 100 + '" + "' + "B" * 100 + '"\n', []),
        ('f = f"{y}' + "A" * LITERAL_CHARS + '"\n', [(1, 10, "")]),
        ('print("' + "A" * LITERAL_CHARS + '")\n', [(1, 7, "")]),
        ('x = ("' + "A" * LITERAL_CHARS + '", "' + "B" * LITERAL_CHARS + '")\n', [(1, 6, "")]),
        ('v = 1\nx = """' + "A" * LITERAL_CHARS + '"""\n', [(2, 5, "")]),
        ('x = """\n' + "A" * LITERAL_CHARS + '\n"""\n', [(1, 5, "")]),
    ],
)
def test_a_literal_of_200_characters_or_more_is_a_medium_finding(
    source: str, expected: list[Spot]
) -> None:
    assert spots(source, EXEC_003) == expected


def test_a_literal_finding_is_medium_with_confidence_05() -> None:
    (found,) = scan(_literal(LITERAL_CHARS)).findings
    assert (found.rule_id, found.severity, found.confidence) == (EXEC_003, Severity.MEDIUM, 0.5)
    assert found.surface == "code" and found.executable is True


@pytest.mark.parametrize(
    "source",
    [
        '"""' + "A" * LITERAL_CHARS + '"""\nx = 1\n',
        'def f():\n    """' + "A" * LITERAL_CHARS + '"""\n    return 1\n',
        'class K:\n    """' + "A" * LITERAL_CHARS + '"""\n',
        'x = 1\n"' + "A" * LITERAL_CHARS + '"\ny = 2\n',
    ],
    ids=["module-docstring", "function-docstring", "class-docstring", "bare-string-statement"],
)
def test_a_string_that_is_a_statement_of_its_own_is_not_a_finding(source: str) -> None:
    assert spots(source, EXEC_003) == []


def test_a_string_that_stands_next_to_a_docstring_is_still_a_finding() -> None:
    source = 'def f():\n    """short"""\n    return "' + "A" * LITERAL_CHARS + '"\n'
    assert spots(source, EXEC_003) == [(3, 12, "")]


def test_a_call_and_a_literal_on_one_line_are_two_findings_of_two_rules() -> None:
    source = f'eval(x); y = "{"A" * LITERAL_CHARS}"\n'
    found = [(f.rule_id, f.line, f.col) for f in scan(source).findings]
    assert found == [(EXEC_002, 1, 1), (EXEC_003, 1, 14)]


# --- columns, lines and order -----------------------------------------------------------------


def test_the_column_counts_characters_not_the_bytes_of_the_syntax_tree() -> None:
    source = "s = 'é€'; eval(x)"
    assert spots(source) == [(1, source.index("eval") + 1, "eval")]


def test_the_column_counts_characters_inside_an_f_string_too() -> None:
    source = 'f"é€{eval(x)}"'
    assert spots(source) == [(1, source.index("eval") + 1, "eval")]


def test_the_excerpt_begins_a_fixed_distance_before_the_finding() -> None:
    """Twenty characters of the line before the match are shown, so a column that is off by one
    moves the whole excerpt."""
    call = "padding = 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; eval(code)"
    literal = "padding = 'yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy'; value = '" + "A" * LITERAL_CHARS + "'"
    (called,) = scan(call).findings
    (long_one,) = scan(literal).findings
    assert called.excerpt == excerpt_at(call, call.index("eval"))
    assert long_one.excerpt == excerpt_at(literal, literal.index("'A"))


def test_a_lone_carriage_return_before_a_later_line_moves_nothing() -> None:
    """Each lone carriage return is one character both for the tree and for the view, so the
    offset of a call after two of them is the one the view has."""
    source = "a = 1\rb = 2\rc = eval(z)"
    assert len(code_view(source).lines) == 1
    assert [(f.line, f.col) for f in scan(source).findings] == [(1, source.index("eval") + 1)]


def test_an_indented_call_is_found_at_its_first_character() -> None:
    assert spots("if x:\n    eval(y)\n") == [(2, 5, "eval")]


def test_crlf_line_ends_give_the_same_places_as_line_feeds() -> None:
    assert spots("a = 1\r\neval(y)\r\n") == [(2, 1, "eval")]


def test_a_lone_carriage_return_is_a_line_end_for_python_but_not_for_the_view() -> None:
    """The syntax tree counts it as a line break, the lines of a view do not: the finding is put
    where the view has the text, so every line number of a file means one thing."""
    source = "x = 1\reval(y)"
    view = code_view(source)
    assert len(view.lines) == 1
    (found,) = scan_python(view, make_ctx()).findings
    assert (found.line, found.col) == (1, source.index("eval") + 1)


def test_every_finding_lies_on_a_line_of_the_view() -> None:
    source = "a = 1\reval(b)\rexec(c)\r\nos.system(d)\n"
    view = code_view(source)
    result = scan_python(view, make_ctx())
    assert [f.note for f in result.findings] == ["eval", "exec", "os.system"]
    assert all(1 <= f.line <= len(view.lines) for f in result.findings)


def test_the_findings_come_in_the_order_of_the_file() -> None:
    source = "import os\nexec(a)\nf = lambda: eval(b)\nos.popen(c)\n"
    assert spots(source) == [(2, 1, "exec"), (3, 13, "eval"), (4, 1, "os.popen")]


def test_a_call_that_wraps_over_lines_is_found_where_it_starts() -> None:
    assert spots("x = (\n    eval(\n        y))\n") == [(2, 5, "eval")]


def test_the_file_is_found_by_its_name_in_any_letter_case() -> None:
    assert scan("eval(x)", "scripts/RUN.PY").parsed is True


def test_the_findings_are_cut_at_the_cap() -> None:
    result = scan("eval(x)\n" * (MAX_FINDINGS + 5))
    assert len(result.findings) == MAX_FINDINGS
    assert result.findings[-1].line == MAX_FINDINGS


# --- no tree: the reasons ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "error"),
    [
        ("def (", ERROR_SYNTAX),
        ("eval(x) +", ERROR_SYNTAX),
        ("a\x00b", ERROR_SYNTAX),
        ("(" * 100_000, ERROR_SYNTAX),
        ("x = '\ud800'", ERROR_VALUE),
        ("x = " + "-" * 100_000 + "1", ERROR_MEMORY),
        ("x = " + "1+" * 120_000 + "1", ERROR_RECURSION),
    ],
    ids=[
        "syntax",
        "unfinished",
        "nul",
        "nested-parens",
        "surrogate",
        "stack-overflow",
        "recursion",
    ],
)
def test_source_that_gives_no_tree_gives_no_findings_and_a_reason(source: str, error: str) -> None:
    assert scan(source) == PyScan((), False, error)


def test_the_reasons_are_distinct_words() -> None:
    reasons = {
        ERROR_SYNTAX,
        ERROR_VALUE,
        ERROR_RECURSION,
        ERROR_MEMORY,
        ERROR_TOO_LARGE,
        ERROR_NOT_PYTHON,
    }
    assert reasons == {
        "syntax_error",
        "value_error",
        "recursion",
        "memory",
        "ast_too_large",
        "not_python",
    }


def test_a_file_over_the_cap_is_not_parsed_and_one_at_the_cap_is() -> None:
    source = "eval(x)\n"
    size = len(source.encode("utf-8"))
    ctx_at = ctx_of(make_options(max_ast_bytes=size))
    ctx_over = ctx_of(make_options(max_ast_bytes=size - 1))
    assert scan_python(code_view(source), ctx_at).parsed is True
    assert scan_python(code_view(source), ctx_over) == PyScan((), False, ERROR_TOO_LARGE)


def test_the_cap_counts_bytes() -> None:
    source = "x = 'é'\n"  # 8 characters, 9 bytes
    assert len(source) == 8 and len(source.encode("utf-8")) == 9
    assert scan_python(code_view(source), ctx_of(make_options(max_ast_bytes=9))).parsed is True
    over = scan_python(code_view(source), ctx_of(make_options(max_ast_bytes=8)))
    assert over.error == ERROR_TOO_LARGE


def test_the_default_cap_is_256_kib() -> None:
    line = "x = 1\n"
    fits = line * (256 * 1024 // len(line))
    assert len(fits.encode("utf-8")) <= 256 * 1024
    assert scan(fits).parsed is True
    assert scan(fits + line * 2).error == ERROR_TOO_LARGE


@pytest.mark.parametrize(
    "rel",
    ["scripts/run.sh", "run.js", "notes.py.txt", "py", "scripts/run.pyw", "scripts/run.pyi"],
)
def test_a_file_that_is_not_a_python_file_is_not_read(rel: str) -> None:
    assert scan("eval(x)", rel) == PyScan((), False, ERROR_NOT_PYTHON)


# --- warnings, the clock, and never running anything -------------------------------------------


def test_an_invalid_escape_parses_and_no_warning_gets_out() -> None:
    source = "pattern = '\\d+'\neval(x)\n"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        result = scan(source)
    assert caught == []
    assert result.parsed is True
    assert [f.note for f in result.findings] == ["eval"]


def test_an_invalid_escape_does_not_become_an_error_when_warnings_are_errors() -> None:
    source = "pattern = '\\d+'\n"
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert scan(source).parsed is True


def test_an_invalid_escape_prints_nothing_on_standard_error() -> None:
    probe = (
        "from yakiire.security.models import ScanOptions\n"
        "from yakiire.security.rules.pyast import scan_python\n"
        "from yakiire.security.rules.view import FileView, ScanContext\n"
        "view = FileView.of('a.py', \"x = '\\\\d'\\n\", surface='code', executable=True)\n"
        "print(scan_python(view, ScanContext.start(ScanOptions())).parsed)\n"
    )
    for flag in ("default", "error"):
        result = subprocess.run(
            [sys.executable, "-W", flag, "-c", probe],
            capture_output=True,
            text=True,
            cwd=SRC,
            check=False,
        )
        assert result.stdout.strip() == "True", (flag, result.stderr)
        assert result.stderr == "", flag


def test_the_deadline_is_asked_before_the_file_is_parsed() -> None:
    ctx = make_ctx(clock=StepClock(1.0), budget_s=0.5)
    with pytest.raises(DeadlineExpired):
        scan_python(code_view("eval(x)"), ctx)


def test_the_deadline_is_asked_again_before_the_tree_is_walked() -> None:
    view = code_view("eval(x)")
    with pytest.raises(DeadlineExpired):
        scan_python(view, make_ctx(clock=StepClock(1.0), budget_s=1.5))
    assert scan_python(view, make_ctx(clock=StepClock(1.0), budget_s=2.5)).parsed is True


def test_a_deep_tree_is_walked_without_recursion() -> None:
    """3,000 nested additions parse, and a walk that recursed would pass the recursion limit."""
    source = "x = " + "1+" * 3000 + "1\neval(y)\n"
    result = scan(source)
    assert result.parsed is True
    assert [(f.line, f.note) for f in result.findings] == [(2, "eval")]


def test_nothing_in_the_source_is_run(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    source = (
        "import os\n"
        f"open({str(marker)!r}, 'w').write('x')\n"
        f"os.system('touch {marker}2')\n"
        f"@(lambda f: open({str(marker)!r} + '3', 'w'))\n"
        "def f(a=print('default')): pass\n"
        "class K(metaclass=type('M', (type,), {})): pass\n"
    )
    result = scan(source)
    assert result.parsed is True
    assert sorted(path.name for path in tmp_path.iterdir()) == []


def test_the_module_calls_no_function_that_compiles_or_runs_code() -> None:
    tree = ast.parse((SRC / "yakiire" / "security" / "rules" / "pyast.py").read_text("utf-8"))
    calls = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert calls.isdisjoint({"eval", "exec", "compile", "__import__"})
    attributes = {
        (node.func.value.id, node.func.attr)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
    }
    assert ("ast", "parse") in attributes
    assert not {name for name, _ in attributes} & {"importlib", "runpy", "subprocess", "os"}

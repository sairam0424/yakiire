"""How each kind of token of the second ledger is checked against the code.

A token in backticks says one of a few things, and each is put to the code that makes it true: an
option exists on the command that the sentence is about, with the values the command takes; a
command line resolves and its `--help` ends with status 0; a rule id is in the registry; a word is a
string that the code uses (a reason, a field of a report, a file name, a variable of the
environment);
a file or folder exists; an escape is what the printing helper shows; a word is in the help of its
command. Only an example text, or a name that belongs to another program, is a `literal` or an
`external` thing, and then with a reason, and never one that looks like an option, a rule id or a
command line (that would hide it from the checks above).
"""

import ast
import codecs
import importlib.util
import re
from collections.abc import Collection, Sequence
from functools import cache
from typing import Final

import typer.core

from tests.contracts.test_docs_ledger_support import MIN_REASON_CHARS, Group
from tests.contracts.test_docs_support import (
    RUNNER,
    TERMINAL_COLUMNS,
    command_at,
    help_text,
    option_names,
    registered_commands,
)
from tests.support.paths import REPO_ROOT
from yakiire.cli import app
from yakiire.core.lint.registry import list_rules
from yakiire.core.terminal import printable
from yakiire.security.catalog import CATALOG

SOURCE_ROOT: Final = REPO_ROOT / "src" / "yakiire"
ROOT_WORDS: Final = frozenset({"yakiire", "yk"})
HELP_FLAGS: Final = frozenset({"--help", "-h", "--version"})
PLACEHOLDER: Final = re.compile(r"\[?[A-Z][A-Z_]*\]?(?:\.\.\.)?|\.\.\.")
VALUE_PLACEHOLDER: Final = re.compile(r"[A-Z][A-Z_]*")
ELLIPSIS: Final = "..."
PLACEHOLDER_WORDS: Final = frozenset({"FILE", "TypeName", "hash"})
WORKFLOW_TEXT: Final = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
PATH_PLACEHOLDER: Final = re.compile(r"\$\w+|<[^>]+>|[A-Z]{4,}(?:\.\w+)?")
LOOKS_LIKE_OPTION: Final = re.compile(r"--?[A-Za-z][\w-]*(?: |$)")
LOOKS_LIKE_RULE: Final = re.compile(r"(?:SK|SCAN)-[A-Z]+-\d+")
LOOKS_LIKE_COMMAND: Final = re.compile(r"(?:yakiire|yk) ")


def opt(scope: str, *tokens: str) -> Group:
    """Options (`--tier`, `--no-record`) of the command `scope` (words, `lint check`)."""
    return Group("opt", scope, tokens)


def val(scope: str, *tokens: str, allowed: Collection[str] = ()) -> Group:
    """An option and its value (`--tier core`), or all its values (`--tier a|b|c`).

    `allowed` is for an option whose values the command checks itself and does not declare.
    """
    return Group("val", scope, tokens, frozenset(allowed))


def cmd(base: str, *tokens: str, args: Collection[str] = ()) -> Group:
    """Command lines; one that does not start with `yakiire` is relative to the words `base`."""
    return Group("cmd", base, tokens, frozenset(args))


def of(allowed: Collection[str], *tokens: str) -> Group:
    """Tokens that are each one of `allowed`, a collection that the test read from the code."""
    return Group("of", "", tokens, frozenset(allowed))


def code(*tokens: str) -> Group:
    """Strings that the code uses: a reason, a field of a report, a file name, a variable."""
    return Group("code", "", tokens)


def exists(*tokens: str) -> Group:
    """Paths that exist in the repository."""
    return Group("exists", "", tokens)


def escape(*tokens: str) -> Group:
    """Escapes (`\\x1b`) that the printing helper shows for the character they name."""
    return Group("escape", "", tokens)


def words(scope: str, *tokens: str) -> Group:
    """Words that the help of the command `scope` uses."""
    return Group("words", scope, tokens)


def external(reason: str, *tokens: str) -> Group:
    """Names that belong to another program (Claude Code, the shell, Python), with the reason."""
    return Group("external", "", tokens, note=reason)


def literal(reason: str, *tokens: str) -> Group:
    """Example text of the documents (a sample name, a snippet that is shown), with the reason."""
    return Group("literal", "", tokens, note=reason)


# --- the code that is looked at -----------------------------------------------------------------


@cache
def source_text() -> str:
    """Every string constant of the package (docstrings left out), one per line."""
    strings: list[str] = []
    for path in sorted(SOURCE_ROOT.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        skipped = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        }
        strings.extend(
            node.value if isinstance(node.value, str) else node.value.decode("latin-1")
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str | bytes)
            and id(node) not in skipped
        )
    return "\n".join(strings)


@cache
def rule_ids() -> frozenset[str]:
    return frozenset(spec.id for spec in list_rules()) | frozenset(spec.id for spec in CATALOG)


@cache
def rule_tags() -> frozenset[str]:
    return frozenset(tag for spec in list_rules() for tag in spec.tags)


@cache
def _help_of(path: tuple[str, ...]) -> str:
    return help_text(*path)


def _declared_values(path: Sequence[str], option: str) -> frozenset[str]:
    """The values that the help of the command shows for `option`: `--tier <domain|core|...>`."""
    shown = re.search(
        rf"(?<![\w-]){re.escape(option)}(?:\s+--no-[\w-]+)?\s+<(?:list\[)?([^<>\]]*)\]?>",
        _help_of(tuple(path)),
    )
    if shown is None or "|" not in shown.group(1):
        return frozenset()
    return frozenset(shown.group(1).split("|"))


def _takes_a_number(path: Sequence[str], option: str) -> bool:
    """Whether the help of the command shows the option with a number as its value (`<int ...>`)."""
    shown = re.search(rf"(?<![\w-]){re.escape(option)}\s+<int", _help_of(tuple(path)))
    return shown is not None


@cache
def _help_status(path: tuple[str, ...]) -> int:
    return RUNNER.invoke(app, [*path, "--help"], env={"COLUMNS": TERMINAL_COLUMNS}).exit_code


# --- the checks, one for each kind --------------------------------------------------------------


def _flag_status(path: tuple[str, ...], flag: str) -> int:
    return RUNNER.invoke(app, [*path, flag], env={"COLUMNS": TERMINAL_COLUMNS}).exit_code


def _is_option(path: Sequence[str], token: str) -> bool:
    if token in option_names(*path):
        return True
    return token in HELP_FLAGS and _flag_status(tuple(path), token) == 0


def _opt_problems(group: Group) -> list[str]:
    path = group.scope.split()
    return [
        f"{token}: not an option of {group.scope!r}"
        for token in group.tokens
        if not _is_option(path, token)
    ]


def _value_problems(
    token: str, value: str, values: frozenset[str], takes_a_number: bool
) -> str | None:
    if "|" in value:
        listed = frozenset(value.split("|"))
        if not values:
            return f"{token}: the option has no declared choices; pass allowed= from the code"
        return None if listed == values else f"{token}: the choices are {sorted(values)}"
    if values:
        return None if value in values else f"{token}: {value!r} is not one of {sorted(values)}"
    if VALUE_PLACEHOLDER.fullmatch(value) or (value.isdigit() and takes_a_number):
        return None
    return f"{token}: the option has no declared choices; pass allowed= from the code"


def _val_problems(group: Group) -> list[str]:
    path = group.scope.split()
    names = option_names(*path)
    problems: list[str] = []
    for token in group.tokens:
        option, _, value = token.partition(" ")
        if option not in names:
            problems.append(f"{token}: {option} is not an option of {group.scope!r}")
            continue
        values = _declared_values(path, option) or group.allowed
        problem = _value_problems(token, value, values, _takes_a_number(path, option))
        if problem is not None:
            problems.append(problem)
    return problems


def _walk_command(base: Sequence[str], rest: list[str]) -> list[str]:
    path = list(base)
    while rest:
        current = command_at(*path)
        if not (isinstance(current, typer.core.TyperGroup) and rest[0] in current.commands):
            break
        path.append(rest.pop(0))
    return path


def _word_problem(
    token: str, path: Sequence[str], word: str, allowed: frozenset[str]
) -> str | None:
    if word.startswith("-"):
        name = word.split("=")[0]
        known = _is_option(path, name)
        return (
            None if known else f"{token}: {name} is not an option of {' '.join(path) or 'yakiire'}"
        )
    where = " ".join(path) or "yakiire"
    if word == ELLIPSIS:
        return None
    if isinstance(command_at(*path), typer.core.TyperGroup):
        return f"{token}: {word!r} is not a command of {where}"
    if LOOKS_LIKE_RULE.fullmatch(word):
        return None if word in rule_ids() else f"{token}: {word} is not a rule id"
    if word in allowed or PLACEHOLDER.fullmatch(word):
        return None
    return f"{token}: {word!r} is not an argument that the command takes"


def _takes_a_value(path: Sequence[str], option: str) -> bool:
    """Whether the help of the command shows the option with a value (not a bare flag)."""
    shown = re.search(
        rf"(?<![\w-]){re.escape(option)}(?:\s+--no-[\w-]+)?\s+<([^>]*)>", _help_of(tuple(path))
    )
    return shown is not None and not shown.group(1).startswith("bool")


def _value_of_an_option(
    token: str, path: Sequence[str], option: str, value: str, allowed: frozenset[str]
) -> str | None:
    values = _declared_values(path, option) or allowed
    fine = all(
        each in values or PLACEHOLDER.fullmatch(each) or (each.isdigit() and not values)
        for each in value.split("|")
    )
    return None if fine else f"{token}: {value!r} is not a value of {option} ({sorted(values)})"


def _rest_problems(
    token: str, path: Sequence[str], rest: Sequence[str], allowed: frozenset[str]
) -> list[str]:
    problems: list[str] = []
    skip_next = False
    for position, word in enumerate(rest):
        if skip_next:
            skip_next = False
            continue
        problem = _word_problem(token, path, word, allowed)
        if problem is not None:
            problems.append(problem)
        elif word.startswith("-") and position + 1 < len(rest) and _takes_a_value(path, word):
            skip_next = True
            wrong = _value_of_an_option(token, path, word, rest[position + 1], allowed)
            if wrong is not None:
                problems.append(wrong)
    return problems


def _cmd_problems(group: Group) -> list[str]:
    problems: list[str] = []
    for token in group.tokens:
        given = token.split()
        absolute = bool(given) and given[0] in ROOT_WORDS
        rest = given[1:] if absolute else given
        path = _walk_command([] if absolute else group.scope.split(), rest)
        problems.extend(_rest_problems(token, path, rest, group.allowed))
        if _help_status(tuple(path)) != 0:
            problems.append(f"{token}: --help of {' '.join(path)!r} does not end with 0")
    return problems


def _pipe_problems(group: Group) -> list[str]:
    """A command line piped into shell filters: the line resolves and each filter is allowed."""
    problems: list[str] = []
    for token in group.tokens:
        line, *filters = token.split(" | ")
        problems.extend(_cmd_problems(Group("cmd", group.scope, (line,))))
        unknown = [each for each in filters if each.split()[0] not in group.allowed]
        problems.extend(
            f"{token}: {each!r} is not one of {sorted(group.allowed)}" for each in unknown
        )
        if not filters:
            problems.append(f"{token}: nothing is piped into a filter")
    return problems


def _of_problems(group: Group) -> list[str]:
    return [
        f"{token}: not one of {sorted(group.allowed)}"
        for token in group.tokens
        if token not in group.allowed
    ]


def _used_by_code(word: str) -> bool:
    return re.search(rf"(?<![\w-]){re.escape(word)}(?![\w-])", source_text()) is not None


def _code_problems(group: Group) -> list[str]:
    return [
        f"{token}: no string of the code holds it"
        for token in group.tokens
        if not _used_by_code(token.partition("=")[0])
    ]


def _component_used(part: str) -> bool:
    extension = f".{part.partition('.')[2]}"
    return _used_by_code(part) or (extension != "." and _used_by_code(extension))


def _path_problems(group: Group) -> list[str]:
    """Paths whose every component is a string of the code, or a placeholder (`~`, `$X`, `<x>`)."""
    problems: list[str] = []
    for token in group.tokens:
        parts = [part for part in token.split("/") if part and part != "~"]
        named = [part for part in parts if not PATH_PLACEHOLDER.fullmatch(part)]
        missing = [part for part in named if not _component_used(part)]
        problems.extend(f"{token}: {part!r} is not a string of the code" for part in missing)
    return problems


def _is_module(name: str) -> bool:
    try:
        return importlib.util.find_spec(f"yakiire.{name.removeprefix('yakiire.')}") is not None
    except ModuleNotFoundError:  # a parent of the dotted name is no module either
        return False


def _module_problems(group: Group) -> list[str]:
    return [
        f"{token}: no such module of the package" for token in group.tokens if not _is_module(token)
    ]


def _absent_problems(group: Group) -> list[str]:
    """Options and commands that the sentence says there are none of: they must not resolve."""
    problems: list[str] = []
    names = option_names(*group.scope.split()) if group.scope else frozenset()
    for token in group.tokens:
        if token.startswith("-"):
            exists_here = token in names
        elif " " in token or token in command_words():
            exists_here = not _cmd_problems(Group("cmd", group.scope, (token,)))
        else:
            exists_here = _used_by_code(token) or (REPO_ROOT / token).exists()
        if exists_here:
            problems.append(f"{token}: the sentence says there is none, but it exists")
    return problems


@cache
def command_words() -> frozenset[str]:
    """Every word that names a command or a group, at any depth."""
    found: set[str] = set()
    for words_of in registered_commands():
        found.update(words_of)
    return frozenset(found)


def _exists_problems(group: Group) -> list[str]:
    return [
        f"{token}: no such path in the repository"
        for token in group.tokens
        if not (REPO_ROOT / token).exists()
    ]


def _escape_problems(group: Group) -> list[str]:
    problems: list[str] = []
    for token in group.tokens:
        try:
            shown = printable(codecs.decode(token, "unicode_escape"))
        except UnicodeDecodeError:
            problems.append(f"{token}: not an escape of a character")
            continue
        if shown != token:
            problems.append(f"{token}: the printing helper shows {shown!r}")
    return problems


def _words_problems(group: Group) -> list[str]:
    known = frozenset(re.findall(r"[\w-]+", _help_of(tuple(group.scope.split()))))
    return [
        f"{token}: not a word of the help of {group.scope!r}"
        for token in group.tokens
        if token not in known
    ]


def _printed_problems(group: Group) -> list[str]:
    """Text that a command prints: each word of three letters or more is a word of the code."""
    problems: list[str] = []
    for token in group.tokens:
        found = [
            word
            for word in re.findall(r"[A-Za-z_][A-Za-z_-]{2,}", token)
            if word not in PLACEHOLDER_WORDS
        ]
        missing = [word for word in found if not _used_by_code(word)]
        problems.extend(f"{token}: {word!r} is not a string of the code" for word in missing)
        if not found:
            problems.append(f"{token}: no word of the text can be looked up")
    return problems


def _workflow_problems(group: Group) -> list[str]:
    """Commands of the gates: each part is in the CI workflow, without its interpreter option."""
    plain = re.sub(r"--python \$\{\{ matrix\.python \}\} ", "", WORKFLOW_TEXT)
    problems: list[str] = []
    for token in group.tokens:
        for part in token.split(" && "):
            if part.removeprefix("uv ") not in plain:
                problems.append(f"{token}: {part!r} is not a command of the CI workflow")
    return problems


def _chars_problems(group: Group) -> list[str]:
    return [
        f"{token}: the characters are {sorted(set(token.replace(' ', '')))}, "
        f"not {sorted(group.allowed)}"
        for token in group.tokens
        if set(token.replace(" ", "")) != group.allowed
    ]


def _hidden_problem(token: str) -> str | None:
    if LOOKS_LIKE_OPTION.match(token):
        return f"{token}: looks like an option; list it with opt or val"
    if LOOKS_LIKE_RULE.fullmatch(token):
        return f"{token}: looks like a rule id; list it with of(rule_ids(), ...)"
    if LOOKS_LIKE_COMMAND.match(token):
        return f"{token}: looks like a command line; list it with cmd"
    return None


def _unchecked_problems(group: Group) -> list[str]:
    problems = (
        [f"the reason of a {group.kind} group is too short: {group.note!r}"]
        if len(group.note) < MIN_REASON_CHARS
        else []
    )
    hidden = (_hidden_problem(token) for token in group.tokens)
    return [*problems, *(problem for problem in hidden if problem is not None)]


def _rule_problems(group: Group) -> list[str]:
    problems: list[str] = []
    ids, tags = rule_ids(), rule_tags()
    for token in group.tokens:
        known = token in ids or token in tags or any(each.startswith(f"{token}-") for each in ids)
        if not known:
            problems.append(f"{token}: not a rule id, a prefix of one or a tag")
    return problems


KIND_CHECKS: Final = {
    "opt": _opt_problems,
    "val": _val_problems,
    "cmd": _cmd_problems,
    "of": _of_problems,
    "code": _code_problems,
    "exists": _exists_problems,
    "escape": _escape_problems,
    "words": _words_problems,
    "rule": _rule_problems,
    "pipe": _pipe_problems,
    "printed": _printed_problems,
    "workflow": _workflow_problems,
    "chars": _chars_problems,
    "path": _path_problems,
    "module": _module_problems,
    "absent": _absent_problems,
    "external": _unchecked_problems,
    "literal": _unchecked_problems,
}


def pipe(filters: Collection[str], *tokens: str) -> Group:
    """Command lines piped into shell filters (`yakiire ... | head`)."""
    return Group("pipe", "", tokens, frozenset(filters))


def printed(*tokens: str) -> Group:
    """Text that a command prints (a status, a note, a field), looked up word by word."""
    return Group("printed", "", tokens)


def workflow(*tokens: str) -> Group:
    """Commands that the CI workflow runs (`pytest -m "not slow"`)."""
    return Group("workflow", "", tokens)


def chars(allowed: Collection[str], *tokens: str) -> Group:
    """A list of characters that is the set the code allows."""
    return Group("chars", "", tokens, frozenset(allowed))


def absent(scope: str, *tokens: str) -> Group:
    """Options, command lines or names that the sentence says there are none of."""
    return Group("absent", scope, tokens)


def path(*tokens: str) -> Group:
    """Paths of the files that the code makes or reads, with placeholders (`~`, `$X`, `<x>`)."""
    return Group("path", "", tokens)


def module(*tokens: str) -> Group:
    """Modules of the package (`core.safeio`)."""
    return Group("module", "", tokens)


def rule(*tokens: str) -> Group:
    """Rule ids of `lint` or `scan`, a prefix that stops at a hyphen (`SK-FM`), a tag (`@spec`)."""
    return Group("rule", "", tokens)


def group_problems(group: Group) -> list[str]:
    """Why the tokens of `group` are not what their kind says, or an empty list."""
    check = KIND_CHECKS.get(group.kind)
    if check is None:
        return [f"unknown kind {group.kind!r}"]
    return check(group)

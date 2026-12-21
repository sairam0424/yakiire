"""core.proc_rules: the argument rules of `claude` for core.proc (D-8 stage 2, the claude half).

core.proc vets the arguments of git and gh against ARGUMENT_RULES. `claude` is a different kind of
program: yakiire starts it with a handful of fixed shapes and never with a free argument, so its
rules are a short table of exact shapes kept here, in a module that starts nothing and imports
nothing but the standard library. ARGUMENT_RULES and the git/gh path are not touched.

What passes (the argv after the program), and nothing else:

* `--version`;
* `plugin list`, with `--json` at most once;
* `plugin install|update|uninstall KEY`, with the scope option at most once: `-s SCOPE`,
  `--scope SCOPE` or `--scope=SCOPE` (the builders of install.adapters.claude always pass one; a
  call without one is accepted, claude then uses its own default scope);
* `plugin marketplace add ABS_PATH --scope SCOPE` (`-s` is not accepted here and the scope is
  required);
* `plugin marketplace update NAME`.

KEY is `NAME@NAME`. NAME is as permissive as install.runner.vet_name: an ASCII letter, digit or
underscore first, then ASCII letters, digits, `.`, `_` and `-`, 100 characters at most, so a name
never starts with a hyphen and never holds a separator, a space or a shell character. SCOPE is one
of `user`, `project` and `local`. ABS_PATH is an absolute path (so it never starts with a hyphen)
without a NUL; the characters of an absolute path are passed as they are, since no shell reads the
argv.

The index of a violation is the position of the argument in the whole argv, the program being
number 0 (so the first argument is number 1); a missing argument is reported at the position it
should have. The reason never holds the text of an argument.

Other agent programs (codex, opencode, cursor-agent, agent, gemini) keep the generic checks of
core.proc only (an encodable string without NUL); they have no rows yet.

`skillspector` has one shape and one environment rule (the end of this module), written against
the command line that supplychain.skillspector.build_argv builds. This module cannot import it
(core never imports supplychain), so the shape is a second copy, and
tests/core/test_w5_proc_skillspector_rules.py reads both and turns red when one moves alone.
"""

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

CLAUDE_PROGRAM: Final = "claude"

OPERAND_KEY: Final = "key"
OPERAND_NAME: Final = "name"
OPERAND_PATH: Final = "path"

SCOPES: Final = ("user", "project", "local")
SCOPE_LONG: Final = "--scope"
SCOPE_SHORT: Final = "-s"
JSON_SWITCH: Final = "--json"
MAX_NAME_CHARS: Final = 100

_NAME: Final = rf"[A-Za-z0-9_][A-Za-z0-9._-]{{0,{MAX_NAME_CHARS - 1}}}"
PLUGIN_NAME_PATTERN: Final = re.compile(_NAME)
KEY_RE: Final = re.compile(f"{_NAME}@{_NAME}")

_MISSING: Final = "is missing"
_NOT_A_COMMAND: Final = "is not an allowed claude command"
_NOT_HERE: Final = "is not allowed here"
_BAD_OPERAND: Final = {
    OPERAND_KEY: "is not a plain plugin@marketplace key",
    OPERAND_NAME: "is not a plain name",
    OPERAND_PATH: "is not an absolute path",
}
_BAD_SCOPE: Final = f"may only be one of {', '.join(SCOPES)} here"


@dataclass(frozen=True, slots=True)
class ClaudeShape:
    """One exact shape: the leading words, then at most one operand, then the options named."""

    words: tuple[str, ...]
    operand: str | None = None
    scope_options: tuple[str, ...] = ()
    scope_required: bool = False
    switches: tuple[str, ...] = ()


CLAUDE_SHAPES: Final[tuple[ClaudeShape, ...]] = (
    ClaudeShape(("--version",)),
    ClaudeShape(("plugin", "list"), switches=(JSON_SWITCH,)),
    ClaudeShape(
        ("plugin", "install"), operand=OPERAND_KEY, scope_options=(SCOPE_SHORT, SCOPE_LONG)
    ),
    ClaudeShape(("plugin", "update"), operand=OPERAND_KEY, scope_options=(SCOPE_SHORT, SCOPE_LONG)),
    ClaudeShape(
        ("plugin", "uninstall"), operand=OPERAND_KEY, scope_options=(SCOPE_SHORT, SCOPE_LONG)
    ),
    ClaudeShape(
        ("plugin", "marketplace", "add"),
        operand=OPERAND_PATH,
        scope_options=(SCOPE_LONG,),
        scope_required=True,
    ),
    ClaudeShape(("plugin", "marketplace", "update"), operand=OPERAND_NAME),
)

Violation = tuple[int, str]


def claude_violation(argv_tail: Sequence[str]) -> Violation | None:
    """The first rule that `argv_tail` (the argv after `claude`) breaks, as the number of the
    argument and a reason that holds no argument, or None when it is one of CLAUDE_SHAPES."""
    shape = next((item for item in CLAUDE_SHAPES if _starts_with(argv_tail, item.words)), None)
    if shape is None:
        return _unknown_command(argv_tail)
    position = len(shape.words)
    if shape.operand is not None:
        if position >= len(argv_tail):
            return _missing(argv_tail)
        if not _operand_ok(shape.operand, argv_tail[position]):
            return position + 1, _BAD_OPERAND[shape.operand]
        position += 1
    return _options_violation(shape, argv_tail, position)


def _starts_with(argv_tail: Sequence[str], words: tuple[str, ...]) -> bool:
    return tuple(argv_tail[: len(words)]) == words


def _missing(argv_tail: Sequence[str]) -> Violation:
    return len(argv_tail) + 1, _MISSING


def _unknown_command(argv_tail: Sequence[str]) -> Violation:
    """The longest run of leading words that some shape starts with decides where it stops."""
    matched = max((_common_words(argv_tail, shape.words) for shape in CLAUDE_SHAPES), default=0)
    if matched >= len(argv_tail):
        return _missing(argv_tail)
    return matched + 1, _NOT_A_COMMAND


def _common_words(argv_tail: Sequence[str], words: tuple[str, ...]) -> int:
    count = 0
    for given, expected in zip(argv_tail, words, strict=False):
        if given != expected:
            break
        count += 1
    return count


def _operand_ok(kind: str, value: str) -> bool:
    if kind == OPERAND_KEY:
        return KEY_RE.fullmatch(value) is not None
    if kind == OPERAND_NAME:
        return PLUGIN_NAME_PATTERN.fullmatch(value) is not None
    return "\0" not in value and os.path.isabs(value)


def _options_violation(
    shape: ClaudeShape, argv_tail: Sequence[str], position: int
) -> Violation | None:
    seen_scope = False
    seen_switches: set[str] = set()
    tokens = _split_scope_equals(argv_tail, position)
    cursor = 0
    while cursor < len(tokens):
        index, token = tokens[cursor]
        if token in shape.scope_options and not seen_scope:
            if cursor + 1 >= len(tokens):
                return _missing(argv_tail)
            value_index, value = tokens[cursor + 1]
            if value not in SCOPES:
                return value_index, _BAD_SCOPE
            seen_scope = True
            cursor += 2
        elif token in shape.switches and token not in seen_switches:
            seen_switches.add(token)
            cursor += 1
        else:
            return index, _NOT_HERE
    if shape.scope_required and not seen_scope:
        return _missing(argv_tail)
    return None


def _split_scope_equals(argv_tail: Sequence[str], start: int) -> list[tuple[int, str]]:
    """The tokens from `start` with their argument numbers; `--scope=X` is two tokens of one
    number, so both spellings of the option meet the same value check."""
    tokens: list[tuple[int, str]] = []
    prefix = f"{SCOPE_LONG}="
    for index in range(start, len(argv_tail)):
        token = argv_tail[index]
        if token.startswith(prefix):
            tokens.append((index + 1, SCOPE_LONG))
            tokens.append((index + 1, token[len(prefix) :]))
        else:
            tokens.append((index + 1, token))
    return tokens


SKILLSPECTOR_PROGRAM: Final = "skillspector"
SKILLSPECTOR_SUBCOMMAND: Final = "scan"
SKILLSPECTOR_FLAGS: Final = ("--no-llm", "--format", "json", "--fail-on-incomplete", "--output")
SKILLSPECTOR_ENV_NAMES: Final = ("PATH", "HOME")

_PATH_NAME: Final = "PATH"
_HOME_NAME: Final = "HOME"
_PATH_OPERAND: Final = None
# the whole argv after the program: the subcommand, the folder to scan (an absolute path), the fixed
# flags in their order (the last one takes the next token), the report file (an absolute path)
_SKILLSPECTOR_SHAPE: Final[tuple[str | None, ...]] = (
    SKILLSPECTOR_SUBCOMMAND,
    _PATH_OPERAND,
    *SKILLSPECTOR_FLAGS,
    _PATH_OPERAND,
)

# the programs whose arguments core.proc vets against a table of this module
ARGUMENT_VETTED: Final = frozenset({CLAUDE_PROGRAM, SKILLSPECTOR_PROGRAM})


def argument_violation(program: str, argv_tail: Sequence[str]) -> Violation | None:
    """The first rule of `program` that `argv_tail` (the argv after the program) breaks, as the
    number of the argument and a reason that holds no argument; None when it breaks none, and for a
    program that has no table here."""
    if program == CLAUDE_PROGRAM:
        return claude_violation(argv_tail)
    if program == SKILLSPECTOR_PROGRAM:
        return skillspector_violation(argv_tail)
    return None


def skillspector_violation(argv_tail: Sequence[str]) -> Violation | None:
    """The first place where `argv_tail` differs from `scan ABS --no-llm --format json
    --fail-on-incomplete --output ABS`, as the number of the argument (the program is number 0) and
    a reason that holds no argument; a missing argument is reported at the position it should have,
    and anything after the last path is not allowed. None when the argv is exactly that."""
    for position, expected in enumerate(_SKILLSPECTOR_SHAPE):
        if position >= len(argv_tail):
            return _missing(argv_tail)
        given = argv_tail[position]
        if expected is _PATH_OPERAND:
            if not _skillspector_path_ok(given):
                return position + 1, _BAD_OPERAND[OPERAND_PATH]
        elif given != expected:
            return position + 1, _NOT_A_COMMAND if position == 0 else _NOT_HERE
    if len(argv_tail) > len(_SKILLSPECTOR_SHAPE):
        return len(_SKILLSPECTOR_SHAPE) + 1, _NOT_HERE
    return None


def _skillspector_path_ok(value: str) -> bool:
    return _operand_ok(OPERAND_PATH, value) and not value.startswith("-")


def skillspector_env_violation(env: Mapping[str, str]) -> str | None:
    """The rule of the skillspector environment that `env` breaks, as a sentence that holds no
    variable name and no value, or None when it breaks none: only PATH and HOME, PATH present, HOME
    absolute when present (a proposal of wave 5: pick_env leaves HOME out when the real
    environment has none, and the scan then runs on whatever home SkillSpector falls back to)."""
    names = " and ".join(SKILLSPECTOR_ENV_NAMES)
    if any(name not in SKILLSPECTOR_ENV_NAMES for name in env):
        return f"env may hold only {names}"
    if _PATH_NAME not in env:
        return f"env must set {_PATH_NAME}"
    if _HOME_NAME in env and not os.path.isabs(env[_HOME_NAME]):
        return f"{_HOME_NAME} must be an absolute path"
    return None

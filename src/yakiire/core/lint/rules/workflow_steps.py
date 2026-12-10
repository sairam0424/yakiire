"""Reading the steps of a skill body, and what each step says (S01 5.5, D-S01-9 to D-S01-11).

The workflow rules read the body with markdown-it-py (CommonMark and tables, through the cached
`markdown_tokens`), never with a pattern over the whole text. This module holds the reading; the
four rules in `workflow` only turn it into findings.

Steps. A heading whose text matches `STEP_HEAD_RE` is a heading step, and when there are at least
two they are the steps; a step spans to the next heading of its level or above. Otherwise the steps
are the items of the top-level ordered lists of two items or more whose nearest preceding heading is
not `NONPROC_RE`; if no list qualifies, the one-item lists that pass the same filter; else there
are none. A list item spans its `map` lines, nested content included, and its number is the one the
author wrote (`list_item_open.info`). Only headings and lists at the top level of the body count: a
list in a quote or inside another item belongs to its container, and fenced code is never a step.

Parts. Each step is read into an ordered tuple of `Part`s: the text of its inline content (a
heading too), each inline code span, each fenced or indented code block with its language, and a
break after every inline block. Comments and raw HTML are no part. The analysis works on these
parts, so the words of a command are never read as the words of the author: a code span is put away
as a placeholder (`SENTINEL`, a character a decoded file cannot hold), a fence ends the sentence
before it, and a sentence that starts with a code span has no first word.

The cap. markdown-it-py takes time in step with the size, and a lot of it on some inputs. It was
measured first (`MarkdownIt('commonmark').enable('table')`, markdown-it-py 4.3.0, Python 3.13, CPU
seconds on one core of a laptop that was running other builds) on bodies of 1 MiB of the payloads of
HT-20. The worst: `![` repeated 18.4 s, `[` 10.9 s, `[a](` 8.5 s, 262,000 lines of `- x` 7.3 s,
210,000 lines of `1. x` 5.9 s, `_*` repeated 5.9 s, `*a_` 4.3 s, 349,000 lines of `x` and a
trailing space 4.2 s, 262,000 lines of `# h` 4.2 s, items numbered 1 to 131,000 4.0 s, a table of
104,000 rows 3.1 s, 262,000 lines of `> x` 3.2 s, reference definitions 2.4 s, 349,000 lines of a
bare `1.` 2.4 s, a table with a header of 131,000 cells 2.2 s. Under a second: thousands of fences
(262,000 lines of three backticks 0.7 s), lists nested as deep as the line allows 0.15 s, a table
of one row of 1 MiB 0.12 s, `*` and backticks 0.1 s. The worst of them cost about 18 us a character,
so a body of at most `MAX_WORKFLOW_BODY_CHARS` characters (65,536: some 16,000 tokens, three times
what `SK-BODY-002` allows) was then run through all four rules on each payload, parse included:
the worst was `![` at 1.1 s, then `[` at 0.7 s, every other under 0.6 s (at 131,072 characters `![`
took 2.2 s, which is why the cap is half of that). So no rule takes about 2 s on any skill. A longer
body is not read: every reader raises `WorkflowBodyTooLarge`, the engine records it as the internal
error of the rule, the rule shows as `skipped` and the run is partial (exit 3), as for any rule that
cannot give a verdict on its input.

A lone carriage return is no line break of the file (the other rules count lines by line feeds
only) but markdown-it would split on it, so it is read as a space; the numbers of the lines of
every finding stay the numbers of the file. The reading of a body is cached, like its tokens.
"""

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, replace
from functools import lru_cache
from itertools import groupby, islice
from typing import TYPE_CHECKING, Final, Literal

from yakiire.core.lint.rules.common import markdown_tokens
from yakiire.core.skillfmt.constants import (
    ACTION_VERBS,
    CMD_SPAN_RE,
    ERR_HEADING_RE,
    MIN_FIX_WORDS,
    MIN_TABLE_DATA_ROWS,
    NONPROC_RE,
    OUT_LANGS,
    RETRY_ONLY_RE,
    SHELL_LANGS,
    STEP_HEAD_RE,
    VERIFY_RE,
)
from yakiire.core.skillfmt.errors import YakiireLintError
from yakiire.core.skillfmt.tokens import count_lines

if TYPE_CHECKING:
    from markdown_it.token import Token

MAX_WORKFLOW_BODY_CHARS: Final = 65_536
MAX_FOUND_NUMBERS: Final = 50  # the step numbers a numbering finding lists
MAX_NUMBER_DIGITS: Final = 9  # CommonMark's own limit for the number of a list item
OVERFLOW_NUMBER: Final = 10**MAX_NUMBER_DIGITS  # how a number of more digits is shown
WF_LONG_BODY_LINES: Final = 100  # SK-WF-004: a longer body wants a Gotchas heading
WF_CHECKLIST_MIN_STEPS: Final = 5  # SK-WF-004: this many steps want a checklist
MIN_ROW_CELLS: Final = 2  # a row of the error table needs a failure and a fix
SENTINEL: Final = "\x00"
ABSENCE_LINE: Final = 1  # a body with no error-recovery section is reported at line 1
_CACHE_SIZE: Final = 8

_SENTENCE_END_RE: Final = re.compile(r"(?<=[.!?:])\s+")
_CONNECTIVE_RE: Final = re.compile(
    r"(?:(?:then|next|now|finally|also|first|and|after\s+that)\b[\s,]*)+", re.IGNORECASE
)
_FIRST_WORD_RE: Final = re.compile(r"[^\w\x00]*(\w+)")
_NOT_WORD_RE: Final = re.compile(r"[^\w\s]")
_TASK_ITEM_RE: Final = re.compile(r"\[[ xX]\](?:\s|$)")
_GOTCHAS_RE: Final = re.compile(r"(?i)^(?:gotchas?|pitfalls|common mistakes)$")
_TEXT_TYPES: Final = frozenset({"text", "image"})  # an image is read by its alt text
_SPACE_TYPES: Final = frozenset({"softbreak", "hardbreak"})
_PROSE_KINDS: Final = frozenset({"text", "code"})

type PartKind = Literal["text", "code", "fence", "break"]
type StepKind = Literal["heading", "list"]
type TableKind = Literal["ok", "no_section", "no_table", "too_few_rows"]


class WorkflowBodyTooLarge(YakiireLintError):
    """The body has more characters than the workflow rules read (`MAX_WORKFLOW_BODY_CHARS`)."""


# --- the values ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Part:
    """One piece of a step, in the order of the file: `text` (the words of the author), `code` (an
    inline code span, its content in `text`), `fence` (a code block, its content in `text` and
    its language, lower case and empty if none, in `lang`) or `break` (the end of an inline block,
    a paragraph or an item)."""

    kind: PartKind
    text: str = ""
    lang: str = ""


@dataclass(frozen=True, slots=True)
class Step:
    """One step: its place among all the steps (`ordinal`, from 1), the number the author wrote,
    the lines of the file it spans (`line` to `last_line`, both inclusive) and what it holds."""

    ordinal: int
    kind: StepKind
    number: int
    line: int
    last_line: int
    parts: tuple[Part, ...]


@dataclass(frozen=True, slots=True)
class NumberRun:
    """The numbers of one numbered sequence (the heading steps, or the items of one list) and the
    line of the first of them."""

    line: int
    numbers: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class StepExtraction:
    steps: tuple[Step, ...]
    runs: tuple[NumberRun, ...]


@dataclass(frozen=True, slots=True)
class TableState:
    """What the error-recovery section holds. `line` is where a finding about it sits: 1 for a
    body with no such section, else the line of its heading (`no_table`) or of the table."""

    kind: TableKind
    line: int
    valid: int
    total: int


# --- tokens, headings and lines -----------------------------------------------------------------


def body_tokens(body: str) -> "tuple[Token, ...]":
    """The Markdown tokens of `body`; raises `WorkflowBodyTooLarge` when it is over the cap."""
    if len(body) > MAX_WORKFLOW_BODY_CHARS:
        raise WorkflowBodyTooLarge(
            f"the body has {len(body):,} characters; "
            f"the workflow rules read at most {MAX_WORKFLOW_BODY_CHARS:,}"
        )
    return markdown_tokens(body.replace("\r", " "))


def _lines_of(token: "Token") -> tuple[int, int]:
    """The 0-based lines a block token spans: the first, and the one after the last."""
    assert token.map is not None  # every block token of the parser has its lines
    return token.map[0], token.map[1]


def _inline_parts(inline: "Token") -> Iterator[Part]:
    for child in inline.children or ():
        if child.type in _TEXT_TYPES:
            yield Part("text", child.content)
        elif child.type == "code_inline":
            yield Part("code", child.content)
        elif child.type in _SPACE_TYPES:
            yield Part("text", " ")


def _plain(inline: "Token") -> str:
    """The words of an inline block as a reader sees them: text, the content of code spans, the
    alt text of images, a space for a line break; no markup, no HTML."""
    return "".join(part.text for part in _inline_parts(inline))


@dataclass(frozen=True, slots=True)
class _Heading:
    """A top-level heading: the index of its token, its level, its text (blank runs folded), its
    0-based line, and where its section ends (the token index and the 0-based line of the next
    heading of its level or above, or of the end of the body)."""

    index: int
    level: int
    text: str
    line: int
    end_index: int
    end_line: int


def _heading_text(tokens: "Sequence[Token]", index: int) -> str:
    """The text of the heading whose token is at `index`, one blank between its words."""
    return " ".join(_plain(tokens[index + 1]).split())


def _headings(tokens: "Sequence[Token]", line_count: int) -> tuple[_Heading, ...]:
    found: list[_Heading] = []
    waiting: list[int] = []  # positions in `found` of the headings that still wait for an end
    for index, token in enumerate(tokens):
        if token.type != "heading_open" or token.level != 0:
            continue
        level, line = int(token.tag[1:]), _lines_of(token)[0]
        while waiting and found[waiting[-1]].level >= level:
            position = waiting.pop()
            found[position] = replace(found[position], end_index=index, end_line=line)
        waiting.append(len(found))
        found.append(
            _Heading(index, level, _heading_text(tokens, index), line, len(tokens), line_count)
        )
    return tuple(found)


def _key(text: str) -> str:
    """A heading as the section headings are compared: no punctuation or symbol, one blank
    between words."""
    return " ".join(_NOT_WORD_RE.sub("", text).split())


def _number(digits: str) -> int:
    """The value of the digits a step carries; more than `MAX_NUMBER_DIGITS` of them (zeros in
    front do not count) is shown as `OVERFLOW_NUMBER`, and is never turned into an integer."""
    trimmed = digits.lstrip("0") or "0"
    return OVERFLOW_NUMBER if len(trimmed) > MAX_NUMBER_DIGITS else int(trimmed)


# --- parts --------------------------------------------------------------------------------------


def _language(info: str) -> str:
    words = info.split()
    return words[0].lower() if words else ""


def _parts(tokens: "Sequence[Token]") -> tuple[Part, ...]:
    found: list[Part] = []
    for token in tokens:
        if token.type == "inline":
            found.extend(_inline_parts(token))
            found.append(Part("break"))
        elif token.type == "fence":
            found.append(Part("fence", token.content, _language(token.info)))
        elif token.type == "code_block":
            found.append(Part("fence", token.content))
    return tuple(found)


# --- steps --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _RawList:
    """A top-level ordered list: the token index range of each of its items, and the text of the
    heading before it (None when there is none)."""

    items: tuple[tuple[int, int], ...]
    heading: str | None


def _top_level_lists(tokens: "Sequence[Token]") -> tuple[_RawList, ...]:
    found: list[_RawList] = []
    heading: str | None = None
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.level == 0 and token.type == "heading_open":
            heading = _heading_text(tokens, index)
        elif token.level == 0 and token.type == "ordered_list_open":
            items, index = _items(tokens, index)
            found.append(_RawList(items, heading))
        index += 1
    return tuple(found)


def _items(tokens: "Sequence[Token]", start: int) -> tuple[tuple[tuple[int, int], ...], int]:
    """The item ranges of the list that opens at `start`, and the index of its closing token."""
    items: list[tuple[int, int]] = []
    opened = start
    index = start + 1
    while not (tokens[index].type == "ordered_list_close" and tokens[index].level == 0):
        if tokens[index].level == 1 and tokens[index].type == "list_item_open":
            opened = index
        elif tokens[index].level == 1 and tokens[index].type == "list_item_close":
            items.append((opened, index))
        index += 1
    return tuple(items), index


def _is_procedure(heading: str | None) -> bool:
    return heading is None or NONPROC_RE.match(heading) is None


def _step_digits(text: str) -> str | None:
    found = STEP_HEAD_RE.match(text)
    return None if found is None else found.group(1) or found.group(2)


def _heading_steps(
    tokens: "Sequence[Token]", heads: Sequence[tuple[_Heading, str]], first_line: int
) -> StepExtraction:
    steps = [
        Step(
            ordinal,
            "heading",
            _number(digits),
            first_line + head.line,
            first_line + head.end_line - 1,
            _parts(tokens[head.index : head.end_index]),
        )
        for ordinal, (head, digits) in enumerate(heads, 1)
    ]
    return StepExtraction(tuple(steps), (NumberRun(steps[0].line, tuple(s.number for s in steps)),))


def _list_steps(tokens: "Sequence[Token]", first_line: int) -> StepExtraction:
    procedures = [found for found in _top_level_lists(tokens) if _is_procedure(found.heading)]
    # when no list has two items, every list has one
    chosen = [found for found in procedures if len(found.items) >= 2] or procedures
    steps: list[Step] = []
    runs: list[NumberRun] = []
    for found in chosen:
        before = len(steps)
        steps.extend(_item_steps(tokens, found, first_line, before + 1))
        runs.append(NumberRun(steps[before].line, tuple(s.number for s in steps[before:])))
    return StepExtraction(tuple(steps), tuple(runs))


def _item_steps(
    tokens: "Sequence[Token]", found: _RawList, first_line: int, first_ordinal: int
) -> Iterator[Step]:
    for ordinal, (opened, closed) in enumerate(found.items, first_ordinal):
        start, end = _lines_of(tokens[opened])
        yield Step(
            ordinal,
            "list",
            _number(tokens[opened].info),
            first_line + start,
            first_line + end - 1,
            _parts(tokens[opened:closed]),
        )


@lru_cache(maxsize=_CACHE_SIZE)
def extract_steps(body: str, first_line: int) -> StepExtraction:
    """The steps of `body`, whose first line is line `first_line` of the file, and the numbered
    runs they form. Raises `WorkflowBodyTooLarge` when the body is over the cap."""
    tokens = body_tokens(body)
    heads = [
        (head, digits)
        for head in _headings(tokens, count_lines(body))
        if (digits := _step_digits(head.text)) is not None
    ]
    if len(heads) >= 2:
        return _heading_steps(tokens, heads, first_line)
    return _list_steps(tokens, first_line)


# --- what a step says ---------------------------------------------------------------------------


def _paragraphs(parts: Sequence[Part]) -> Iterator[str]:
    """The prose of `parts`, one string for each run of text and code spans that no fence or
    break interrupts, with each code span put away as `SENTINEL`."""
    for is_prose, run in groupby(parts, key=lambda part: part.kind in _PROSE_KINDS):
        if is_prose:
            yield "".join(SENTINEL if part.kind == "code" else part.text for part in run)


def _is_action(sentence: str) -> bool:
    """Whether the sentence starts, after any connectives, with an action verb."""
    text = sentence.strip()
    lead = _CONNECTIVE_RE.match(text)
    word = _FIRST_WORD_RE.match(text[lead.end() :] if lead else text)
    return word is not None and word.group(1).lower() in ACTION_VERBS


def count_actions(step: Step) -> int:
    """How many sentences of the step start with an action verb (after the connectives)."""
    return sum(
        _is_action(sentence)
        for paragraph in _paragraphs(step.parts)
        for sentence in _SENTENCE_END_RE.split(paragraph)
    )


def _has_cue(parts: Sequence[Part]) -> bool:
    if any(part.kind == "fence" and part.lang in OUT_LANGS for part in parts):
        return True
    return any(VERIFY_RE.search(paragraph) for paragraph in _paragraphs(parts))


def has_verify_cue(step: Step) -> bool:
    """Whether the prose of the step holds a soft-verify cue, or the step shows expected output."""
    return _has_cue(step.parts)


def _first_line(text: str) -> str:
    return text.lstrip().partition("\n")[0]


def _is_command(part: Part) -> bool:
    if part.kind == "code":
        return CMD_SPAN_RE.match(part.text.strip()) is not None
    if part.kind != "fence":
        return False
    if part.lang:
        return part.lang in SHELL_LANGS
    return CMD_SPAN_RE.match(_first_line(part.text)) is not None


def find_command(step: Step) -> int | None:
    """The index in `step.parts` of its first concrete command, or None."""
    return next((index for index, part in enumerate(step.parts) if _is_command(part)), None)


def has_result_check(step: Step, command: int) -> bool:
    """Whether what follows the command at `command` (an index of `step.parts`) holds a cue or an
    expected-output fence; a cue before the command does not count. The command itself is code,
    which holds no cue, so the reading may start at it."""
    return _has_cue(step.parts[command:])


# --- the error-recovery table, the checklist and the Gotchas heading ----------------------------


def _first_table(tokens: "Sequence[Token]", start: int, end: int) -> int | None:
    return next(
        (
            start + offset
            for offset, token in enumerate(tokens[start:end])
            if token.type == "table_open"
        ),
        None,
    )


def _data_rows(tokens: "Sequence[Token]", table: int) -> list[list[str]]:
    rows: list[list[str]] = []
    in_body = False
    for token in islice(tokens, table, None):
        if token.type == "table_close":
            break
        if token.type == "tbody_open":
            in_body = True
        elif token.type == "tr_open" and in_body:
            rows.append([])
        elif token.type == "inline" and in_body:
            rows[-1].append(_plain(token))
    return rows


def _is_valid_row(cells: Sequence[str]) -> bool:
    if len(cells) < MIN_ROW_CELLS:
        return False
    fix = " ".join(cells[-1].split())
    return (
        bool(cells[0].strip())
        and len(fix.split()) >= MIN_FIX_WORDS
        and RETRY_ONLY_RE.match(fix) is None
    )


@lru_cache(maxsize=_CACHE_SIZE)
def error_table_state(body: str, first_line: int) -> TableState:
    """What the first error-recovery section of `body` holds: a table with at least two valid rows
    (`ok`), too few (`too_few_rows`), no table (`no_table`), or there is no such section."""
    tokens = body_tokens(body)
    section = next(
        (
            head
            for head in _headings(tokens, count_lines(body))
            if ERR_HEADING_RE.match(_key(head.text))
        ),
        None,
    )
    if section is None:
        return TableState("no_section", ABSENCE_LINE, 0, 0)
    table = _first_table(tokens, section.index, section.end_index)
    if table is None:
        return TableState("no_table", first_line + section.line, 0, 0)
    rows = _data_rows(tokens, table)
    valid = sum(_is_valid_row(cells) for cells in rows)
    kind: TableKind = "ok" if valid >= MIN_TABLE_DATA_ROWS else "too_few_rows"
    return TableState(kind, first_line + _lines_of(tokens[table])[0], valid, len(rows))


def has_checklist(body: str) -> bool:
    """Whether a list item of `body` starts with a box, `[ ]` or `[x]`."""
    tokens = body_tokens(body)
    return any(
        token.type == "list_item_open" and _starts_with_box(tokens, index + 1)
        for index, token in enumerate(tokens)
    )


def _starts_with_box(tokens: "Sequence[Token]", first: int) -> bool:
    """Whether the token at `first` opens a paragraph that starts with a box. A list item is
    always followed by its own close, so `first` is a token; a paragraph holds an inline block."""
    return (
        tokens[first].type == "paragraph_open"
        and tokens[first + 1].type == "inline"
        and _TASK_ITEM_RE.match(tokens[first + 1].content) is not None
    )


def has_gotchas_heading(body: str) -> bool:
    """Whether `body` has a heading that says Gotchas, Pitfalls or Common mistakes."""
    tokens = body_tokens(body)
    return any(_GOTCHAS_RE.match(_key(head.text)) for head in _headings(tokens, count_lines(body)))

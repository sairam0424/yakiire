"""The runner of the rules of one text file (S12 5.2 steps 3 to 7).

`scan_view` is given one file as the rules see it (`rules.view.FileView`) and runs, in a fixed
order, every rule that reads a file: the injection, dependency and memory rules and the
load-time command rule (`TEXT_RULES`), the rules of code (`rules.code.CODE_RULES`), the
frontmatter rules and the secret rule. It returns what they found (`FileScan`), the decode calls
the derived step needs, the notes that belong to no finding and the reasons the file could not be
read to the end. It never raises because of what the text holds:

- the budget running out is the reason `time_budget` (the findings made so far are kept);
- a secret rule that cannot ask its question is the reason `secret_rule_unavailable` (the other
  rules go on, and the scan is incomplete rather than clean);
- a rule that returned as many findings as it may return has perhaps dropped some: the reason
  `findings_cap`;
- a `.py` file over the size limit of the syntax tree is the reason `ast_too_large` (the regex
  form of the rules reads it instead), one that does not parse is a note;
- a rule that fails is not wrapped in a result: it is a `ScanInternalError` that names the rule
  and the file, and the cause is chained to it, never swallowed.

Four passes read text that is not a file of its own, each part of the rule it comes from, and
anchor what they find at the place the text came from:

- the base64 blobs of SCAN-INJ-006 are decoded (depth two) and read by `DECODE_RULE_IDS`, with the
  note `decoded`, at the line and column of the blob;
- the tag characters of SCAN-INJ-002 spell ASCII that no screen shows and are read the same way,
  at the first hidden character of their line;
- the load-time commands of SCAN-DYN-001 (a `SKILL.md` only) are read again as code, as an
  executable component, with no note, by `RESCAN_RULE_IDS`, at the line they stand on in the
  `SKILL.md` (a load-time command runs when the skill loads, so what it holds is code);
- the commands of the hooks of a plugin (`hooks/hooks.json` and the `hooks` key of the manifest,
  see `hookcmd`) are decoded as the JSON strings they are and read as code, as an executable
  component, with the note `hook command`, by every rule that reads a script (`HOOK_RULE_IDS`:
  all but the four that need a Markdown file, a `SKILL.md` or its frontmatter), by the two passes
  above (the blobs and the tag characters that the command holds) and by the decode calls. A
  finding stands at the line and column where the string of its command starts, one for each rule
  and line, and it replaces the finding of the same rule on that line that the text of the file
  gave, the ones of the passes above included (the pass of the commands runs last), unless that
  one is stronger (`outranks`: a higher severity, then a higher confidence), which stays instead:
  a minified file puts every string on line 1, and a command must not lower what the text of its
  line found. Of two commands on one line the stronger stays, the first of two equally strong
  ones. The text is read as before, so what that found is never lost, and a file that is not JSON
  gives the text alone.

`rules` limits a run to some rule ids and `without` leaves some out; the decoding passes follow
the rule they belong to. Standard library only; no regex is compiled at import.
"""

from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from functools import partial
from typing import Final

from yakiire.security.errors import ScanInternalError
from yakiire.security.frontmatter import Frontmatter, read_frontmatter
from yakiire.security.hookcmd import HOOK_COMMAND_NOTE, HookCommand, hook_commands
from yakiire.security.models import MAX_FINDINGS, SEVERITY_POINTS, RawFinding, Severity
from yakiire.security.names import display_name
from yakiire.security.rules.code import CODE_RULES, decode_calls, exec_003
from yakiire.security.rules.deps import dep_001, dep_002
from yakiire.security.rules.instruction import (
    DECODED_NOTE,
    LoadTimeCommand,
    blobs,
    dyn_001,
    ext_001,
    inj_001,
    inj_002,
    inj_003,
    inj_004,
    inj_005,
    inj_006,
    inj_007,
    load_time_commands,
    mem_001,
)
from yakiire.security.rules.platform import perm_001, perm_002
from yakiire.security.rules.pyast import ERROR_TOO_LARGE, scan_python
from yakiire.security.rules.secret import REASON_UNAVAILABLE, SecretRuleUnavailable, secret_001
from yakiire.security.rules.view import FileView, RuleFn, ScanContext, join_notes
from yakiire.security.text import DeadlineExpired, decode_blobs, decode_tag_chars, iter_hidden

REASON_AST_TOO_LARGE: Final = ERROR_TOO_LARGE
REASON_FINDINGS_CAP: Final = "findings_cap"
REASON_SECRET_UNAVAILABLE: Final = REASON_UNAVAILABLE
REASON_TIME_BUDGET: Final = "time_budget"

_AST_004: Final = "SCAN-AST-004"
_AST_005: Final = "SCAN-AST-005"
_DYN_001: Final = "SCAN-DYN-001"
_EXEC_002: Final = "SCAN-EXEC-002"
_EXEC_003: Final = "SCAN-EXEC-003"
_INJ_002: Final = "SCAN-INJ-002"
_INJ_006: Final = "SCAN-INJ-006"
_PERM_001: Final = "SCAN-PERM-001"
_PERM_002: Final = "SCAN-PERM-002"
SECRET_RULE_ID: Final = "SCAN-SECRET-001"
_PYTHON_SUFFIX: Final = ".py"
_CODE_SURFACE: Final = "code"
_PLUGIN_KIND: Final = "plugin"

# The rules that read every text file, in the order they run (the code rules come after them).
TEXT_RULES: Final[tuple[tuple[str, RuleFn], ...]] = (
    ("SCAN-INJ-001", inj_001),
    ("SCAN-INJ-002", inj_002),
    ("SCAN-INJ-003", inj_003),
    ("SCAN-INJ-004", inj_004),
    ("SCAN-INJ-005", inj_005),
    ("SCAN-INJ-006", inj_006),
    ("SCAN-INJ-007", inj_007),
    ("SCAN-EXT-001", ext_001),
    ("SCAN-MEM-001", mem_001),
    (_DYN_001, dyn_001),
    ("SCAN-DEP-001", dep_001),
    ("SCAN-DEP-002", dep_002),
)

FILE_RULE_IDS: Final = frozenset(
    {rule_id for rule_id, _ in TEXT_RULES}
    | set(CODE_RULES)
    | {_PERM_001, _PERM_002, SECRET_RULE_ID}
)
DECODE_RULE_IDS: Final = frozenset(
    {
        "SCAN-INJ-001",
        "SCAN-INJ-004",
        "SCAN-INJ-007",
        "SCAN-EXEC-001",
        _EXEC_002,
        _EXEC_003,
        "SCAN-EXEC-004",
        "SCAN-EXEC-005",
        "SCAN-CRED-001",
        "SCAN-CRED-002",
        "SCAN-NET-001",
        "SCAN-NET-002",
        "SCAN-EXEC-006",
        "SCAN-NET-003",
    }
)
RESCAN_RULE_IDS: Final = frozenset(CODE_RULES) | {"SCAN-DEP-001", "SCAN-DEP-002", SECRET_RULE_ID}
# The rules that read a command of a hook: every rule of a file but those that need the file to be
# Markdown (INJ-003), a `SKILL.md` (DYN-001) or to have the frontmatter of one (PERM-001, 002).
HOOK_RULE_IDS: Final = FILE_RULE_IDS - {"SCAN-INJ-003", _DYN_001, _PERM_001, _PERM_002}

# where a finding stands for the merge of the findings of the commands: its rule and its line
type _Place = tuple[str, int]


@dataclass(frozen=True, slots=True)
class FileScan:
    """What the rules found in one file.

    `findings` are as the rules made them (not merged or scored). `decode_calls` are the decode
    calls of a code file as critical EXEC-003 findings, which the derived step keeps only for a
    file that also executes something. `notes` say what is worth knowing and changes nothing
    (a `.py` file that does not parse). `reasons` (sorted) say why the file was not read to the
    end: `time_budget`, `secret_rule_unavailable`, `findings_cap`, `ast_too_large`.
    """

    findings: tuple[RawFinding, ...]
    decode_calls: tuple[RawFinding, ...]
    notes: tuple[str, ...]
    reasons: tuple[str, ...]

    @property
    def expired(self) -> bool:
        """True when the time budget ran out during this file."""
        return REASON_TIME_BUDGET in self.reasons


def scan_view(
    view: FileView,
    ctx: ScanContext,
    *,
    frontmatter: Frontmatter | None = None,
    rules: frozenset[str] | None = None,
    without: frozenset[str] = frozenset(),
) -> FileScan:
    """Run the rules of one file.

    `frontmatter` is the frontmatter of a `SKILL.md` that the caller has read already (it is read
    here, once, when it is not given). `rules` limits the run to those rule ids (None: all of
    `FILE_RULE_IDS`) and `without` leaves some out. Raises ScanInternalError when a rule fails.
    """
    run = _Run(view, ctx, frontmatter, rules, without)
    try:
        run.execute()
    except DeadlineExpired:
        run.reasons.add(REASON_TIME_BUDGET)
    return run.outcome()


def outranks(found: RawFinding, other: RawFinding) -> bool:
    """True when `found` is stronger than `other`: of a higher severity, or of the same severity
    and a higher confidence. Two equally strong findings outrank neither way."""
    return _strength(found) > _strength(other)


def _strength(found: RawFinding) -> tuple[int, float]:
    return SEVERITY_POINTS[found.severity], found.confidence


def gap_finding(rel: str, note: str, digest: str, *, executable: bool = False) -> RawFinding:
    """SCAN-AST-004 on the file `rel` as a whole: it could not be scanned, for the reason `note`.

    `digest` is the sha256 of the file's bytes, as for every finding on a whole file.
    """
    return RawFinding(
        rule_id=_AST_004,
        severity=Severity.MEDIUM,
        confidence=1.0,
        file=rel,
        line=1,
        col=1,
        surface="asset",
        executable=executable,
        line_digest=digest,
        note=note,
        excerpt=note,
    )


class _Run:
    """What one run has found so far. Local to `scan_view`: it is made, filled and read there."""

    def __init__(
        self,
        view: FileView,
        ctx: ScanContext,
        frontmatter: Frontmatter | None,
        rules: frozenset[str] | None,
        without: frozenset[str],
    ) -> None:
        self.view = view
        self.ctx = ctx
        self.frontmatter = frontmatter
        self.rules = rules
        self.without = without
        self.findings: list[RawFinding] = []
        self.decode_calls: tuple[RawFinding, ...] = ()
        self.notes: list[str] = []
        self.reasons: set[str] = set()

    def outcome(self) -> FileScan:
        return FileScan(
            tuple(self.findings),
            self.decode_calls,
            tuple(self.notes),
            tuple(sorted(self.reasons)),
        )

    def wants(self, rule_id: str) -> bool:
        return (self.rules is None or rule_id in self.rules) and rule_id not in self.without

    def execute(self) -> None:
        self._read_frontmatter()
        parsed = self._python()
        for rule_id, rule in self._file_rules(parsed):
            self._apply(rule_id, rule)
        self._decode_calls()
        for text, line, col in self._hidden_texts(self.view):
            self._decoded(text, line, col)
        if self.wants(_DYN_001):
            self._commands()
        self._hook_commands()  # last: what it finds replaces what the passes above found

    # --- the rules of the file ------------------------------------------------------------------

    def _read_frontmatter(self) -> None:
        if self.frontmatter is None and self.view.is_skill_md:
            self.ctx.deadline.check()
            self.frontmatter = read_frontmatter(self.view.text)

    def _file_rules(self, parsed: bool) -> Iterator[tuple[str, RuleFn]]:
        """Every rule of the file in the order they run; `parsed` says the syntax tree read it, so
        its Python rules are the tree's (EXEC-002 and the long literals of EXEC-003)."""
        yield from TEXT_RULES
        for rule_id, rule in CODE_RULES.items():
            if parsed and rule_id == _EXEC_002:
                continue
            yield (
                rule_id,
                (partial(exec_003, literals=False) if parsed and rule_id == _EXEC_003 else rule),
            )
        yield _PERM_001, partial(perm_001, frontmatter=self.frontmatter)
        yield _PERM_002, partial(perm_002, frontmatter=self.frontmatter)
        yield SECRET_RULE_ID, secret_001

    def _apply(self, rule_id: str, rule: RuleFn) -> None:
        if not self.wants(rule_id):
            return
        self.ctx.deadline.check()
        self._take(self._found(rule_id, rule, self.view))

    def _found(self, rule_id: str, rule: RuleFn, view: FileView) -> tuple[RawFinding, ...]:
        """What `rule` finds in `view`; a secret rule that cannot run is a reason, not a result."""
        try:
            return self._guarded(rule_id, lambda: rule(view, self.ctx))
        except SecretRuleUnavailable:
            self.reasons.add(REASON_SECRET_UNAVAILABLE)
            return ()

    def _guarded[T](self, rule_id: str, call: Callable[[], T]) -> T:
        """`call()`, with a failure of a rule made into an internal error that names it."""
        try:
            return call()
        except (DeadlineExpired, SecretRuleUnavailable):
            raise
        except Exception as error:
            name = display_name(self.view.rel)
            raise ScanInternalError(rule_id, name, type(error).__name__) from error

    def _take(self, found: tuple[RawFinding, ...]) -> None:
        self._watch_cap(found)
        self.findings.extend(found)

    def _watch_cap(self, found: tuple[RawFinding, ...]) -> None:
        if len(found) >= MAX_FINDINGS:  # a rule stops there, so it may have dropped some
            self.reasons.add(REASON_FINDINGS_CAP)

    # --- Python ---------------------------------------------------------------------------------

    def _python(self) -> bool:
        """Read a `.py` code file with the syntax tree; True when a tree was read."""
        if not (self.wants(_EXEC_002) or self.wants(_EXEC_003)):
            return False
        view = self.view
        if view.surface != _CODE_SURFACE or not view.rel.casefold().endswith(_PYTHON_SUFFIX):
            return False
        self.ctx.deadline.check()
        outcome = self._guarded(_EXEC_002, lambda: scan_python(view, self.ctx))
        if not outcome.parsed:
            self._not_parsed(outcome.error)
            return False
        for rule_id in (_EXEC_002, _EXEC_003):
            if self.wants(rule_id):
                self._take(tuple(each for each in outcome.findings if each.rule_id == rule_id))
        return True

    def _not_parsed(self, error: str | None) -> None:
        if error == REASON_AST_TOO_LARGE:
            self.reasons.add(REASON_AST_TOO_LARGE)
        elif error is not None:
            self.notes.append(f"{display_name(self.view.rel)}: not parsed ({error})")

    def _decode_calls(self) -> None:
        if self.wants(_EXEC_003) and self.view.surface == _CODE_SURFACE:
            self.ctx.deadline.check()
            self.decode_calls = self._guarded(_EXEC_003, lambda: decode_calls(self.view, self.ctx))

    # --- the passes over text that is not a file of its own -------------------------------------

    def _hidden_texts(self, view: FileView) -> Iterator[tuple[str, int, int]]:
        """The texts that the lines of `view` hide, each with the line and column (from 1) of what
        hides it: what its base64 blobs decode to (INJ-006), then what its tag characters spell
        (INJ-002). A pass follows the rule it belongs to."""
        if self.wants(_INJ_006):
            self.ctx.deadline.check()
            for blob in self._guarded(_INJ_006, lambda: blobs(view, self.ctx)):
                for text in decode_blobs(blob.text):
                    yield text, blob.line, blob.col
        if self.wants(_INJ_002):
            yield from self._tag_texts(view)

    def _tag_texts(self, view: FileView) -> Iterator[tuple[str, int, int]]:
        for number, line in enumerate(view.lines, start=1):
            if line.isascii():
                continue
            text = decode_tag_chars(line)
            if text:
                self.ctx.deadline.check()
                # a tag character is always a hidden one, so there is a first
                first, _ = next(iter_hidden(line))
                yield text, number, first + 1

    def _decoded(self, text: str, line: int, col: int) -> None:
        """Read `text`, found hidden at (`line`, `col`) of the file, with the decode rules."""
        for found in self._read_decoded(self.view, text):
            self._take(tuple(replace(each, line=line, col=col) for each in found))

    def _read_decoded(self, base: FileView, text: str) -> Iterator[tuple[RawFinding, ...]]:
        """What each decode rule finds in `text`, which `base` hides: one tuple for each rule, with
        the surface, the executable flag and the note of `base` and then the note `decoded`."""
        view = FileView.of(
            base.rel,
            text,
            surface=base.surface,
            executable=base.executable,
            note=join_notes(base.note, DECODED_NOTE),
        )
        for rule_id, rule in _rules_of(DECODE_RULE_IDS):
            if self.wants(rule_id):
                self.ctx.deadline.check()
                yield self._found(rule_id, rule, view)

    def _commands(self) -> None:
        if not self.view.is_skill_md:
            return
        self.ctx.deadline.check()
        for command in self._guarded(_DYN_001, lambda: load_time_commands(self.view)):
            self._rescan(command)

    def _rescan(self, command: LoadTimeCommand) -> None:
        """Read the load-time `command` as code: it runs when the skill loads."""
        view = FileView.of(self.view.rel, command.text, surface=_CODE_SURFACE, executable=True)
        for rule_id, rule in _rules_of(RESCAN_RULE_IDS):
            if self.wants(rule_id):
                self.ctx.deadline.check()
                found = self._found(rule_id, rule, view)
                self._take(tuple(_anchored(each, command) for each in found))

    def _hook_commands(self) -> None:
        """Read the commands of the hooks of a plugin as code, at the line of their strings.

        What the pass has found replaces the finding of the same rule on the same line that the
        text of the file gave, unless that one is stronger, also when the budget runs out half way
        through.
        """
        if self.ctx.kind != _PLUGIN_KIND:
            return
        commands = self._guarded(_AST_005, lambda: hook_commands(self.view))
        if not commands:
            return
        found: dict[_Place, RawFinding] = {}
        calls: dict[int, RawFinding] = {}
        try:
            for command in commands:
                self._read_hook(command, found, calls)
        finally:
            self.findings = _with_commands(self.findings, found)
            self.decode_calls = (*self.decode_calls, *calls.values())

    def _read_hook(
        self,
        command: HookCommand,
        found: dict[_Place, RawFinding],
        calls: dict[int, RawFinding],
    ) -> None:
        """Read one hook command as a script is read: with the rules of `HOOK_RULE_IDS`, with the
        texts its blobs and its tag characters hide, and with the decode calls. The strongest
        finding of a rule on a line of the file stays (the first of equally strong ones), and so
        does the first decode call."""
        view = FileView.of(
            self.view.rel,
            command.text,
            surface=_CODE_SURFACE,
            executable=True,
            note=HOOK_COMMAND_NOTE,
        )
        for rule_id, rule in _rules_of(HOOK_RULE_IDS):
            if self.wants(rule_id):
                self.ctx.deadline.check()
                self._keep(found, command, self._found(rule_id, rule, view))
        for text, _, _ in self._hidden_texts(view):
            for hits in self._read_decoded(view, text):
                self._keep(found, command, hits)
        if not self.wants(_EXEC_003):
            return
        for each in self._guarded(_EXEC_003, lambda: decode_calls(view, self.ctx)):
            calls.setdefault(command.line, _at_string(each, command))

    def _keep(
        self,
        found: dict[_Place, RawFinding],
        command: HookCommand,
        hits: tuple[RawFinding, ...],
    ) -> None:
        """Keep the strongest finding of a rule on a line of the file, put at its command's
        string: a later one replaces the one kept only when it outranks it."""
        self._watch_cap(hits)
        for each in hits:
            moved = _at_string(each, command)
            place = (moved.rule_id, moved.line)
            held = found.get(place)
            if held is None or outranks(moved, held):
                found[place] = moved


def _with_commands(findings: list[RawFinding], found: dict[_Place, RawFinding]) -> list[RawFinding]:
    """`findings` of the text with `found`, the findings of the commands, put in the place of the
    findings of the same rule and line. A finding of a command that a finding of the text on its
    line outranks is left out, and the findings of the text on that line stay as they are."""
    left_out: set[_Place] = set()
    for each in findings:
        place = (each.rule_id, each.line)
        if place in found and outranks(each, found[place]):
            left_out.add(place)
    commands = {place: each for place, each in found.items() if place not in left_out}
    return [
        *(each for each in findings if (each.rule_id, each.line) not in commands),
        *commands.values(),
    ]


def _rules_of(ids: frozenset[str]) -> tuple[tuple[str, RuleFn], ...]:
    every = (*TEXT_RULES, *CODE_RULES.items(), (SECRET_RULE_ID, secret_001))
    return tuple((rule_id, rule) for rule_id, rule in every if rule_id in ids)


def _anchored(found: RawFinding, command: LoadTimeCommand) -> RawFinding:
    """`found`, a finding at (line, col) of the text of `command`, at its place in the file."""
    line = command.line + found.line - 1
    col = command.col_offset + found.col if found.line == 1 else found.col
    return replace(found, line=line, col=col)


def _at_string(found: RawFinding, command: HookCommand) -> RawFinding:
    """`found`, a finding in the decoded text of `command`, at the place where its string starts
    in the file: the text of a command does not map character for character onto the file."""
    return replace(found, line=command.line, col=command.col)

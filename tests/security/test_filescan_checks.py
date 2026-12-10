"""Where the runner of a file asks the deadline (S12 5.2 step 10): before each of its own steps.

The rules ask the deadline before every regex call, window and whole-text pass they make. The
runner adds a check before each step of its own, so that a file is never started, and a pass never
begun, after the budget is spent: before the frontmatter is read, before each rule, before the
syntax tree, before each pass over decoded text and before each rule that reads decoded text.
Held by counting the reads of the clock: what the runner reads is what the rules read when called
alone, plus one for each step of the runner.
"""

from collections.abc import Callable
from typing import Final

from tests.security.rule_helpers import make_ctx, make_view
from tests.security.scan_helpers import INJECTION, CountingClock, injection_blob, tags_of
from yakiire.security.filescan import scan_view
from yakiire.security.rules.code import decode_calls, exec_001, exec_003, exec_004, exec_005
from yakiire.security.rules.instruction import blobs, dyn_001, inj_002, inj_006
from yakiire.security.rules.pyast import scan_python
from yakiire.security.rules.view import FileView, ScanContext

SKILL: Final = "SKILL.md"


def reads(call: Callable[[ScanContext], object]) -> int:
    """How often `call` asks the clock, not counting the read that starts the deadline."""
    clock = CountingClock()
    call(make_ctx(clock=clock))
    return clock.reads - 1


def of_scan(view: FileView, rules: set[str]) -> Callable[[ScanContext], object]:
    return lambda ctx: scan_view(view, ctx, rules=frozenset(rules))


# --- one check for each rule ----------------------------------------------------------------------


def test_a_rule_that_is_not_wanted_costs_no_check() -> None:
    view = make_view("", "notes.txt")
    assert reads(of_scan(view, set())) == 0


def test_each_wanted_rule_is_preceded_by_one_check() -> None:
    """A blank text has no line for the rules to ask about, so what is read is the runner's own."""
    view = make_view("", "notes.txt")
    assert reads(of_scan(view, {"SCAN-EXEC-001"})) == 1
    ids = {"SCAN-EXEC-001", "SCAN-EXEC-004", "SCAN-EXEC-005", "SCAN-PLAT-001"}
    assert reads(of_scan(view, ids)) == 4
    assert reads(lambda ctx: scan_view(view, ctx, without=frozenset(ids))) > 4


# --- the frontmatter and the syntax tree ----------------------------------------------------------


def test_the_frontmatter_of_a_skill_file_is_preceded_by_a_check_and_other_files_have_none() -> None:
    view = make_view("", SKILL)
    nothing = {"SCAN-EXEC-001"}
    assert reads(of_scan(view, nothing)) == 1 + 1
    assert reads(of_scan(make_view("", "notes.txt"), nothing)) == 1


def test_the_syntax_tree_is_preceded_by_a_check() -> None:
    view = FileView.of("scripts/a.py", "", surface="code", executable=True)
    expected = 1 + reads(lambda ctx: scan_python(view, ctx))
    assert reads(of_scan(view, {"SCAN-EXEC-002"})) == expected


def test_the_decode_calls_of_a_code_file_are_preceded_by_a_check() -> None:
    view = FileView.of("scripts/a.js", "x = 1\n", surface="code", executable=True)
    rule = reads(lambda ctx: exec_003(view, ctx))
    calls = reads(lambda ctx: decode_calls(view, ctx))
    assert reads(of_scan(view, {"SCAN-EXEC-003"})) == (1 + rule) + (1 + calls)


def test_a_file_that_is_not_code_has_no_decode_calls_to_ask_about() -> None:
    view = make_view("x = 1\n", "a.md")
    rule = reads(lambda ctx: exec_003(view, ctx))
    assert reads(of_scan(view, {"SCAN-EXEC-003"})) == 1 + rule


# --- the passes over text that is not a file of its own -------------------------------------------


def test_the_blob_pass_is_preceded_by_a_check() -> None:
    view = make_view("x\n", "notes.txt")
    rule = reads(lambda ctx: inj_006(view, ctx))
    pass_ = reads(lambda ctx: blobs(view, ctx))
    assert reads(of_scan(view, {"SCAN-INJ-006"})) == (1 + rule) + (1 + pass_)


def test_the_tag_pass_is_preceded_by_a_check_for_each_line_that_hides_text() -> None:
    hiding = make_view("a" + tags_of("hello") + "\nb" + tags_of("world") + "\nplain\n", "notes.txt")
    rule = reads(lambda ctx: inj_002(hiding, ctx))
    assert reads(of_scan(hiding, {"SCAN-INJ-002"})) == (1 + rule) + 2


def test_a_line_with_no_hidden_text_is_not_asked_about() -> None:
    plain = make_view("accented café\nplain\n", "notes.txt")
    rule = reads(lambda ctx: inj_002(plain, ctx))
    assert reads(of_scan(plain, {"SCAN-INJ-002"})) == 1 + rule


def test_the_command_pass_is_preceded_by_a_check() -> None:
    view = make_view("# Demo\nnothing here\n", SKILL)
    rule = reads(lambda ctx: dyn_001(view, ctx))
    assert reads(of_scan(view, {"SCAN-DYN-001"})) == 1 + (1 + rule) + 1


def test_the_command_pass_is_not_made_for_a_file_that_is_not_a_skill_file() -> None:
    view = make_view("# Demo\nnothing here\n", "notes.md")
    rule = reads(lambda ctx: dyn_001(view, ctx))
    assert reads(of_scan(view, {"SCAN-DYN-001"})) == 1 + rule


# --- one check for each rule that reads decoded text ----------------------------------------------


def test_each_rule_that_reads_decoded_text_is_preceded_by_a_check() -> None:
    hidden = make_view("a" + tags_of("hello") + "\n", "notes.txt")
    decoded = make_view("hello\n", "notes.txt")
    base = reads(of_scan(hidden, {"SCAN-INJ-002"}))
    with_rule = reads(of_scan(hidden, {"SCAN-INJ-002", "SCAN-EXEC-001"}))
    on_file = reads(lambda ctx: exec_001(hidden, ctx))
    on_text = reads(lambda ctx: exec_001(decoded, ctx))
    assert with_rule - base == (1 + on_file) + (1 + on_text)


def test_each_rule_that_reads_a_blob_is_preceded_by_a_check() -> None:
    view = make_view(injection_blob() + "\n", "notes.txt")
    decoded = make_view(INJECTION * 3, "notes.txt")
    base = reads(of_scan(view, {"SCAN-INJ-006"}))
    with_rule = reads(of_scan(view, {"SCAN-INJ-006", "SCAN-EXEC-004"}))
    on_file = reads(lambda ctx: exec_004(view, ctx))
    on_text = reads(lambda ctx: exec_004(decoded, ctx))
    assert with_rule - base == (1 + on_file) + (1 + on_text)


def test_each_rule_that_reads_a_load_time_command_is_preceded_by_a_check() -> None:
    view = make_view("# Demo\n!`id`\n", SKILL)
    rescan = FileView.of(SKILL, "id", surface="code", executable=True)
    base = reads(of_scan(view, {"SCAN-DYN-001"}))
    with_rule = reads(of_scan(view, {"SCAN-DYN-001", "SCAN-EXEC-005"}))
    on_file = reads(lambda ctx: exec_005(view, ctx))
    on_command = reads(lambda ctx: exec_005(rescan, ctx))
    assert with_rule - base == (1 + on_file) + (1 + on_command)

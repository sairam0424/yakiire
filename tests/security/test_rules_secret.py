"""SCAN-SECRET-001 (S12 5.3, decision D-S12-12): a line is a hit when the redaction layer would
change it, and the finding shows `<redacted>` and nothing else.

The check is `ScanOptions.secret_check` (the real one asks `core.redact`), run on one window of at
most 20,000 characters at a time, so the redactor's own input limit is never reached. A scan that
has no check, or whose check fails, cannot say a file holds no secret: the rule raises
`SecretRuleUnavailable` and the scan reports itself incomplete (reason `secret_rule_unavailable`)
rather than pass. Every token here is assembled at run time; none is written in a file.
"""

import dataclasses
from collections.abc import Callable
from typing import Final

import pytest

from tests.core.redact_helpers import SHAPED_SECRETS, github_token
from tests.security.code_helpers import ctx_of, make_options
from tests.security.rule_helpers import StepClock, make_ctx, make_view, places
from yakiire.core import redact
from yakiire.core.errors import YakiireError
from yakiire.security.errors import SecurityError
from yakiire.security.models import (
    LINE_WINDOW,
    MAX_FINDINGS,
    WINDOW_OVERLAP,
    ScanOptions,
    Severity,
    redact_secret_check,
)
from yakiire.security.rules.secret import (
    REASON_UNAVAILABLE,
    REDACTED_EXCERPT,
    SecretRuleUnavailable,
    secret_001,
)
from yakiire.security.rules.view import line_digest
from yakiire.security.text import DeadlineExpired, iter_windows

SECRET_001: Final = "SCAN-SECRET-001"


class Recorder:
    """A secret check that notes what it was asked and says yes to a window with `needle`."""

    def __init__(self, needle: str = "HIT") -> None:
        self.needle = needle
        self.asked: list[str] = []

    def __call__(self, window: str) -> bool:
        self.asked.append(window)
        return self.needle in window


def run(text: str, check: Callable[[str], bool], rel: str = "notes.md") -> list[tuple[int, int]]:
    ctx = ctx_of(make_options(secret_check=check))
    return [(f.line, f.col) for f in secret_001(make_view(text, rel), ctx)]


# --- with the real check ---------------------------------------------------------------------


def test_a_line_with_a_token_is_a_high_finding_that_shows_only_the_marker() -> None:
    token = github_token()
    line = f"Use the token {token} for the API."
    view = make_view(f"# Notes\n{line}\n", "references/notes.md")
    (found,) = secret_001(view, make_ctx())
    assert (found.rule_id, found.severity, found.confidence) == (SECRET_001, Severity.HIGH, 0.9)
    assert (found.line, found.col) == (2, 1)
    assert found.excerpt == "<redacted>" == REDACTED_EXCERPT
    assert (found.file, found.surface, found.executable, found.note) == (
        "references/notes.md",
        "instruction",
        False,
        "",
    )
    assert found.line_digest == line_digest(line)
    assert token not in repr(found)
    assert token not in str(dataclasses.asdict(found))


@pytest.mark.parametrize("shape", sorted(SHAPED_SECRETS))
def test_every_shape_the_redaction_layer_knows_is_a_finding(shape: str) -> None:
    secret = SHAPED_SECRETS[shape]()
    (found,) = secret_001(make_view(f"key = {secret}\n"), make_ctx())
    assert found.excerpt == REDACTED_EXCERPT
    assert secret not in repr(found)


def test_prose_and_code_without_a_secret_give_nothing() -> None:
    text = "# Demo\n1. Run the tests.\nhome = os.environ['HOME']\nsee the ssh docs\n\n"
    assert secret_001(make_view(text), make_ctx()) == ()


def test_the_default_check_is_the_one_that_asks_the_redaction_layer() -> None:
    assert ScanOptions().secret_check is redact_secret_check
    token = github_token()
    assert redact_secret_check(f"x {token}") is True
    assert redact_secret_check("nothing here") is False


def test_a_token_far_into_a_long_line_is_found_at_the_start_of_its_window() -> None:
    token = github_token()
    line = "x " * 15_000 + token
    (found,) = secret_001(make_view(line), make_ctx())
    assert (found.line, found.col) == (1, LINE_WINDOW - WINDOW_OVERLAP + 1)
    assert token not in repr(found)


def test_a_line_longer_than_the_input_limit_of_the_redactor_is_no_false_hit() -> None:
    """Above `MAX_INPUT_CHARS` the redactor answers with an oversize marker, which reads as a
    change; the windows keep every call far below it."""
    assert LINE_WINDOW < redact.MAX_INPUT_CHARS
    line = "a" * (redact.MAX_INPUT_CHARS + 1_000)
    assert secret_001(make_view(line), make_ctx()) == ()


# --- the windows -----------------------------------------------------------------------------


def test_a_line_of_one_window_is_one_call_with_the_whole_line() -> None:
    check = Recorder()
    line = "a" * LINE_WINDOW
    assert run(f"{line}\n", check) == []
    assert check.asked == [line]


def test_a_longer_line_is_asked_in_overlapping_windows_of_at_most_20000_characters() -> None:
    check = Recorder()
    line = "a" * (LINE_WINDOW + 1)
    assert run(line, check) == []
    assert check.asked == [line[start:end] for start, end in iter_windows(line)]
    assert [len(window) for window in check.asked] == [LINE_WINDOW, WINDOW_OVERLAP + 1]


def test_no_window_of_a_very_long_line_is_longer_than_the_limit() -> None:
    check = Recorder()
    run("b" * 2_100_000, check)
    assert len(check.asked) > 100
    assert max(len(window) for window in check.asked) == LINE_WINDOW


def test_a_hit_in_the_first_window_is_at_column_1_and_stops_the_line() -> None:
    check = Recorder()
    line = "a" * 15_000 + "HIT" + "a" * 20_000
    assert run(line, check) == [(1, 1)]
    assert len(check.asked) == 1


def test_a_hit_in_a_later_window_is_at_the_start_of_that_window() -> None:
    check = Recorder()
    line = "a" * 24_000 + "HIT" + "a" * 100
    assert run(line, check) == [(1, LINE_WINDOW - WINDOW_OVERLAP + 1)]
    assert len(check.asked) == 2


def test_a_secret_across_the_end_of_a_window_lies_whole_in_the_next_one() -> None:
    check = Recorder()
    line = "a" * (LINE_WINDOW - 1) + "HIT" + "a" * 100
    assert run(line, check) == [(1, LINE_WINDOW - WINDOW_OVERLAP + 1)]


def test_each_line_with_a_hit_is_one_finding_in_the_order_of_the_file() -> None:
    check = Recorder()
    assert run("a\nHIT one\nb\nHIT HIT\nc\n", check) == [(2, 1), (4, 1)]


def test_an_empty_line_is_not_asked_and_a_line_of_blanks_is() -> None:
    check = Recorder("")
    assert run("\n \n\t\nx\n\n", check) == [(2, 1), (3, 1), (4, 1)]
    assert check.asked == [" ", "\t", "x"]


def test_a_text_without_a_line_is_not_asked() -> None:
    check = Recorder("")
    assert run("", check) == []
    assert check.asked == []


def test_the_findings_are_cut_at_the_cap() -> None:
    found = run("HIT\n" * (MAX_FINDINGS + 5), Recorder())
    assert len(found) == MAX_FINDINGS
    assert found[-1] == (MAX_FINDINGS, 1)


def test_the_note_the_surface_and_the_executable_flag_of_the_view_are_kept() -> None:
    view = make_view("HIT", "scripts/a.sh", surface="code", executable=True, note="decoded")
    (found,) = secret_001(view, ctx_of(make_options(secret_check=Recorder())))
    assert (found.file, found.surface, found.executable, found.note) == (
        "scripts/a.sh",
        "code",
        True,
        "decoded",
    )


def test_the_excerpt_is_the_marker_whatever_the_line_says() -> None:
    view = make_view("HIT <script>alert(1)</script> \u202e")
    (found,) = secret_001(view, ctx_of(make_options(secret_check=Recorder())))
    assert found.excerpt == "<redacted>"


def test_the_marker_is_the_one_the_redaction_layer_writes() -> None:
    assert REDACTED_EXCERPT == redact.REDACTED


# --- a check that cannot run -------------------------------------------------------------------


def test_no_check_at_all_is_an_unavailable_rule_whatever_the_text() -> None:
    ctx = ctx_of(make_options(no_secret_check=True))
    for text in ("", "plain text\n", "key = value\n"):
        with pytest.raises(SecretRuleUnavailable):
            secret_001(make_view(text), ctx)


def test_the_error_is_a_scanner_error_with_the_reason_the_report_names() -> None:
    assert REASON_UNAVAILABLE == "secret_rule_unavailable"
    assert issubclass(SecretRuleUnavailable, SecurityError)
    assert issubclass(SecretRuleUnavailable, YakiireError)
    with pytest.raises(SecretRuleUnavailable) as raised:
        secret_001(make_view("x"), ctx_of(make_options(no_secret_check=True)))
    assert raised.value.reason == REASON_UNAVAILABLE
    assert raised.value.exit_code == 2
    assert str(raised.value) == "secret_rule_unavailable: no check was given"


def test_a_check_that_fails_makes_the_rule_unavailable_and_keeps_the_cause() -> None:
    def broken(window: str) -> bool:
        raise ImportError(f"cannot load the redactor for {window}")

    ctx = ctx_of(make_options(secret_check=broken))
    with pytest.raises(SecretRuleUnavailable) as raised:
        secret_001(make_view("a line with a secret-looking value\n"), ctx)
    assert isinstance(raised.value.__cause__, ImportError)
    assert raised.value.reason == REASON_UNAVAILABLE
    assert str(raised.value) == "secret_rule_unavailable: the check failed with ImportError"


@pytest.mark.parametrize("error", [RuntimeError, ValueError, OSError, RecursionError, MemoryError])
def test_any_failure_of_the_check_is_the_same_unavailable_rule(error: type[Exception]) -> None:
    def broken(window: str) -> bool:
        raise error("boom")

    with pytest.raises(SecretRuleUnavailable):
        secret_001(make_view("x"), ctx_of(make_options(secret_check=broken)))


def test_the_message_of_the_error_holds_neither_the_line_nor_the_message_of_the_cause() -> None:
    token = github_token()

    def broken(window: str) -> bool:
        raise RuntimeError(f"failed on {window}")

    with pytest.raises(SecretRuleUnavailable) as raised:
        secret_001(make_view(f"key {token}"), ctx_of(make_options(secret_check=broken)))
    assert token not in str(raised.value)
    assert token not in repr(raised.value)
    assert "failed on" not in str(raised.value)


def test_a_failure_part_way_through_gives_no_findings() -> None:
    def second_fails(window: str) -> bool:
        if "second" in window:
            raise RuntimeError("boom")
        return "HIT" in window

    ctx = ctx_of(make_options(secret_check=second_fails))
    with pytest.raises(SecretRuleUnavailable):
        secret_001(make_view("HIT first\nsecond\nHIT third\n"), ctx)


def test_an_interrupt_is_not_hidden_as_an_unavailable_rule() -> None:
    def interrupted(window: str) -> bool:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        secret_001(make_view("x"), ctx_of(make_options(secret_check=interrupted)))


def test_a_check_that_says_yes_to_everything_is_a_finding_on_every_non_empty_line() -> None:
    assert run("a\n\nb\n", lambda window: True) == [(1, 1), (3, 1)]


# --- the clock -----------------------------------------------------------------------------------


def test_the_clock_is_asked_before_each_window_of_each_line() -> None:
    options = make_options(secret_check=Recorder(), clock=StepClock(1.0), budget_s=3.5)
    with pytest.raises(DeadlineExpired):
        secret_001(make_view("a\nb\nc\nd\n"), ctx_of(options))
    ok = make_options(secret_check=Recorder(), clock=StepClock(1.0), budget_s=3.5)
    assert secret_001(make_view("a\nb\nc\n"), ctx_of(ok)) == ()


def test_the_clock_is_asked_before_each_window_of_a_long_line() -> None:
    options = make_options(secret_check=Recorder(), clock=StepClock(1.0), budget_s=1.5)
    with pytest.raises(DeadlineExpired):
        secret_001(make_view("a" * (LINE_WINDOW + 1)), ctx_of(options))


def test_an_unavailable_check_is_reported_before_the_clock_is_asked() -> None:
    options = make_options(no_secret_check=True, clock=StepClock(1.0), budget_s=0.5)
    with pytest.raises(SecretRuleUnavailable):
        secret_001(make_view("a"), ctx_of(options))


def test_places_of_the_findings_are_in_line_order() -> None:
    found = secret_001(make_view("a\nHIT\n"), ctx_of(make_options(secret_check=Recorder())))
    assert places(found) == [(SECRET_001, 2, 1)]

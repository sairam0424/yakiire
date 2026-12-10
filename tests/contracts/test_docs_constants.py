"""The numbers and defaults the README states about scoring, modes and options, read from the code.

`test_docs_numbers.py` does this for the caps and the counts. Here are the rest: what each severity
is worth, the weights of the findings of one rule, the factor for an executable component, the
bands and their floors, the length of the reason in a suppression comment, the file modes, how
many bytes decide what a file is, and the defaults of the options. Each phrase is built from the
constant that sets the number (or, for the reason, from the pattern that checks it), so a code
change without its sentence, and a sentence changed without the code, are both red tests. The
words that stand for a weight are a table here: a weight with no word is a failure that says so.
"""

import re
from fractions import Fraction
from typing import Final

import pytest
import typer.core

from tests.contracts.test_docs_behaviour import STATE_FOLDER_MODE
from tests.contracts.test_docs_scoped import (
    CHANGELOG,
    CLEAN,
    LINT,
    README,
    SCAN,
    SECURITY,
    Scoped,
    check,
    in_bullet,
    in_section,
)
from tests.contracts.test_docs_support import command_at
from yakiire.core.lint.commands import DEFAULT_TIER
from yakiire.core.lint.models import DEFAULT_TARGETS
from yakiire.core.safeio import PRIVATE_FILE_MODE
from yakiire.core.skillfmt.ignore_grammar import IGNORE_RE
from yakiire.security.classify import HEAD_BYTES
from yakiire.security.models import SEVERITY_POINTS, Recommendation, Severity
from yakiire.security.score import (
    CAUTION_MAX,
    EXECUTABLE_FACTOR,
    MAX_SCORE,
    MIN_WITH_CRITICAL,
    MIN_WITH_HIGH,
    RULE_WEIGHTS,
    SAFE_MAX,
    band,
)

REASON_BOUNDS: Final = re.compile(r'\[\^"\]\{(\d+),(\d+)\}')
CHANGELOG_SCAN_START: Final = "- `yakiire scan skill`, `yakiire scan plugin`"
CHANGELOG_LINT_START: Final = "- `yakiire lint check PATH...`:"
WEIGHT_WORDS: Final = {
    Fraction(1): "in full",
    Fraction(1, 2): "by a half",
    Fraction(1, 4): "by a quarter",
}
SECURITY_WEIGHT_WORDS: Final = {
    Fraction(1): "1",
    Fraction(1, 2): "a half",
    Fraction(1, 4): "a quarter",
}
SEVERITIES: Final = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
OCTAL_WIDTH: Final = 4


def _words(table: dict[Fraction, str]) -> list[str]:
    """The word of each weight of the code; a weight the table has no word for fails the test."""
    unknown = [weight for weight in RULE_WEIGHTS if weight not in table]
    assert not unknown, f"the documents have no word for the weight(s) {unknown}"
    return [table[weight] for weight in RULE_WEIGHTS]


def _mode(mode: int) -> str:
    return f"{mode:0{OCTAL_WIDTH}o}"


def _reason_bounds() -> tuple[int, int]:
    found = REASON_BOUNDS.findall(IGNORE_RE.pattern)
    assert len(found) == 1, IGNORE_RE.pattern
    low, high = found[0]
    return int(low), int(high)


def _default_of(words: tuple[str, ...], name: str) -> str:
    """The default of the option `name` of a command, as a word."""
    for param in command_at(*words).params:
        if isinstance(param, typer.core.TyperOption) and param.name == name:
            return str(getattr(param.default, "value", param.default))
    raise AssertionError(f"{' '.join(words)} has no option {name!r}")


def _switch_off_spelling(words: tuple[str, ...], name: str) -> str:
    """The spelling that turns the switch `name` off, after checking that off is its default."""
    for param in command_at(*words).params:
        if isinstance(param, typer.core.TyperOption) and param.name == name:
            assert param.default is False, f"{name} does not default to off"
            return param.secondary_opts[0]
    raise AssertionError(f"{' '.join(words)} has no option {name!r}")


def _points() -> str:
    return ", ".join(f"{severity.value} {SEVERITY_POINTS[severity]}" for severity in SEVERITIES)


def _scoring() -> tuple[Scoped, ...]:
    low, high = _reason_bounds()
    return (
        in_section(
            README,
            SCAN,
            f"Each finding is worth its severity ({_points()}) times its confidence, and times "
            f"{float(EXECUTABLE_FACTOR)} when it sits in an executable component; the findings "
            f"of one rule count {', '.join(_words(WEIGHT_WORDS))}, and then not at all, the "
            "largest first",
            "the points of a severity, the factor and the weights of one rule",
        ),
        in_section(
            README,
            SCAN,
            f"The score is 0 to {MAX_SCORE}: 0 to {SAFE_MAX} is `SAFE`, {SAFE_MAX + 1} to "
            f"{CAUTION_MAX} is `CAUTION`, {CAUTION_MAX + 1} and above is `DO_NOT_INSTALL` (at "
            f"least {MIN_WITH_CRITICAL} with a critical finding and at least {MIN_WITH_HIGH} "
            "with a high one)",
            "the bands of the score and their floors",
        ),
        in_section(
            SECURITY,
            CLEAN,
            f"(the findings of a rule weigh {', '.join(_words(SECURITY_WEIGHT_WORDS))}, then "
            "nothing, the largest first)",
            "the weights of the findings of one rule",
        ),
        in_bullet(
            CHANGELOG,
            CHANGELOG_SCAN_START,
            f"a score of 0 to {MAX_SCORE}, the bands `SAFE`, `CAUTION` and `DO_NOT_INSTALL`",
            "the range and the bands of the score",
        ),
        in_section(
            README,
            LINT,
            f"(a rule id, and a reason of {low} to {high} characters)",
            "the length of the reason of a suppression comment",
        ),
    )


def _modes_and_bytes() -> tuple[Scoped, ...]:
    return (
        in_section(
            README,
            LINT,
            f"the file is private (mode {_mode(PRIVATE_FILE_MODE)}), replaced atomically",
            "the mode of the --output file",
        ),
        in_section(
            README,
            LINT,
            f"the folder is created, with mode {_mode(STATE_FOLDER_MODE)}, only then",
            "the mode of the state folder",
        ),
        in_section(
            SECURITY,
            "What yakiire does with your data",
            f"(a private file, mode {_mode(PRIVATE_FILE_MODE)}, replaced atomically",
            "the mode of the --output file",
        ),
        in_section(
            SECURITY,
            "What yakiire does with your data",
            f"the folder is created with mode {_mode(STATE_FOLDER_MODE)} on first use",
            "the mode of the state folder",
        ),
        in_bullet(
            CHANGELOG,
            CHANGELOG_LINT_START,
            "`--output FILE` (a private file, replaced atomically;",
            "the --output file is private",
        ),
        in_section(
            README,
            SCAN,
            f"and decides from the first {HEAD_BYTES} bytes what each one is",
            "the bytes that decide what a file is",
        ),
    )


def _defaults() -> tuple[Scoped, ...]:
    targets = " and ".join(f"`{target}`" for target in DEFAULT_TARGETS)
    return (
        in_section(
            README,
            LINT,
            f"`--tier {DEFAULT_TIER}` (the default)",
            "the default tier",
        ),
        in_section(
            README,
            LINT,
            f"{targets} by default",
            "the default targets",
        ),
        in_section(
            README,
            LINT,
            f"with the default `--fail-on {_default_of(('lint', 'check'), 'fail_on')}`",
            "the default --fail-on of lint",
        ),
        in_section(
            README,
            SCAN,
            f"`{_default_of(('scan', 'skill'), 'fail_on')}` by default, so a `CAUTION` result "
            "still exits 0",
            "the default --fail-on of scan",
        ),
        *(
            in_section(
                README,
                LINT,
                f"(`{_switch_off_spelling(('lint', 'check'), name)}` is the default)",
                f"{name} is off by default",
            )
            for name in ("record", "claude_validate")
        ),
    )


ALL: Final = (*_scoring(), *_modes_and_bytes(), *_defaults())


@pytest.mark.parametrize("claim", ALL, ids=lambda claim: f"{claim.document}: {claim.why}")
def test_each_number_of_the_documents_is_the_number_of_the_code(claim: Scoped) -> None:
    assert check((claim,)) == []


def test_the_phrases_are_built_from_the_code_for_every_document() -> None:
    assert {claim.document for claim in ALL} == {README, CHANGELOG, SECURITY}
    assert len(ALL) >= 14


# --- what the constants mean, put to the functions that use them ----------------------------------


@pytest.mark.parametrize(
    ("score", "recommendation"),
    [
        (0, Recommendation.SAFE),
        (SAFE_MAX, Recommendation.SAFE),
        (SAFE_MAX + 1, Recommendation.CAUTION),
        (CAUTION_MAX, Recommendation.CAUTION),
        (CAUTION_MAX + 1, Recommendation.DO_NOT_INSTALL),
        (MAX_SCORE, Recommendation.DO_NOT_INSTALL),
    ],
)
def test_the_edges_of_the_bands_are_where_the_readme_puts_them(
    score: int, recommendation: Recommendation
) -> None:
    assert band(score).recommendation is recommendation


def test_the_floor_of_a_critical_finding_is_the_first_score_of_do_not_install() -> None:
    assert MIN_WITH_CRITICAL == CAUTION_MAX + 1
    assert MIN_WITH_HIGH == SAFE_MAX + 1


def test_the_weights_of_one_rule_are_one_then_less_each_time() -> None:
    assert list(RULE_WEIGHTS) == sorted(RULE_WEIGHTS, reverse=True)
    assert RULE_WEIGHTS[0] == 1 and len(RULE_WEIGHTS) == len(WEIGHT_WORDS)


def test_the_reason_of_a_suppression_comment_is_accepted_at_its_edges_and_refused_beyond() -> None:
    low, high = _reason_bounds()

    def comment(length: int) -> str:
        return f'<!-- yakiire:ignore SK-WF-002 reason="{"r" * length}" -->'

    assert IGNORE_RE.fullmatch(comment(low)) and IGNORE_RE.fullmatch(comment(high))
    assert not IGNORE_RE.fullmatch(comment(low - 1))
    assert not IGNORE_RE.fullmatch(comment(high + 1))


def test_a_weight_with_no_word_is_a_failure_that_names_the_weight() -> None:
    assert _words(WEIGHT_WORDS) == ["in full", "by a half", "by a quarter"]
    with pytest.raises(AssertionError, match="no word for the weight"):
        _words({Fraction(1): "in full"})


def test_a_mode_is_written_as_four_octal_digits() -> None:
    assert _mode(0o600) == "0600" and _mode(0o700) == "0700"


def test_a_switch_is_turned_off_by_its_negative_spelling_and_an_option_that_is_not_one_fails() -> (
    None
):
    assert _switch_off_spelling(("lint", "check"), "record") == "--no-record"
    with pytest.raises(AssertionError, match="does not default to off"):
        _switch_off_spelling(("lint", "check"), "fail_on")
    with pytest.raises(AssertionError, match="has no option"):
        _switch_off_spelling(("lint", "check"), "no_such_option")

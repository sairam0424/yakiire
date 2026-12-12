"""core.stats.cohen_kappa: the spec vectors, exact references, properties, the refusals.

New file (wave B1, lane S, step 4). Oracle policy is OD11: literal vectors from the build spec and
references derived here from the confusion matrix without the formula under test, no scipy,
statsmodels, numpy or scikit-learn.

Every test reaches the module through ``_kappa`` and ``_wilson``, which import it at call time, so
a missing module is a counted failure and not a collection error.

Cohen's kappa of two raters over the same items is (p_o - p_e) / (1 - p_e): p_o is the share of
items they label alike and p_e the share they would label alike by chance given each rater's own
label frequencies (S08 5.3, 5.11). The labels are strings, any number of them (the calibration gate
uses the three classes pass, fail and unknown).

Where the vectors come from:

* the 2x2 matrix [[20, 5], [10, 15]] gives 0.4: S08 section 6 and PROBE-05 line 14;
* the two calibration matrices and their agreement, Wilson lower end and kappa: S08 section 6
  lines 429 and 430-431;
* the scikit-learn documentation example 0.6875: the spec prints only the value. The two label
  lists below are RECONSTRUCTED, copied from the research note eval-statistics-28, and the value is
  re-derived by hand (n = 5, p_o = 4/5, p_e = 9/25, kappa = 11/16). It is NOT confirmed against
  scikit-learn: that library is not installed here and OD11 keeps it out of the tests.

Decisions pinned here (PLAN-B1 OD10): empty or unequal-length input raises ValueError, and so does
the 0/0 case in which both raters gave every item one and the same label (p_e = 1): the S08
calibration gate treats a kappa that is not computable as a failed gate. The result is one
correctly rounded quotient of two integers, so the exact properties below (symmetry, renaming,
reordering, 1.0 for equal lists) hold without a tolerance.
"""

import re
from collections.abc import Sequence
from fractions import Fraction
from itertools import product

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

TOLERANCE = 1e-4  # BUILD-SPEC 8 criterion 7: vectors at 1e-4
LABELS = ("pass", "fail", "unknown", "other")
PROPERTY_SETTINGS = settings(max_examples=300, deadline=None)
EXACT_SWEEP_MAX_LENGTH_THREE_LABELS = 4
EXACT_SWEEP_MAX_LENGTH_TWO_LABELS = 6
PROPERTY_SWEEP_MAX_LENGTH = 5
GATE_KAPPA = 0.60  # S08 5.11: gate_passed needs kappa >= 0.60
MIN_COPYABLE_LABEL_LENGTH = 2  # CPython keeps one object per one-character string

Matrix = list[list[int]]


def _kappa(a: Sequence[str], b: Sequence[str]) -> float:
    from yakiire.core.stats import cohen_kappa

    return cohen_kappa(a, b)


def _wilson(k: float, n: int) -> tuple[float, float]:
    from yakiire.core.stats import wilson_interval

    return wilson_interval(k, n)


# ---- helpers: expand a confusion matrix, and a reference that does not use the module ----


def _expand(matrix: Sequence[Sequence[int]]) -> tuple[list[str], list[str]]:
    """Two label lists with this confusion matrix: rows are the labels of a, columns those of b."""
    cells = [
        (LABELS[row], LABELS[column], count)
        for row, counts in enumerate(matrix)
        for column, count in enumerate(counts)
    ]
    first = [row_label for row_label, _, count in cells for _ in range(count)]
    second = [column_label for _, column_label, count in cells for _ in range(count)]
    return first, second


def _matrix_of(a: Sequence[str], b: Sequence[str]) -> Matrix:
    """The confusion matrix of two label lists over LABELS (rows a, columns b)."""
    index = {label: position for position, label in enumerate(LABELS)}
    matrix = [[0] * len(LABELS) for _ in LABELS]
    for first, second in zip(a, b, strict=True):
        matrix[index[first]][index[second]] += 1
    return matrix


def _reference_kappa(matrix: Sequence[Sequence[int]]) -> Fraction | None:
    """(p_o - p_e) / (1 - p_e) from the matrix, in exact fractions; None when p_e is 1."""
    size = len(matrix)
    total = sum(sum(row) for row in matrix)
    observed = Fraction(sum(matrix[position][position] for position in range(size)), total)
    row_sums = [sum(row) for row in matrix]
    column_sums = [sum(row[column] for row in matrix) for column in range(size)]
    expected = sum(
        (Fraction(rows, total) * Fraction(columns, total))
        for rows, columns in zip(row_sums, column_sums, strict=True)
    )
    if expected == 1:
        return None
    return (observed - expected) / (1 - expected)


def _agreement(a: Sequence[str], b: Sequence[str]) -> float:
    return sum(1 for first, second in zip(a, b, strict=True) if first == second) / len(a)


# (confusion matrix, kappa): the three matrices of the spec.
WIKIPEDIA = [[20, 5], [10, 15]]
CALIBRATION_A = [[40, 7], [8, 45]]
CALIBRATION_B = [[38, 10], [10, 42]]

# The scikit-learn documentation example, reconstructed (see the module docstring).
SKLEARN_Y1 = ["negative", "positive", "negative", "neutral", "positive"]
SKLEARN_Y2 = ["negative", "positive", "negative", "neutral", "negative"]

CONFUSION_MATRICES = st.integers(min_value=2, max_value=4).flatmap(
    lambda size: st.lists(
        st.lists(st.integers(min_value=0, max_value=60), min_size=size, max_size=size),
        min_size=size,
        max_size=size,
    ).filter(lambda matrix: sum(sum(row) for row in matrix) > 0)
)

THREE_LABELS = st.sampled_from(LABELS[:3])
PAIRED_LABELS = st.integers(min_value=1, max_value=40).flatmap(
    lambda length: st.tuples(
        st.lists(THREE_LABELS, min_size=length, max_size=length),
        st.lists(THREE_LABELS, min_size=length, max_size=length),
    )
)


def _is_not_computable(a: Sequence[str], b: Sequence[str]) -> bool:
    """Both raters used one and the same single label for every item."""
    return len(set(a)) == 1 and set(a) == set(b)


# ---- the spec vectors ----


def test_the_wikipedia_matrix_gives_a_kappa_of_0_4() -> None:
    first, second = _expand(WIKIPEDIA)
    assert len(first) == len(second) == 50
    assert _kappa(first, second) == pytest.approx(0.4, abs=TOLERANCE)


def test_calibration_a_gives_agreement_0_85_wilson_lower_end_0_7672_and_kappa_0_6993() -> None:
    first, second = _expand(CALIBRATION_A)
    assert len(first) == 100
    agreement = _agreement(first, second)
    assert agreement == pytest.approx(0.85, abs=TOLERANCE)
    lower, upper = _wilson(round(agreement * 100), 100)
    assert lower == pytest.approx(0.7672, abs=TOLERANCE)
    assert upper == pytest.approx(0.9069, abs=TOLERANCE)
    assert _kappa(first, second) == pytest.approx(0.6993, abs=TOLERANCE)


def test_calibration_b_gives_agreement_0_80_wilson_lower_end_0_7112_and_kappa_0_5994() -> None:
    first, second = _expand(CALIBRATION_B)
    assert len(first) == 100
    agreement = _agreement(first, second)
    assert agreement == pytest.approx(0.80, abs=TOLERANCE)
    lower, upper = _wilson(round(agreement * 100), 100)
    assert lower == pytest.approx(0.7112, abs=TOLERANCE)
    assert upper == pytest.approx(0.8666, abs=TOLERANCE)
    assert _kappa(first, second) == pytest.approx(0.5994, abs=TOLERANCE)


def test_the_kappa_part_of_the_gate_passes_calibration_a_and_fails_calibration_b() -> None:
    """S08 5.11 needs kappa >= 0.60: 0.6993 passes it and 0.5994 misses it by 0.0006."""
    kappa_a = _kappa(*_expand(CALIBRATION_A))
    kappa_b = _kappa(*_expand(CALIBRATION_B))
    assert kappa_a >= GATE_KAPPA
    assert kappa_b < GATE_KAPPA


def test_the_scikit_learn_documentation_example_gives_0_6875() -> None:
    """RECONSTRUCTED lists, not confirmed against scikit-learn; the value is re-derived by hand.

    n = 5, four agreements, label counts (negative 2, positive 2, neutral 1) against
    (negative 3, positive 1, neutral 1): p_o = 4/5, p_e = (2*3 + 2*1 + 1*1) / 25 = 9/25.
    """
    assert _kappa(SKLEARN_Y1, SKLEARN_Y2) == pytest.approx(0.6875, abs=TOLERANCE)
    assert _kappa(SKLEARN_Y1, SKLEARN_Y2) == 11 / 16


def test_the_exact_values_of_the_three_matrices_are_the_hand_derived_fractions() -> None:
    """Hand formula from the matrices: 2/5, 872/1247 and 187/312, each one rounded division."""
    assert _kappa(*_expand(WIKIPEDIA)) == 2 / 5
    assert _kappa(*_expand(CALIBRATION_A)) == 872 / 1247
    assert _kappa(*_expand(CALIBRATION_B)) == 187 / 312


def test_three_class_labels_give_the_hand_derived_value() -> None:
    """pass, fail, unknown: n = 100, 87 agreements, row and column sums (35, 30, 35) both."""
    matrix = [[30, 3, 2], [4, 25, 1], [1, 2, 32]]
    first, second = _expand(matrix)
    assert _kappa(first, second) == 107 / 133  # (100*87 - 3350) / (100*100 - 3350)
    assert _kappa(first, second) == pytest.approx(0.8045, abs=TOLERANCE)


def test_a_label_that_only_one_rater_uses_adds_nothing_to_the_chance_agreement() -> None:
    """a = x x y y, b = x x x z: two agreements, p_e = (2*3) / 16, so kappa = (8 - 6) / (16 - 6)."""
    assert _kappa(["x", "x", "y", "y"], ["x", "x", "x", "z"]) == 0.2
    assert _kappa(["x", "x", "x", "z"], ["x", "x", "y", "y"]) == 0.2


def test_the_result_is_a_float_even_at_the_exact_values() -> None:
    for first, second in [
        (["x", "y"], ["x", "y"]),
        (["x", "y"], ["y", "x"]),
        (["x", "x", "y", "y"], ["x", "y", "x", "y"]),
        (["x", "x", "y"], ["x", "y", "y"]),
    ]:
        assert type(_kappa(first, second)) is float


# ---- the closed forms ----


def test_equal_lists_with_two_labels_give_exactly_one() -> None:
    assert _kappa(["x", "y"], ["x", "y"]) == 1.0
    assert _kappa(["x", "x", "x", "y"], ["x", "x", "x", "y"]) == 1.0
    assert _kappa(list("aabbbcccc"), list("aabbbcccc")) == 1.0


def test_complete_disagreement_between_two_balanced_labels_gives_exactly_minus_one() -> None:
    assert _kappa(["x", "y"], ["y", "x"]) == -1.0
    assert _kappa(["x", "x", "y", "y"], ["y", "y", "x", "x"]) == -1.0


def test_agreement_that_chance_alone_explains_gives_exactly_zero() -> None:
    assert _kappa(["x", "x", "y", "y"], ["x", "y", "x", "y"]) == 0.0
    assert type(_kappa(["x", "x", "y", "y"], ["x", "y", "x", "y"])) is float


def test_two_constant_raters_with_different_labels_give_exactly_zero() -> None:
    """No agreement and no chance agreement: 0 / n^2, not the 0/0 of the refusal."""
    assert _kappa(["x", "x"], ["y", "y"]) == 0.0
    assert _kappa(["x"], ["y"]) == 0.0


@PROPERTY_SETTINGS
@given(
    length=st.integers(min_value=1, max_value=60),
    label=THREE_LABELS,
    other=st.lists(THREE_LABELS, min_size=60, max_size=60),
)
def test_a_rater_who_gives_every_item_one_label_gives_exactly_zero(
    length: int, label: str, other: list[str]
) -> None:
    constant = [label] * length
    varied = other[:length]
    if _is_not_computable(constant, varied):
        return
    assert _kappa(constant, varied) == 0.0
    assert _kappa(varied, constant) == 0.0


# ---- exact reference from the confusion matrix ----


@PROPERTY_SETTINGS
@given(matrix=CONFUSION_MATRICES)
def test_kappa_equals_the_exact_fraction_of_the_confusion_matrix(matrix: Matrix) -> None:
    first, second = _expand(matrix)
    expected = _reference_kappa(matrix)
    if expected is None:
        with pytest.raises(ValueError, match="not computable"):
            _kappa(first, second)
        return
    assert _kappa(first, second) == float(expected)


def test_large_counts_stay_exact() -> None:
    """100,000 items: the integer arithmetic loses nothing."""
    matrix = [[50_000, 10_000], [0, 40_000]]
    first, second = _expand(matrix)
    assert len(first) == 100_000
    expected = _reference_kappa(matrix)
    assert expected is not None
    assert _kappa(first, second) == float(expected)
    assert _kappa(first, second) == 0.8  # p_o = 0.9, p_e = 0.6 * 0.5 + 0.4 * 0.5 = 0.5


# ---- properties ----


@PROPERTY_SETTINGS
@given(pair=PAIRED_LABELS)
def test_kappa_is_symmetric_in_its_two_raters(pair: tuple[list[str], list[str]]) -> None:
    first, second = pair
    if _is_not_computable(first, second):
        with pytest.raises(ValueError, match="not computable"):
            _kappa(second, first)
        return
    assert _kappa(first, second) == _kappa(second, first)


@PROPERTY_SETTINGS
@given(pair=PAIRED_LABELS)
def test_kappa_stays_within_minus_one_and_one(pair: tuple[list[str], list[str]]) -> None:
    first, second = pair
    if _is_not_computable(first, second):
        return
    assert -1.0 <= _kappa(first, second) <= 1.0


@PROPERTY_SETTINGS
@given(labels=st.lists(THREE_LABELS, min_size=2, max_size=60).filter(lambda x: len(set(x)) >= 2))
def test_a_list_against_itself_with_at_least_two_labels_gives_exactly_one(
    labels: list[str],
) -> None:
    assert _kappa(labels, labels) == 1.0
    assert _kappa(labels, list(labels)) == 1.0


@PROPERTY_SETTINGS
@given(pair=PAIRED_LABELS, renaming=st.permutations(LABELS))
def test_kappa_does_not_change_when_every_label_is_renamed_the_same_way(
    pair: tuple[list[str], list[str]], renaming: list[str]
) -> None:
    first, second = pair
    if _is_not_computable(first, second):
        return
    rename = dict(zip(LABELS, renaming, strict=True))
    assert _kappa([rename[x] for x in first], [rename[x] for x in second]) == _kappa(first, second)


@PROPERTY_SETTINGS
@given(pair=PAIRED_LABELS, data=st.data())
def test_kappa_does_not_change_when_the_items_are_reordered_the_same_way(
    pair: tuple[list[str], list[str]], data: st.DataObject
) -> None:
    first, second = pair
    if _is_not_computable(first, second):
        return
    order = data.draw(st.permutations(range(len(first))))
    assert _kappa([first[i] for i in order], [second[i] for i in order]) == _kappa(first, second)


@PROPERTY_SETTINGS
@given(pair=PAIRED_LABELS)
def test_kappa_is_the_same_for_tuples_and_does_not_change_its_inputs(
    pair: tuple[list[str], list[str]],
) -> None:
    first, second = pair
    if _is_not_computable(first, second):
        return
    before = (list(first), list(second))
    result = _kappa(first, second)
    assert (first, second) == before
    assert _kappa(tuple(first), tuple(second)) == result


# ---- labels are compared by value, never by object identity ----


def _fresh(label: str) -> str:
    """An equal copy of ``label`` that is a different object: a join of two parts builds a new str.

    In production the two lists come from different places (the labels a judge's output is parsed
    into, and the human labels read from storage), so two equal labels are not the same object. A
    label of one character cannot be copied this way: CPython keeps a single object per character.
    """
    assert len(label) >= MIN_COPYABLE_LABEL_LENGTH
    middle = len(label) // 2
    return "".join([label[:middle], label[middle:]])


def _copies(labels: Sequence[str]) -> list[str]:
    return [_fresh(label) for label in labels]


def test_equal_labels_that_are_different_string_objects_agree() -> None:
    """Identical raters are 1.0 however the label strings were built (a == b, not a is b)."""
    names = ("pass", "fail", "unknown", "pass", "fail")
    first = _copies(names)
    second = _copies(names)
    for left, right in zip(first, second, strict=True):
        assert left == right
        assert left is not right  # the premise of this test: equal, and not the same object
    assert _kappa(first, second) == 1.0
    assert _kappa(second, first) == 1.0


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        # the reconstructed scikit-learn lists: 4 agreements of 5, p_e = 9/25
        (SKLEARN_Y1, SKLEARN_Y2, 11 / 16),
        # pass pass fail fail against pass fail fail fail: 3 of 4, E = 2*1 + 2*3 = 8, (12-8)/(16-8)
        (["pass", "pass", "fail", "fail"], ["pass", "fail", "fail", "fail"], 0.5),
        # no agreement at all must stay a disagreement for copies too
        (["pass", "fail"], ["fail", "pass"], -1.0),
    ],
)
def test_a_mixed_pair_of_separately_built_labels_gives_the_exact_fraction(
    first: list[str], second: list[str], expected: float
) -> None:
    left = _copies(first)
    right = _copies(second)
    agreeing = [(x, y) for x, y in zip(left, right, strict=True) if x == y]
    assert all(x is not y for x, y in agreeing)  # every agreeing pair is two distinct objects
    assert _kappa(left, right) == expected
    assert _kappa(right, left) == expected
    assert _kappa(left, right) == _kappa(first, second)


@PROPERTY_SETTINGS
@given(pair=PAIRED_LABELS)
def test_kappa_does_not_change_when_every_label_is_replaced_by_an_equal_copy(
    pair: tuple[list[str], list[str]],
) -> None:
    first, second = pair
    if _is_not_computable(first, second):
        return
    assert _kappa(_copies(first), _copies(second)) == _kappa(first, second)


# ---- exhaustive sweeps over every pair of short lists ----


def _pairs(labels: Sequence[str], length: int) -> list[tuple[list[str], list[str]]]:
    lists = [list(item) for item in product(labels, repeat=length)]
    return [(first, second) for first in lists for second in lists]


def _exact_sweep() -> tuple[int, int, list[tuple[list[str], list[str]]]]:
    """(pairs visited, pairs not computable, pairs where kappa differs from the exact fraction)."""
    visited = 0
    refused = 0
    wrong: list[tuple[list[str], list[str]]] = []
    for labels, longest in (
        (LABELS[:3], EXACT_SWEEP_MAX_LENGTH_THREE_LABELS),
        (LABELS[:2], EXACT_SWEEP_MAX_LENGTH_TWO_LABELS),
    ):
        for length in range(1, longest + 1):
            for first, second in _pairs(labels, length):
                visited += 1
                expected = _reference_kappa(_matrix_of(first, second))
                if expected is None:
                    refused += 1
                    if not _raises_not_computable(first, second):
                        wrong.append((first, second))
                elif _kappa(first, second) != float(expected):
                    wrong.append((first, second))
    return visited, refused, wrong


def _raises_not_computable(first: Sequence[str], second: Sequence[str]) -> bool:
    try:
        _kappa(first, second)
    except ValueError as error:
        return "not computable" in str(error)
    return False


def test_every_pair_of_short_lists_gives_the_exact_fraction_or_the_refusal() -> None:
    visited, refused, wrong = _exact_sweep()
    assert visited == sum(9**n for n in range(1, 5)) + sum(4**n for n in range(1, 7)) == 12_840
    assert refused == 3 * 4 + 2 * 6  # one constant list per label and length, both raters equal
    assert wrong == []


def test_every_pair_of_lists_up_to_five_items_keeps_the_basic_properties() -> None:
    """Range, symmetry, 1.0 only for equal lists, refusal only for equal constant lists."""
    broken: dict[str, list[tuple[list[str], list[str]]]] = {
        "range": [],
        "symmetry": [],
        "one iff equal": [],
        "refusal iff constant and equal": [],
    }
    visited = 0
    for length in range(1, PROPERTY_SWEEP_MAX_LENGTH + 1):
        for first, second in _pairs(LABELS[:3], length):
            visited += 1
            if _is_not_computable(first, second):
                if not _raises_not_computable(first, second):
                    broken["refusal iff constant and equal"].append((first, second))
                continue
            result = _kappa(first, second)
            if not -1.0 <= result <= 1.0:
                broken["range"].append((first, second))
            if result != _kappa(second, first):
                broken["symmetry"].append((first, second))
            if (result == 1.0) != (first == second):
                broken["one iff equal"].append((first, second))
    assert visited == sum(9**n for n in range(1, 6)) == 66_429
    assert broken == {name: [] for name in broken}


# ---- refusals (OD10): ValueError for unequal lengths, empty input and the 0/0 case ----


@pytest.mark.parametrize(
    ("first", "second", "lengths"),
    [
        (["x"], ["x", "y"], "1 and 2"),
        (["x", "y", "z"], [], "3 and 0"),
        ([], ["x"], "0 and 1"),
        (["x"] * 10, ["x"] * 9, "10 and 9"),
    ],
)
def test_lists_of_different_lengths_are_refused_and_the_message_names_both_lengths(
    first: list[str], second: list[str], lengths: str
) -> None:
    with pytest.raises(ValueError, match=rf"^a and b must be the same length, got {lengths}$"):
        _kappa(first, second)


def test_empty_lists_are_refused() -> None:
    with pytest.raises(ValueError, match=r"^a and b must not be empty$"):
        _kappa([], [])
    with pytest.raises(ValueError, match=r"^a and b must not be empty$"):
        _kappa((), ())


@pytest.mark.parametrize(
    ("first", "second"),
    [
        (["x"], ["x"]),
        (["pass"] * 100, ["pass"] * 100),
        (["unknown", "unknown"], ["unknown", "unknown"]),
    ],
)
def test_two_raters_with_one_and_the_same_label_for_every_item_are_refused(
    first: list[str], second: list[str]
) -> None:
    message = re.escape(
        "kappa is not computable: both raters gave every item the same single label"
        " (chance agreement is 1)"
    )
    with pytest.raises(ValueError, match=rf"^{message}$"):
        _kappa(first, second)


def test_the_refusals_never_echo_a_label() -> None:
    """Labels come from a judge and a human, so an error must not print them."""
    hostile = "\x1b[31mred\x1b[0m\nnext line"
    with pytest.raises(ValueError) as not_computable:
        _kappa([hostile] * 3, [hostile] * 3)
    with pytest.raises(ValueError) as unequal:
        _kappa([hostile], [hostile, hostile])
    for error in (not_computable.value, unequal.value):
        assert "\x1b" not in str(error)
        assert "red" not in str(error)
        assert "\n" not in str(error)


def test_unequal_lengths_are_reported_before_an_empty_list_is() -> None:
    with pytest.raises(ValueError, match="same length"):
        _kappa([], ["x"])


def test_labels_are_compared_as_plain_strings_and_never_evaluated_split_or_normalised() -> None:
    cyrillic_a = "\u0430"
    assert _kappa(["a b", "ab"], ["a b", "ab"]) == 1.0  # a space is part of the label
    assert _kappa(["a b", "ab"], ["ab", "a b"]) == -1.0  # "a b" and "ab" are two labels
    assert _kappa(["a", cyrillic_a], ["a", cyrillic_a]) == 1.0
    assert _kappa(["a", cyrillic_a], [cyrillic_a, "a"]) == -1.0  # Cyrillic a is a label of its own
    assert _kappa(["__import__('os')", "x"], ["__import__('os')", "x"]) == 1.0

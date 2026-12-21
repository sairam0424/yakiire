"""S05 pipeline M3, unit U2: `yakiire.dash.svg.sparkline`, a static inline chart."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.dash import support
from yakiire.dash.svg import sparkline

NAN = float("nan")
INF = float("inf")
POINTS_PATTERN = re.compile(r'<polyline points="([^"]*)"')
LABEL_PATTERN = re.compile(r'aria-label="([^"]*)"')


@pytest.fixture(autouse=True)
def _bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    support.bind(tmp_path, monkeypatch)


def _runs(svg: str) -> list[list[tuple[float, float]]]:
    """The polylines of `svg` as lists of (x, y)."""
    runs = []
    for text in POINTS_PATTERN.findall(svg):
        runs.append([(float(x), float(y)) for x, y in (pair.split(",") for pair in text.split())])
    return runs


def test_a_plain_series_is_one_polyline() -> None:
    svg = sparkline([1, 2, 3, 4], label="alpha")
    assert svg.startswith('<svg role="img" aria-label="alpha" viewBox="0 0 120 24"')
    assert svg.endswith("</svg>")
    assert svg.count("<polyline") == 1
    assert "n/a" not in svg
    (run,) = _runs(svg)
    assert len(run) == 4


def test_the_line_rises_with_the_values_and_fits_the_box() -> None:
    (run,) = _runs(sparkline([10, 20, 30], label="up", width=100, height=20))
    xs = [x for x, _ in run]
    ys = [y for _, y in run]
    assert xs == sorted(xs)
    assert ys == sorted(ys, reverse=True)  # a larger value is drawn higher, so with a smaller y
    assert min(xs) >= 0 and max(xs) <= 100
    assert min(ys) >= 0 and max(ys) <= 20
    assert ys[0] > ys[1] > ys[2]


def test_the_extremes_use_the_whole_height_but_stay_inside() -> None:
    (run,) = _runs(sparkline([0, 5, 10], label="x", width=60, height=30))
    assert run[0][1] == 29.0  # the low value, one pixel above the bottom
    assert run[2][1] == 1.0  # the high value, one pixel under the top
    assert run[1][1] == 15.0
    assert run[0][0] == 1.0 and run[2][0] == 59.0


@pytest.mark.parametrize("gap", [None, NAN, INF, -INF])
def test_a_gap_splits_the_line(gap: float | None) -> None:
    svg = sparkline([1, 2, gap, 4, 5, 6], label="gap")
    runs = _runs(svg)
    assert svg.count("<polyline") == 2
    assert [len(run) for run in runs] == [2, 3]
    assert "nan" not in svg.lower()
    assert "inf" not in svg.lower()


def test_gaps_at_the_ends_and_in_a_row_make_no_empty_runs() -> None:
    svg = sparkline([None, 1, 2, None, None, NAN, 3, 4, 5, INF], label="gaps")
    assert [len(run) for run in _runs(svg)] == [2, 3]


def test_a_run_of_one_value_is_a_dot() -> None:
    svg = sparkline([1, None, 2, None, 3], label="dots")
    runs = _runs(svg)
    assert len(runs) == 3
    for run in runs:
        assert len(run) == 2 and run[0] == run[1]
    assert 'stroke-linecap="round"' in svg


def test_a_single_value_is_one_dot_in_the_middle() -> None:
    (run,) = _runs(sparkline([7], label="one", width=100, height=20))
    assert run == [(50.0, 10.0), (50.0, 10.0)]


def test_a_flat_series_is_drawn_at_mid_height() -> None:
    (run,) = _runs(sparkline([5, 5, 5], label="flat", width=100, height=20))
    assert {y for _, y in run} == {10.0}
    assert len(run) == 3


@pytest.mark.parametrize("series", [[], [None], [None, None, None], [NAN, INF, -INF], (None, NAN)])
def test_no_data_gives_n_a_and_no_polyline(series: list[float | None]) -> None:
    svg = sparkline(series, label="empty", width=100, height=20)
    assert "<polyline" not in svg
    assert "<text" in svg and ">n/a</text>" in svg
    assert 'role="img"' in svg and 'aria-label="empty"' in svg
    assert 'viewBox="0 0 100 20"' in svg
    assert svg.endswith("</svg>")


def test_huge_values_do_not_overflow() -> None:
    svg = sparkline([-1e308, 1e308, 0.0], label="huge", width=100, height=20)
    (run,) = _runs(svg)
    ys = [y for _, y in run]
    assert ys[0] == 19.0 and ys[1] == 1.0
    assert all(0 <= y <= 20 for y in ys)
    assert "nan" not in svg.lower() and "inf" not in svg.lower()


def test_an_int_beyond_the_float_range_is_a_gap() -> None:
    svg = sparkline([1, 10**400, 3], label="big")
    assert [len(run) for run in _runs(svg)] == [2, 2]  # the two single values are dots


def test_every_coordinate_is_bounded_and_has_one_decimal() -> None:
    values = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9]
    svg = sparkline(values, label="pi", width=90, height=18)
    for text in POINTS_PATTERN.findall(svg):
        for pair in text.split():
            for number in pair.split(","):
                assert re.fullmatch(r"\d+\.\d", number), number
    for run in _runs(svg):
        for x, y in run:
            assert 0 <= x <= 90
            assert 0 <= y <= 18


@pytest.mark.parametrize(
    "label",
    [
        "<script>alert(1)</script>",
        'a"b',
        "a'b",
        "a&b",
        "line\nbreak",
        "tab\there",
        "esc\x1b[31mred",
        "nul\x00byte",
        "\u202eright-to-left",
        '"><svg onload=1>',
    ],
)
def test_the_label_is_escaped(label: str) -> None:
    svg = sparkline([1, 2], label=label)
    found = LABEL_PATTERN.findall(svg)
    assert len(found) == 1
    value = found[0]
    assert "<" not in value and ">" not in value and '"' not in value
    assert "\n" not in svg and "\t" not in svg
    assert "\x1b" not in svg and "\x00" not in svg and "\u202e" not in svg
    assert "<script" not in svg
    assert svg.count("<svg") == 1
    support.assert_static_html(svg)


def test_the_script_label_shows_as_text() -> None:
    svg = sparkline([1], label="<script>x</script>")
    assert 'aria-label="&lt;script&gt;x&lt;/script&gt;"' in svg


def test_a_quote_in_the_label_is_escaped_in_the_attribute() -> None:
    assert 'aria-label="a&quot;b&#x27;c"' in sparkline([1], label="a\"b'c")


def test_a_control_character_in_the_label_is_shown_as_an_escape() -> None:
    assert 'aria-label="line\\nbreak"' in sparkline([1], label="line\nbreak")


@pytest.mark.parametrize("series", [[1, 2, 3], [], [None, 1], [5, 5]])
def test_the_output_is_static(series: list[float | None]) -> None:
    svg = sparkline(series, label="static")
    for forbidden in ("xmlns", "http", "<script", "style=", "href", "javascript", "on"):
        if forbidden == "on":
            assert re.search(r"\son[a-z]+=", svg) is None
        else:
            assert forbidden not in svg
    support.assert_static_html(svg)


def test_the_output_is_deterministic() -> None:
    values = [1.5, None, 2.25, NAN, 9, 0.1]
    first = sparkline(values, label="same")
    second = sparkline(list(values), label="same")
    assert first == second
    assert first.encode("utf-8") == second.encode("utf-8")


def test_the_size_is_part_of_the_svg() -> None:
    svg = sparkline([1, 2], label="x", width=64, height=16)
    assert 'viewBox="0 0 64 16"' in svg and 'width="64"' in svg and 'height="16"' in svg


@pytest.mark.parametrize(("width", "height"), [(3, 24), (120, 3), (0, 0), (-5, 24)])
def test_a_box_too_small_is_refused(width: int, height: int) -> None:
    with pytest.raises(ValueError, match="at least"):
        sparkline([1, 2], label="x", width=width, height=height)

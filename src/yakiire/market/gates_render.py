"""The printed gate lines of `yakiire market gates` (S02 4.1).

`render_gate_lines(result, *, evidence_sha256)` returns two lines joined by one newline, with no
trailing newline: the gate cells joined by `" | "` on the first line, then the result line

    C1 age_days PASS 49 >=28 | C2 soak_days PASS 19 >=14 | C3 eval PASS 20/20 lb95=0.8389 | ...
    RESULT PASS 12/12 quality=0.8076 evidence_sha256=<64 hex>

The cells of C1, C2, C3 and C7 are byte-exact from the spec. Every other cell follows the same
template (`<id> <name> <PASS|FAIL> <observed> [<threshold>]`) and is DERIVED: the spec prints
`...` there. Floats are printed with four places (the quality, the Wilson bounds and the share);
a threshold keeps at least two places and drops trailing zeros beyond that (`>=0.70`, `>=0.725`).

PROPOSAL (the spec is silent, recorded for the PR body):
- A demotion result prints `FIRED` or `CLEAR` for a trigger and `RESULT TRIGGERED n/3` or
  `RESULT CLEAR n/3` (n counts the triggers that fired), with no `quality=` part; a graduation
  result prints `PASS` or `FAIL` and `quality=` with the composite, `unknown` when it has none.
- An unknown count prints `unknown` (`teams=unknown`), a share with no active user `n/a`.
- A row whose id the renderer does not know prints `<id> <name> <status>` and its observed values
  as sorted `key=value` pairs, so a row added later is shown rather than dropped.
- `evidence_sha256` must be the bare 64 lowercase hex of `evidence_sha256_of`; the `sha256:`
  prefix is added where a file is written, not here, so a prefixed value is refused (ValueError).
"""

from collections.abc import Callable, Mapping
from typing import Final

from yakiire.market.gate_models import GateResult, GateRow

__all__ = ["render_gate_lines"]

CELL_SEPARATOR: Final = " | "
HEX_DIGITS: Final = frozenset("0123456789abcdef")
SHA256_HEX_LENGTH: Final = 64
FLOAT_PLACES: Final = 4
MIN_THRESHOLD_PLACES: Final = 2
UNKNOWN: Final = "unknown"
NOT_AVAILABLE: Final = "n/a"

type Cell = Callable[[GateRow, str], str]


def _float(value: float | None) -> str:
    """A float with four places; `unknown` when there is none."""
    return UNKNOWN if value is None else f"{value:.{FLOAT_PLACES}f}"


def _threshold(value: float) -> str:
    """A threshold with at least two places and no trailing zeros beyond them."""
    text = f"{value:.{FLOAT_PLACES}f}"
    kept = text.rstrip("0")
    places = len(kept) - kept.index(".") - 1
    return kept + "0" * max(MIN_THRESHOLD_PLACES - places, 0)


def _count(value: int | None) -> str:
    return UNKNOWN if value is None else str(value)


def _yes_no(value: bool) -> str:
    return "yes" if value else "no"


def _line(row: GateRow, status: str, detail: str, *, label: str | None = None) -> str:
    """`<id> <label> <status> <detail>`; the label is the row name unless the spec says another."""
    return f"{row.id} {row.name if label is None else label} {status} {detail}"


def _c1(row: GateRow, status: str) -> str:
    detail = f"{row.observed['age_days']} >={row.threshold['min_age_days']}"
    return _line(row, status, detail, label="age_days")


def _c2(row: GateRow, status: str) -> str:
    detail = f"{row.observed['stable_days']} >={row.threshold['min_hash_stable_days']}"
    return _line(row, status, detail, label="soak_days")


def _c3(row: GateRow, status: str) -> str:
    seen = row.observed
    runs = f"{seen['runs_passed']}/{seen['runs_total']}"
    return _line(row, status, f"{runs} lb95={_float(seen['lb95'])}")


def _c4(row: GateRow, status: str) -> str:
    seen = row.observed
    return _line(row, status, f"skills={seen['skills']} unsupported={len(seen['unsupported'])}")


def _c5(row: GateRow, status: str) -> str:
    seen = row.observed
    return _line(row, status, f"users={seen['users_28d']} teams={_count(seen['teams_28d'])}")


def _c6(row: GateRow, status: str) -> str:
    seen = row.observed
    retained = f"{seen['retained']}/{seen['activated']}"
    return _line(row, status, f"{retained} lb95={_float(seen['lb95'])}")


def _c7(row: GateRow, status: str) -> str:
    seen = row.observed
    return _line(row, status, f"{seen['failed']}/{seen['invocations']} ub95={_float(seen['ub95'])}")


def _c8(row: GateRow, status: str) -> str:
    seen = row.observed
    detail = f"maintainers={seen['maintainers']} rollback={_yes_no(seen['has_rollback'])}"
    return _line(row, status, detail)


def _c9(row: GateRow, status: str) -> str:
    seen = row.observed
    provisional = " provisional" if seen["provisional"] else ""
    floor = _threshold(row.threshold["min_composite"])
    return _line(row, status, f"{_float(seen['composite'])}{provisional} >={floor}")


def _c10(row: GateRow, status: str) -> str:
    seen = row.observed
    return _line(row, status, f"{seen['recommendation']} {_scan_coverage(seen['complete'])}")


def _scan_coverage(complete: bool) -> str:
    return "complete" if complete else "incomplete"


def _c11(row: GateRow, status: str) -> str:
    return _line(row, status, f"level={row.observed['level']} >={row.threshold['min_level']}")


def _c12(row: GateRow, status: str) -> str:
    return _line(row, status, f"blocking={row.observed['blocking_failures']}")


def _a1(row: GateRow, status: str) -> str:
    detail = f"{row.observed['tenure_days']} >={row.threshold['min_core_tenure_days']}"
    return _line(row, status, detail, label="tenure_days")


def _a2(row: GateRow, status: str) -> str:
    detail = f"weeks={row.observed['weeks']} >={row.threshold['consecutive_weeks']}"
    return _line(row, status, detail, label="quality_streak")


def _a3(row: GateRow, status: str) -> str:
    seen = row.observed
    share = NOT_AVAILABLE if seen["share"] is None else _float(seen["share"])
    floor = _threshold(row.threshold["min_share_28d"])
    detail = f"{seen['users_28d']}/{seen['active_users_28d']} share={share} >={floor}"
    return _line(row, status, detail)


def _a4(row: GateRow, status: str) -> str:
    seen = row.observed
    if "reason" in seen:
        return _line(row, status, str(seen["reason"]))
    limits = row.threshold
    skills = f"skills={seen['skills_total']}/{limits['max_skills']}"
    chars = f"chars={seen['chars_total']}/{limits['listing_budget_chars']}"
    return _line(row, status, f"{skills} {chars}")


def _a5(row: GateRow, status: str) -> str:
    if not row.threshold["require_canary"]:
        return _line(row, status, "not required")
    passed = row.observed["canary_passed"]
    return _line(row, status, {True: "passed", False: "failed"}.get(passed, "not run"))


def _d1(row: GateRow, status: str) -> str:
    detail = (
        f"weeks={row.observed['weeks']} >={row.threshold['consecutive_weeks']} "
        f"below={_threshold(row.threshold['quality_below'])}"
    )
    return _line(row, status, detail)


def _d2(row: GateRow, status: str) -> str:
    skills = row.observed["skills"]
    return _line(row, status, f"skills={','.join(skills) if skills else 'none'}")


def _d3(row: GateRow, status: str) -> str:
    seen = row.observed
    cap = _threshold(row.threshold["error_ub95_above"])
    detail = f"{seen['failed']}/{seen['invocations']} ub95={_float(seen['ub95'])} >{cap}"
    return _line(row, status, detail)


def _generic(row: GateRow, status: str) -> str:
    pairs = " ".join(f"{key}={value}" for key, value in sorted(row.observed.items()))
    return _line(row, status, pairs).rstrip()


CELLS: Final[Mapping[str, Cell]] = {
    "C1": _c1,
    "C2": _c2,
    "C3": _c3,
    "C4": _c4,
    "C5": _c5,
    "C6": _c6,
    "C7": _c7,
    "C8": _c8,
    "C9": _c9,
    "C10": _c10,
    "C11": _c11,
    "C12": _c12,
    "A1": _a1,
    "A2": _a2,
    "A3": _a3,
    "A4": _a4,
    "A5": _a5,
    "D1": _d1,
    "D2": _d2,
    "D3": _d3,
}


def _status(result: GateResult, row: GateRow) -> str:
    if result.kind == "demotion":
        return "FIRED" if row.passed else "CLEAR"
    return "PASS" if row.passed else "FAIL"


def _result_line(result: GateResult, evidence_sha256: str) -> str:
    counted = sum(1 for row in result.rows if row.passed)
    head = f"RESULT {result.outcome.upper()} {counted}/{len(result.rows)}"
    quality = ""
    if result.kind == "graduation":
        composite = None if result.quality is None else result.quality.composite
        quality = f" quality={_float(composite)}"
    return f"{head}{quality} evidence_sha256={evidence_sha256}"


def _check_digest(evidence_sha256: str) -> None:
    if len(evidence_sha256) != SHA256_HEX_LENGTH or not set(evidence_sha256) <= HEX_DIGITS:
        raise ValueError("evidence_sha256 must be 64 lowercase hex characters with no prefix")


def render_gate_lines(result: GateResult, *, evidence_sha256: str) -> str:
    """The gate cells on one line, then the `RESULT` line; see the module text for the form.

    Raises ValueError when `evidence_sha256` is not bare 64 lowercase hex.
    """
    _check_digest(evidence_sha256)
    cells = [CELLS.get(row.id, _generic)(row, _status(result, row)) for row in result.rows]
    return CELL_SEPARATOR.join(cells) + "\n" + _result_line(result, evidence_sha256)

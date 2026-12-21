"""Persistence of the weekly quality score and of the gate evaluation (S02 4.2, 4.4, OD-W2-32 A).

Plain SQL over an open `sqlite3.Connection`. Nothing here commits and nothing here reads the
clock or makes an id: the caller owns the transaction, the id source and the time (contract
C2, C6). `quality.py` and `gates.py` stay free of I/O; they compute, this module stores what the
caller asks it to store, and a gate evaluation that is not recorded leaves no row (`gates PLUGIN`
is read-only unless `--record`).

- `record_quality_score` upserts `mk_quality_scores` on UNIQUE (plugin, week_start). The first
  call of a week inserts and returns True; a later call of the same week updates the same row
  (its `score_id` is kept, no id is consumed) and returns False. `week_start` must be a Monday
  (UTC date); `monday_of` is the helper callers use to normalise a day. A composite of None is
  stored as SQL NULL, never as 0; `components_json` and `weights_json` are canonical JSON.
- `record_gate_evaluation` inserts into `mk_gate_evaluations` with `ON CONFLICT (plugin,
  target_tier, evidence_sha256) DO NOTHING` and returns True only when a row was added; then it
  emits `market.gate.evaluated` in the same transaction. A failing evaluation is stored (outcome
  `fail`). `kind` and `outcome` come from the result and must pair (a graduation passes or
  fails, a demotion is triggered or clear). The evidence digest is the caller's: this module never
  computes it. `signals_json` is `signals.gate_evidence_to_dict(ev)`, the counts the gates read.
- Every hash is stored BARE (64 lowercase hex, contract C4): `index_read.bare_hash` also accepts
  the `sha256:` form the files carry. The event carries the stored (bare) evidence digest.
- Ids: the evaluation id is taken once per call, before the insert, then the event id when a row
  was added. A repeated evaluation therefore uses one id and adds no row. If the event cannot be
  written the row of this call is removed again before the error is raised, so a row never
  exists without its event even when the caller commits anyway.
- Errors: `StoreError` (a `MarketError`, exit 2) names a key, never a value; an event or id
  failure keeps its own class.

PROPOSAL where the spec is silent: `signals_json` keeps the maintainer handles of the evidence
because gate C11 reads them (public CODEOWNERS handles, not telemetry user ids); every usage
figure in it is a count.
"""

import re
import sqlite3
from collections.abc import Callable, Mapping
from datetime import date, datetime, timedelta
from typing import Any, Final

from yakiire.core.canonical_json import canonical_json
from yakiire.market.errors import MarketError
from yakiire.market.events import EVENT_GATE_EVALUATED, emit
from yakiire.market.gate_models import GateEvidence, GateResult, GateRow, QualityScore
from yakiire.market.index import TIMESTAMP_FORMAT
from yakiire.market.index_read import IndexReadError, bare_hash
from yakiire.market.signals import gate_evidence_to_dict

__all__ = ["StoreError", "monday_of", "record_gate_evaluation", "record_quality_score"]

MONDAY: Final = 0

_MK_TOKEN: Final = re.compile(r"[A-Za-z0-9._+:-]{1,128}")
_MK_TIME_TEXT: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_OUTCOMES: Final = {"graduation": ("pass", "fail"), "demotion": ("triggered", "clear")}

_SELECT_SCORE: Final = "SELECT score_id FROM mk_quality_scores WHERE plugin = ? AND week_start = ?"
_INSERT_SCORE: Final = (
    "INSERT INTO mk_quality_scores (score_id, plugin, week_start, version, content_hash,"
    " computed_at, composite, provisional, components_json, weights_json)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_UPDATE_SCORE: Final = (
    "UPDATE mk_quality_scores SET version = ?, content_hash = ?, computed_at = ?, composite = ?,"
    " provisional = ?, components_json = ?, weights_json = ? WHERE score_id = ?"
)
_INSERT_EVALUATION: Final = (
    "INSERT INTO mk_gate_evaluations (evaluation_id, plugin, version, content_hash, target_tier,"
    " kind, outcome, evaluated_at, gates_json, signals_json, config_sha256, evidence_sha256)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    " ON CONFLICT (plugin, target_tier, evidence_sha256) DO NOTHING"
)
_DELETE_EVALUATION: Final = "DELETE FROM mk_gate_evaluations WHERE evaluation_id = ?"


class StoreError(MarketError):
    """A score or an evaluation cannot be stored: a key is not valid or the pair does not fit."""


def _calendar_day(key: str, day: object) -> date:
    if isinstance(day, datetime) or not isinstance(day, date):
        raise StoreError(f"{key} is not a calendar date")
    return day


def monday_of(day: date) -> date:
    """The Monday of the week of `day` (the day itself when it is a Monday); a UTC date."""
    checked = _calendar_day("day", day)
    return checked - timedelta(days=checked.weekday())


def _token(key: str, value: object) -> str:
    if not isinstance(value, str) or _MK_TOKEN.fullmatch(value) is None:
        raise StoreError(f"{key} is not a valid name")
    return value


def _digest(key: str, value: str) -> str:
    try:
        return bare_hash(value)
    except IndexReadError:
        raise StoreError(f"{key} is not a sha256 digest") from None


def _stamp(key: str, value: str) -> str:
    if _MK_TIME_TEXT.fullmatch(value) is None:
        raise StoreError(f"{key} is not a UTC timestamp")
    try:
        datetime.strptime(value, TIMESTAMP_FORMAT)
    except ValueError:
        raise StoreError(f"{key} is not a UTC timestamp") from None
    return value


def _json(key: str, value: object) -> str:
    try:
        return canonical_json(value).decode("utf-8")
    except (TypeError, ValueError):
        raise StoreError(f"{key} cannot be written as canonical JSON") from None


def _take_id(new_id: Callable[[], str], what: str) -> str:
    value = new_id()
    if not isinstance(value, str) or not value:
        raise StoreError(f"the id source of {what} gave no id")
    return value


def _plain(value: object) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_plain(item) for item in value]
    return value


def _row_plain(row: GateRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "passed": row.passed,
        "observed": _plain(row.observed),
        "threshold": _plain(row.threshold),
    }


def _composite(score: QualityScore) -> float | None:
    value = score.composite
    if value is None:
        return None
    if not 0.0 <= value <= 1.0:
        raise StoreError("composite is not between 0 and 1")
    return float(value)


def record_quality_score(
    conn: sqlite3.Connection,
    *,
    plugin: str,
    version: str,
    content_hash: str,
    week_start: date,
    score: QualityScore,
    computed_at: str,
    new_id: Callable[[], str],
) -> bool:
    """Store the quality score of one plugin for one week; never commits.

    True when the row is new, False when the row of this (plugin, week) was updated in place (its
    `score_id` is kept and `new_id` is not called). Everything is checked before the first
    statement, so a refused call writes nothing and consumes no id.
    """
    name = _token("plugin", plugin)
    day = _calendar_day("week_start", week_start)
    if day.weekday() != MONDAY:
        raise StoreError("week_start is not a Monday")
    fields = (
        _token("version", version),
        _digest("content_hash", content_hash),
        _stamp("computed_at", computed_at),
        _composite(score),
        1 if score.provisional else 0,
        _json("components", dict(score.components)),
        _json("weights", dict(score.weights)),
    )
    week = day.isoformat()
    existing = conn.execute(_SELECT_SCORE, (name, week)).fetchone()
    if existing is not None:
        conn.execute(_UPDATE_SCORE, (*fields, existing[0]))
        return False
    score_id = _take_id(new_id, "a quality score")
    conn.execute(_INSERT_SCORE, (score_id, name, week, *fields))
    return True


def _check_pairing(result: GateResult) -> None:
    if result.outcome not in _OUTCOMES.get(result.kind, ()):
        raise StoreError("kind and outcome of the result do not belong together")


def record_gate_evaluation(
    conn: sqlite3.Connection,
    *,
    result: GateResult,
    ev: GateEvidence,
    config_sha256: str,
    evidence_sha256: str,
    evaluated_at: str,
    new_id: Callable[[], str],
    now: str,
) -> bool:
    """Store one gate or demotion evaluation and emit `market.gate.evaluated`; never commits.

    True only when a row was added. An evaluation with the same (plugin, target tier, evidence
    digest) as a stored one adds no row and no event. A failing graduation is stored too
    (outcome `fail`). The digest is the caller's (`gate_evidence.evidence_sha256_of`).
    """
    _check_pairing(result)
    plugin = _token("plugin", ev.plugin)
    version = _token("version", ev.version)
    content_hash = _digest("content_hash", ev.content_hash)
    config = _digest("config_sha256", config_sha256)
    evidence = _digest("evidence_sha256", evidence_sha256)
    evaluated = _stamp("evaluated_at", evaluated_at)
    stamp = _stamp("now", now)
    gates_json = _json("gates", [_row_plain(row) for row in result.rows])
    signals_json = _json("signals", gate_evidence_to_dict(ev))
    target = result.target.value
    evaluation_id = _take_id(new_id, "a gate evaluation")
    added = conn.execute(
        _INSERT_EVALUATION,
        (
            evaluation_id,
            plugin,
            version,
            content_hash,
            target,
            result.kind,
            result.outcome,
            evaluated,
            gates_json,
            signals_json,
            config,
            evidence,
        ),
    )
    if added.rowcount != 1:
        return False
    payload = {
        "plugin": plugin,
        "target_tier": target,
        "outcome": result.outcome,
        "evidence_sha256": evidence,
    }
    try:
        emit(conn, EVENT_GATE_EVALUATED, payload, new_id=new_id, now=stamp)
    except Exception:
        conn.execute(_DELETE_EVALUATION, (evaluation_id,))
        raise
    return True

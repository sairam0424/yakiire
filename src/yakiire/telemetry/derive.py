"""The hook-only measure: how often each skill is used, read straight from the spool.

This is the spike's slice of S05 5.4 and 5.6. With no OpenTelemetry feed (D-S05-10) an
invocation exists in exactly two ways:

* the user typed it: one `skill.user_typed` event;
* the model chose it and it completed: a `skill.agent_chosen` event whose `tool_use_id` is also
  carried by a `skill.loaded` or `skill.load_failed` event. A choice with no completion is an
  *attempt* (the call can fire PreToolUse and never finish, e.g. when the budget runs out) and is
  reported separately, never counted as usage.

A Skill call can fire two hook groups and be spooled twice; rows that share `(event, tool_use_id)`
store once, keeping the smaller `(emitted_at, envelope_id)` (D-S05-9). Eval traffic is excluded
from every measure (D-S05-16). Rows that cannot be read are counted, never silently dropped.
"""

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from yakiire.core.clock import parse_utc

_COMPLETIONS = frozenset({"skill.loaded", "skill.load_failed"})


@dataclass(frozen=True, slots=True)
class SkillUsage:
    skill: str
    usage: int
    agent: int
    user: int
    attempts: int
    users: int


@dataclass(frozen=True, slots=True)
class SpoolRead:
    rows: tuple[dict[str, object], ...]
    unreadable_lines: int


def read_spool(spool_dir: Path) -> SpoolRead:
    """Every JSON object in every `*.jsonl` file of the directory, oldest day first."""
    rows: list[dict[str, object]] = []
    unreadable = 0
    for path in sorted(spool_dir.glob("*.jsonl")):
        with path.open("rb") as handle:
            for raw in handle:
                if not raw.strip():
                    continue
                try:
                    row = json.loads(raw)
                except ValueError:
                    unreadable += 1
                    continue
                if isinstance(row, dict):
                    rows.append(row)
                else:
                    unreadable += 1
    return SpoolRead(tuple(rows), unreadable)


def _order_key(row: dict[str, object]) -> tuple[str, str]:
    return str(row.get("emitted_at", "")), str(row.get("envelope_id", ""))


def _dedupe_key(row: dict[str, object]) -> tuple[str, ...]:
    """What makes two rows the same occurrence.

    A tool call is `(event, tool_use_id)` (D-S05-9). A typed command has no tool call, so the same
    command seen by two hook scopes would otherwise count twice: it is identified by who typed it,
    in which session and prompt, and which skill [OWN:typed-dedupe]. A row with none of these ids
    is never merged with another, because without an id a repeat cannot be told from a second
    command; the envelope id (unique per emission) stands in.
    """
    event = str(row.get("event"))
    tool_use_id = row.get("tool_use_id")
    if isinstance(tool_use_id, str):
        return (event, tool_use_id)
    if event == "skill.user_typed":
        parts = (row.get("user_ref"), row.get("session_id"), row.get("prompt_id"), row.get("skill"))
        if all(isinstance(part, str) and part for part in parts):
            return (event, *map(str, parts))
    return ("", str(row.get("envelope_id")))


def dedupe(rows: Iterable[dict[str, object]]) -> list[dict[str, object]]:
    """One row per occurrence (see `_dedupe_key`); the earliest `(emitted_at, envelope_id)` wins."""
    kept: dict[tuple[str, ...], dict[str, object]] = {}
    for row in rows:
        key = _dedupe_key(row)
        if key not in kept or _order_key(row) < _order_key(kept[key]):
            kept[key] = row
    return sorted(kept.values(), key=_order_key)


def _in_window(row: dict[str, object], since_ms: int | None) -> bool:
    if since_ms is None:
        return True
    try:
        return parse_utc(str(row.get("emitted_at"))) >= since_ms
    except ValueError:
        return False


def eval_excluded(rows: Iterable[dict[str, object]], since_ms: int | None = None) -> int:
    """How many events (after the dedupe, inside the window) are tagged eval and so left out of
    every measure. Reported so that leaving them out is never silent."""
    return sum(
        1
        for row in dedupe(rows)
        if row.get("is_eval") is True
        and isinstance(row.get("skill"), str)
        and _in_window(row, since_ms)
    )


def usage_by_skill(
    rows: Iterable[dict[str, object]], since_ms: int | None = None
) -> list[SkillUsage]:
    """Usage per skill, most used first (ties by name)."""
    usable = [
        row
        for row in dedupe(rows)
        if row.get("is_eval") is not True
        and isinstance(row.get("skill"), str)
        and _in_window(row, since_ms)
    ]
    typed: dict[str, list[str]] = {}
    chosen: dict[str, dict[str, object]] = {}
    completed: dict[str, dict[str, object]] = {}
    for row in usable:
        event, skill = row.get("event"), str(row["skill"])
        if event == "skill.user_typed":
            typed.setdefault(skill, []).append(str(row.get("user_ref")))
        elif isinstance(row.get("tool_use_id"), str):
            target = (
                chosen
                if event == "skill.agent_chosen"
                else completed
                if event in _COMPLETIONS
                else None
            )
            if target is not None:
                target.setdefault(str(row["tool_use_id"]), row)
    users: dict[str, set[str]] = {}
    agent_count: dict[str, int] = {}
    attempts: dict[str, int] = {}
    for row in completed.values():
        skill = str(row["skill"])
        agent_count[skill] = agent_count.get(skill, 0) + 1
        users.setdefault(skill, set()).add(str(row.get("user_ref")))
    for tool_use_id, row in chosen.items():
        if tool_use_id not in completed:
            skill = str(row["skill"])
            attempts[skill] = attempts.get(skill, 0) + 1
    for skill, refs in typed.items():
        users.setdefault(skill, set()).update(refs)
    names = set(typed) | set(agent_count) | set(attempts)
    report = [
        SkillUsage(
            skill=name,
            usage=len(typed.get(name, [])) + agent_count.get(name, 0),
            agent=agent_count.get(name, 0),
            user=len(typed.get(name, [])),
            attempts=attempts.get(name, 0),
            users=len(users.get(name, set())),
        )
        for name in names
    ]
    return sorted(report, key=lambda item: (-item.usage, item.skill))

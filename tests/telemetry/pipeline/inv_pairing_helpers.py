"""Shared support for the `test_inv_pairing*.py` modules (unit U03a): row builders and probes.

Not a test module. `test_inv_pairing.py`, `test_inv_pairing_decision.py` and
`test_inv_pairing_order.py` import what they share from here, so no helper is written twice.
"""

from __future__ import annotations

import random
from collections.abc import Mapping, Sequence
from typing import Any

from tests.telemetry.pipeline.inv_support import at
from yakiire.telemetry.invocations import (
    Activation,
    EventRow,
    RequestRow,
    SessionRows,
    find_activations,
)
from yakiire.telemetry.pipeline_types import Scalar


def _event(key: str, name: str, **columns: Any) -> EventRow:
    base: dict[str, Any] = {
        "dedupe_key": key,
        "ts": at(0),
        "source": "otel",
        "agent": "claude-code",
        "event_name": name,
        "session_id": "S1",
        "prompt_id": "P1",
        "agent_id": None,
        "parent_agent_id": None,
        "tool_use_id": None,
        "request_id": None,
        "skill_key": None,
        "seq": None,
        "attrs": {},
    }
    base.update(columns)
    return EventRow(**base)


def _otel(
    key: str,
    skill: str | None,
    trigger: str | None,
    *,
    ts: str | None = None,
    extra: Mapping[str, Scalar] | None = None,
    **columns: Any,
) -> EventRow:
    attrs: dict[str, Scalar] = {}
    if trigger is not None:
        attrs["invocation_trigger"] = trigger
    if skill is not None:
        attrs["skill.name"] = skill
    attrs.update(extra or {})
    return _event(
        key,
        "skill_activated",
        ts=ts or at(0),
        skill_key=skill,
        attrs=attrs,
        **columns,
    )


def _hook(
    key: str,
    event: str,
    skill: str | None,
    *,
    ts: str | None = None,
    prompt: str | None = "P1",
    tool_use_id: str | None = None,
    **attrs: Scalar,
) -> EventRow:
    kept: dict[str, Scalar] = {"envelope_id": key}
    if skill is not None:
        kept["skill"] = skill
    kept.update(attrs)
    return _event(
        key,
        event,
        source="hook",
        ts=ts or at(0),
        prompt_id=prompt,
        tool_use_id=tool_use_id,
        skill_key=skill,
        attrs=kept,
    )


def _result(
    key: str,
    tool_use_id: str | None,
    request_id: str | None,
    *,
    tool_name: str = "Skill",
) -> EventRow:
    return _event(
        key,
        "tool_result",
        tool_use_id=tool_use_id,
        request_id=request_id,
        attrs={"tool_name": tool_name, "success": True},
    )


def _request(key: str) -> RequestRow:
    return RequestRow(
        request_key=key,
        ts=at(0),
        prompt_id="P1",
        agent_id=None,
        parent_agent_id=None,
        model=None,
        cost_usd_micros=None,
        input_tokens=0,
        output_tokens=0,
        cache_read_tokens=0,
        cache_creation_tokens=0,
        tag_skill=None,
        tag_plugin=None,
        seq=None,
    )


def _session(
    events: Sequence[EventRow], requests: Sequence[RequestRow] = (), *, has_otel: bool = True
) -> SessionRows:
    return SessionRows(
        session_id="S1",
        user_key="u_1",
        team_key=None,
        agent="claude-code",
        is_eval=False,
        has_hook=True,
        has_otel=has_otel,
        events=tuple(events),
        requests=tuple(requests),
    )


def _acts(
    events: Sequence[EventRow], requests: Sequence[RequestRow] = ()
) -> tuple[Activation, ...]:
    return find_activations(_session(events, requests))


def _only(events: Sequence[EventRow], requests: Sequence[RequestRow] = ()) -> Activation:
    found = _acts(events, requests)
    assert len(found) == 1
    return found[0]


def _ordered(events: Sequence[EventRow], name: str) -> list[EventRow]:
    order = list(events)
    if name == "reversed":
        order.reverse()
    elif name.startswith("seed"):
        random.Random(int(name.removeprefix("seed"))).shuffle(order)
    return order

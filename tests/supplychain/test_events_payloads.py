"""S12 step 9, events (S12 4.5, EVENTS.md 4.12): payload builders, value limits, producer table.

Payload keys equal EVENTS.md 4.12 exactly (one golden dict per event), the names pass
`validate_event_name`, no value is longer than 200 characters or holds a path or a secret, and the
table of who sends what is pinned (the gate sends nothing, `lock revoke` sends nothing, `scan
discover` is wave 3). The builders are tested with an injected recording sink.
"""

from collections.abc import Mapping
from typing import Final

import pytest

from tests.supplychain.store_support import BASIC, TOKEN, hash_of

KEYS: Final[dict[str, tuple[str, ...]]] = {
    "security.scan.finished": (
        "scan_result_id",
        "skill_sha256",
        "recommendation",
        "scan_status",
        "score",
        "is_complete",
        "risk_class",
    ),
    "security.provenance.verified": (
        "subject_name",
        "subject_sha256",
        "level",
        "backend",
        "verified",
        "reason",
    ),
    "security.integrity.drift": ("key", "expected_hash", "observed_hash"),
    "security.revocation.hit": ("kind", "value", "subject_key"),
    "security.lock.changed": ("key", "action", "folder_hash", "tier"),
    "security.discovery.finished": ("snapshot_id", "asset_count", "risky_count", "is_complete"),
}
RESULT_ID: Final = "01KB0000000000000000000001"
GOLDEN: Final[dict[str, dict[str, object]]] = {
    "security.scan.finished": {
        "scan_result_id": RESULT_ID,
        "skill_sha256": BASIC,
        "recommendation": "SAFE",
        "scan_status": "pass",
        "score": 0,
        "is_complete": True,
        "risk_class": "R0",
    },
    "security.provenance.verified": {
        "subject_name": "data-analyst",
        "subject_sha256": BASIC,
        "level": 2,
        "backend": "cosign",
        "verified": True,
        "reason": "verified",
    },
    "security.integrity.drift": {
        "key": "skill:basic@local",
        "expected_hash": BASIC,
        "observed_hash": hash_of("edited"),
    },
    "security.revocation.hit": {
        "kind": "skill_sha256",
        "value": BASIC,
        "subject_key": "skill:basic@local",
    },
    "security.lock.changed": {
        "key": "skill:basic@local",
        "action": "approve",
        "folder_hash": BASIC,
        "tier": "external",
    },
    "security.discovery.finished": {
        "snapshot_id": RESULT_ID,
        "asset_count": 12,
        "risky_count": 3,
        "is_complete": False,
    },
}


def _built() -> dict[str, dict[str, object]]:
    from yakiire.supplychain import events

    return {
        "security.scan.finished": events.scan_finished(
            scan_result_id=RESULT_ID,
            skill_sha256=BASIC,
            recommendation="SAFE",
            scan_status="pass",
            score=0,
            is_complete=True,
            risk_class="R0",
        ),
        "security.provenance.verified": events.provenance_verified(
            subject_name="data-analyst",
            subject_sha256=BASIC,
            level=2,
            backend="cosign",
            verified=True,
            reason="verified",
        ),
        "security.integrity.drift": events.integrity_drift(
            key="skill:basic@local", expected_hash=BASIC, observed_hash=hash_of("edited")
        ),
        "security.revocation.hit": events.revocation_hit(
            kind="skill_sha256", value=BASIC, subject_key="skill:basic@local"
        ),
        "security.lock.changed": events.lock_changed(
            key="skill:basic@local", action="approve", folder_hash=BASIC, tier="external"
        ),
        "security.discovery.finished": events.discovery_finished(
            snapshot_id=RESULT_ID, asset_count=12, risky_count=3, is_complete=False
        ),
    }


class Recorder:
    def __init__(self) -> None:
        self.seen: list[tuple[str, Mapping[str, object]]] = []

    def emit(self, name: str, payload: Mapping[str, object]) -> None:
        self.seen.append((name, payload))


def test_every_payload_equals_its_golden_with_exactly_the_keys_of_the_spec() -> None:
    built = _built()

    assert built == GOLDEN
    for name, payload in built.items():
        assert tuple(payload) == KEYS[name], name


def test_the_key_table_and_the_names_are_the_spec_ones() -> None:
    from yakiire.core.events import validate_event_name
    from yakiire.supplychain import events

    assert dict(events.PAYLOAD_KEYS) == KEYS
    assert list(KEYS) == [
        events.SCAN_FINISHED,
        events.PROVENANCE_VERIFIED,
        events.INTEGRITY_DRIFT,
        events.REVOCATION_HIT,
        events.LOCK_CHANGED,
        events.DISCOVERY_FINISHED,
    ]
    for name in KEYS:
        assert validate_event_name(name) == name


def test_a_long_value_is_cut_to_200_characters() -> None:
    from yakiire.supplychain import events

    payload = events.revocation_hit(kind="name", value="v" * 500, subject_key="k" * 500)

    assert len(str(payload["value"])) == 200
    assert len(str(payload["subject_key"])) == 200
    assert str(payload["value"]) == "v" * 200


@pytest.mark.parametrize(
    "value",
    [
        "/Users/alice/.claude/skills/demo",
        "~/skills/demo",
        "./x/y",
        "../x",
        "C:\\Users\\a\\skills",
        "see /home/bob/skills",
        "\\\\server\\share",
    ],
)
def test_a_value_that_holds_a_path_is_replaced(value: str) -> None:
    from yakiire.supplychain import events

    payload = events.provenance_verified(
        subject_name=value,
        subject_sha256=BASIC,
        level=0,
        backend="none",
        verified=False,
        reason=value,
    )

    assert payload["subject_name"] == "<path>"
    assert payload["reason"] == "<path>"


@pytest.mark.parametrize(
    "value",
    [
        "git:github.com/acme/skills",
        "plugin:data-analyst@acme",
        "https://github.com/acme/skills-marketplace/.github/workflows/yakiire-release.yml@refs/heads/main",
    ],
)
def test_an_origin_or_an_identity_is_not_a_path(value: str) -> None:
    from yakiire.supplychain import events

    payload = events.revocation_hit(kind="publisher", value=value, subject_key=value)

    assert payload["value"] == value


def test_a_token_in_a_value_is_redacted() -> None:
    from yakiire.supplychain import events

    payload = events.provenance_verified(
        subject_name="x",
        subject_sha256=BASIC,
        level=0,
        backend="none",
        verified=False,
        reason=f"failed with {TOKEN}",
    )
    hit = events.revocation_hit(kind="name", value=f"n-{TOKEN}", subject_key="k")

    assert TOKEN not in repr(payload)
    assert TOKEN not in repr(hit)
    assert "<redacted>" in str(payload["reason"])


def test_a_missing_hash_stays_none() -> None:
    from yakiire.supplychain import events

    payload = events.scan_finished(
        scan_result_id=RESULT_ID,
        skill_sha256=None,
        recommendation="DO_NOT_INSTALL",
        scan_status="fail",
        score=90,
        is_complete=False,
        risk_class="R3",
    )

    assert payload["skill_sha256"] is None


def test_publish_checks_the_name_and_the_keys_and_hands_the_payload_to_the_sink() -> None:
    from yakiire.supplychain import events

    sink = Recorder()
    for name, payload in _built().items():
        events.publish(sink, name, payload)

    assert [name for name, _ in sink.seen] == list(KEYS)
    assert [dict(payload) for _, payload in sink.seen] == list(GOLDEN.values())
    with pytest.raises(ValueError, match="payload"):
        events.publish(sink, "security.lock.changed", {"key": "k"})
    with pytest.raises(ValueError, match="not a security event"):
        events.publish(sink, "lint.report.ready", {})
    with pytest.raises(ValueError, match="not a valid event name"):
        events.publish(sink, "Security", {})
    assert len(sink.seen) == len(KEYS)


def test_the_producer_table_is_the_one_of_the_plan() -> None:
    from yakiire.supplychain import events

    assert dict(events.PRODUCERS) == {
        "security.scan.finished": (("scan --record", "step 10"),),
        "security.lock.changed": (
            ("lock add", "step 13"),
            ("lock approve", "step 13"),
            ("lock remove", "step 13"),
        ),
        "security.integrity.drift": (("lock verify", "step 12"),),
        "security.revocation.hit": (
            ("lock verify", "step 12"),
            ("lock check", "step 12"),
            ("lock add", "step 13"),
        ),
        "security.provenance.verified": (
            ("lock provenance verify", "wave 3"),
            ("release sync", "wave 3"),
        ),
        "security.discovery.finished": (("scan discover", "wave 3"),),
    }
    commands = {command for rows in events.PRODUCERS.values() for command, _ in rows}
    assert "lock revoke" not in commands
    assert not any("gate" in command for command in commands)


_BASE_CALLS: Final[dict[str, dict[str, object]]] = {
    "scan_finished": {
        "scan_result_id": RESULT_ID,
        "skill_sha256": BASIC,
        "recommendation": "SAFE",
        "scan_status": "pass",
        "score": 0,
        "is_complete": True,
        "risk_class": "R0",
    },
    "provenance_verified": {
        "subject_name": "data-analyst",
        "subject_sha256": BASIC,
        "level": 2,
        "backend": "cosign",
        "verified": True,
        "reason": "verified",
    },
    "integrity_drift": {
        "key": "skill:basic@local",
        "expected_hash": BASIC,
        "observed_hash": hash_of("edited"),
    },
    "revocation_hit": {"kind": "skill_sha256", "value": BASIC, "subject_key": "skill:basic@local"},
    "lock_changed": {
        "key": "skill:basic@local",
        "action": "approve",
        "folder_hash": BASIC,
        "tier": "external",
    },
    "discovery_finished": {
        "snapshot_id": RESULT_ID,
        "asset_count": 12,
        "risky_count": 3,
        "is_complete": False,
    },
}
_HOSTILE: Final[dict[str, str]] = {
    "path": "/home/u/secret/skills",
    "path-with-token": f"/Users/u/{TOKEN}",
    "token": f"leak {TOKEN} end",
    "long": "v" * 300,
}
_TEXT_FIELDS: Final[list[tuple[str, str]]] = [
    (builder, field)
    for builder, kwargs in _BASE_CALLS.items()
    for field, value in kwargs.items()
    if isinstance(value, str)
]


def _build(builder: str, **changes: object) -> dict[str, object]:
    from yakiire.supplychain import events

    result: dict[str, object] = getattr(events, builder)(**{**_BASE_CALLS[builder], **changes})
    return result


def test_every_builder_of_the_table_is_a_builder_of_the_module_and_the_other_way_round() -> None:
    from yakiire.supplychain import events

    built = {name: _build(name) for name in _BASE_CALLS}

    assert [tuple(payload) for payload in built.values()] == list(events.PAYLOAD_KEYS.values())
    assert len(_TEXT_FIELDS) == 20


@pytest.mark.parametrize("kind", list(_HOSTILE))
@pytest.mark.parametrize(
    ("builder", "field"), _TEXT_FIELDS, ids=[f"{each[0]}.{each[1]}" for each in _TEXT_FIELDS]
)
def test_a_hostile_value_in_any_text_field_of_any_builder_is_cleaned(
    builder: str, field: str, kind: str
) -> None:
    payload = _build(builder, **{field: _HOSTILE[kind]})

    value = str(payload[field])
    assert TOKEN not in repr(payload)
    assert len(value) <= 200
    if kind.startswith("path"):
        assert value == "<path>"
    elif kind == "token":
        assert "<redacted>" in value
    else:
        assert value == "v" * 200
    untouched = _build(builder)
    assert {key: each for key, each in payload.items() if key != field} == {
        key: each for key, each in untouched.items() if key != field
    }


def test_a_missing_optional_text_stays_none_in_every_builder() -> None:
    from yakiire.supplychain import events

    lock = events.lock_changed(key="k", action="remove", folder_hash=None, tier=None)
    scan = _build("scan_finished", skill_sha256=None)

    assert (lock["folder_hash"], lock["tier"], scan["skill_sha256"]) == (None, None, None)

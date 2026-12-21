"""`render_evidence_file` and `evidence_path`: the writer of a tier-move evidence file (S02 4.2).

The oracle is the round trip through M2 (`parse_evidence`, `verify_evidence`) and a digest taken
here with the stdlib, `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`,
never the code under test. The payloads are the real outputs of `evaluate_gates` and
`evaluate_demotion` on the signals fixture, put through `build_graduation_payload`. The file names
and the hash forms are this file's own literals, read off S02 section 3 and contract C4.

Mutation check: each of these turns the named tests red. A prefix added after the digest (the
prefix-after-hash test and the round trip), a digest over the object that still holds its own key
(the stale-digest test and the round trip), `evidence_sha256` written without the self-check (the
digest-covers-the-object test), `sort_keys=False` (the identical-bytes test), and a dropped
`reason` (the manual-demotion test).
"""

import copy
import dataclasses
import hashlib
import json
import re
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any, Final, cast

import pytest

from tests.market import oracles
from tests.market.support import fixtures
from yakiire.market.config_hash import config_sha256
from yakiire.market.config_load import load_config
from yakiire.market.config_model import MarketConfig
from yakiire.market.demotion import evaluate_demotion
from yakiire.market.errors import EvidenceError, exit_code_of
from yakiire.market.evidence import TierMove, parse_evidence, verify_evidence
from yakiire.market.evidence_write import evidence_path, render_evidence_file
from yakiire.market.gate_evidence import build_graduation_payload
from yakiire.market.gate_models import GateEvidence, WeeklyQuality
from yakiire.market.gates import evaluate_gates
from yakiire.market.models import Tier
from yakiire.market.report import CheckFinding
from yakiire.market.signals import parse_gate_evidence

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

NOW: Final = datetime(2026, 12, 20, tzinfo=UTC)
LATER: Final = NOW + timedelta(days=1)
STAMP: Final = "%Y-%m-%dT%H:%M:%SZ"
PREFIX: Final = "sha256:"
ZERO_HASH: Final = "0" * 64
LAST_MONDAY: Final = date(2026, 12, 14)
PLUGIN: Final = "data-analyst"
MOVE_UP: Final = TierMove(PLUGIN, Tier.DOMAIN, Tier.CORE)
MOVE_DOWN: Final = TierMove(PLUGIN, Tier.CORE, Tier.DOMAIN)
REASON: Final = "the maintainers asked for it"
FORGED_NAME: Final = "ATTACKER-NAME-7"
PREFIXED_HASH: Final = re.compile(r"sha256:[0-9a-f]{64}")
CLAUSE: Final = re.compile(r"\((V[0-9])\)$")


def _config() -> MarketConfig:
    cfg = load_config(oracles.FIXTURE_ROOT)
    return dataclasses.replace(
        cfg, github=dataclasses.replace(cfg.github, graduation_authors=("@alice",))
    )


CFG: Final = _config()


def _signals() -> GateEvidence:
    return parse_gate_evidence(
        (oracles.FIXTURE_ROOT / "signals" / "data-analyst-pass.json").read_bytes()
    )


HEAD_HASH: Final = _signals().content_hash.removeprefix(PREFIX)


def _demotable() -> GateEvidence:
    """A core plugin whose two newest weekly scores are low: the D1 trigger fires."""
    weeks = tuple(
        WeeklyQuality(LAST_MONDAY - timedelta(days=7 * back), 0.50, False)
        for back in reversed(range(2))
    )
    return dataclasses.replace(_signals(), current_tier=Tier.CORE, weekly_quality=weeks)


def _graduation_payload() -> dict[str, Any]:
    ev = _signals()
    result = evaluate_gates(Tier.CORE, ev, CFG, now=NOW)
    return build_graduation_payload(
        result, ev, config_sha256=config_sha256(CFG), evaluated_at=NOW.strftime(STAMP)
    )


def _demotion_payload(ev: GateEvidence) -> dict[str, Any]:
    result = evaluate_demotion(ev, CFG, now=NOW)
    return build_graduation_payload(
        result, ev, config_sha256=config_sha256(CFG), evaluated_at=NOW.strftime(STAMP)
    )


def _manual_demotion_payload() -> dict[str, Any]:
    """A demotion no trigger fired for: only a reason lets V9 accept it."""
    return _demotion_payload(dataclasses.replace(_signals(), current_tier=Tier.CORE))


def _findings(data: bytes, move: TierMove, *, now: datetime = NOW) -> tuple[CheckFinding, ...]:
    return verify_evidence(
        parse_evidence(data),
        move=move,
        base_cfg=CFG,
        head_hash=HEAD_HASH,
        base_hash=HEAD_HASH,
        head_version="0.3.0",
        now=now,
        pr_author="alice",
    )


def _tags(findings: tuple[CheckFinding, ...]) -> tuple[str, ...]:
    tags: list[str] = []
    for item in findings:
        match = CLAUSE.search(item.message)
        assert match is not None, item.message
        tags.append(match.group(1))
    return tuple(sorted(tags))


def _digest_of(obj: dict[str, Any]) -> str:
    """The digest of `obj` without `evidence_sha256`, written out with the stdlib."""
    kept = {key: value for key, value in obj.items() if key != "evidence_sha256"}
    text = json.dumps(kept, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


# --- the round trip through M2 ------------------------------------------------------------------


def test_a_graduation_round_trips_through_m2_and_verifies_clean() -> None:
    rendered = render_evidence_file(_graduation_payload())
    parsed = parse_evidence(rendered.data)
    assert parsed.computed_sha256 == parsed.evidence_sha256 == rendered.sha256
    assert rendered.sha256 == _digest_of(json.loads(rendered.data))
    assert re.fullmatch(r"[0-9a-f]{64}", rendered.sha256)
    assert parsed.kind == "graduation"
    assert len(parsed.gates) == 12
    assert parsed.triggers == ()
    assert _findings(rendered.data, MOVE_UP) == ()


def test_a_demotion_with_a_fired_trigger_round_trips_and_verifies_clean() -> None:
    ev = _demotable()
    assert evaluate_demotion(ev, CFG, now=NOW).outcome == "triggered"
    rendered = render_evidence_file(_demotion_payload(ev))
    obj = json.loads(rendered.data)
    assert obj["kind"] == "demotion"
    assert "gates" not in obj
    assert "reason" not in obj
    assert parse_evidence(rendered.data).computed_sha256 == rendered.sha256
    assert _findings(rendered.data, MOVE_DOWN) == ()


def test_every_hash_of_the_file_has_exactly_one_prefix_and_the_digest_is_bare() -> None:
    rendered = render_evidence_file(_graduation_payload())
    obj = json.loads(rendered.data)
    for key in ("content_hash", "config_sha256", "evidence_sha256"):
        assert PREFIXED_HASH.fullmatch(obj[key]), key
    assert obj["content_hash"] == PREFIX + HEAD_HASH
    assert obj["config_sha256"] == PREFIX + config_sha256(CFG)
    assert obj["evidence_sha256"] == PREFIX + rendered.sha256


def _form(text: str, *, prefixed: bool) -> str:
    bare = text.removeprefix(PREFIX)
    return PREFIX + bare if prefixed else bare


@pytest.mark.parametrize("content_prefixed", [True, False])
@pytest.mark.parametrize("config_prefixed", [True, False])
def test_bare_and_prefixed_inputs_give_the_same_file(
    content_prefixed: bool, config_prefixed: bool
) -> None:
    baseline = render_evidence_file(_graduation_payload())
    payload = _graduation_payload()
    payload["content_hash"] = _form(payload["content_hash"], prefixed=content_prefixed)
    payload["config_sha256"] = _form(payload["config_sha256"], prefixed=config_prefixed)
    assert render_evidence_file(payload).data == baseline.data


def test_a_prefix_added_after_the_digest_is_a_v4_finding_and_the_writer_does_not_do_it() -> None:
    payload = _graduation_payload()
    for key in ("content_hash", "config_sha256"):
        payload[key] = payload[key].removeprefix(PREFIX)
    wrong_order = {
        **payload,
        "content_hash": PREFIX + payload["content_hash"],
        "config_sha256": PREFIX + payload["config_sha256"],
        "evidence_sha256": PREFIX + _digest_of(payload),
    }
    late = json.dumps(wrong_order).encode("utf-8")
    assert "V4" in _tags(_findings(late, MOVE_UP))
    assert _findings(render_evidence_file(payload).data, MOVE_UP) == ()


def test_changing_one_byte_of_the_written_file_is_a_v4_finding() -> None:
    data = render_evidence_file(_graduation_payload()).data
    assert _findings(data, MOVE_UP, now=LATER) == ()
    stamp = b'"evaluated_at":"2026-12-20T00:00:00Z"'
    assert data.count(stamp) == 1
    tampered = data.replace(stamp, stamp.replace(b":00Z", b":01Z"))
    assert len(tampered) == len(data)
    assert tampered != data
    assert "V4" in _tags(_findings(tampered, MOVE_UP, now=LATER))


# --- the reason ---------------------------------------------------------------------------------


def test_a_manual_demotion_carries_its_reason_and_v9_accepts_it() -> None:
    clear = _manual_demotion_payload()
    plain = render_evidence_file(clear)
    assert _tags(_findings(plain.data, MOVE_DOWN)) == ("V9",)
    reasoned = render_evidence_file(clear, reason=REASON)
    assert json.loads(reasoned.data)["reason"] == REASON
    assert parse_evidence(reasoned.data).reason == REASON
    assert reasoned.payload["reason"] == REASON
    assert reasoned.sha256 != plain.sha256
    assert _findings(reasoned.data, MOVE_DOWN) == ()


def test_the_reason_is_covered_by_the_digest() -> None:
    data = render_evidence_file(_manual_demotion_payload(), reason=REASON).data
    tampered = data.replace(REASON.encode("utf-8"), REASON.upper().encode("utf-8"))
    assert tampered != data
    assert "V4" in _tags(_findings(tampered, MOVE_DOWN))


def test_a_reason_key_of_the_payload_counts_and_the_argument_wins() -> None:
    clear = _manual_demotion_payload()
    expected = render_evidence_file(clear, reason=REASON).data
    assert render_evidence_file({**clear, "reason": REASON}).data == expected
    assert render_evidence_file({**clear, "reason": "older text"}, reason=REASON).data == expected


def test_the_reason_may_be_exactly_280_characters_and_non_ascii_stays_utf8() -> None:
    clear = _manual_demotion_payload()
    longest = "r" * 280
    assert parse_evidence(render_evidence_file(clear, reason=longest).data).reason == longest
    text = "gone, naive user cafe\u00e9"
    data = render_evidence_file(clear, reason=text).data
    assert "\u00e9".encode() in data
    assert b"\\u00e9" not in data
    assert parse_evidence(data).reason == text


@pytest.mark.parametrize(
    "reason", ["r" * 281, "", "   ", "line\nbreak", "bell\x07", "tab\there"], ids=repr
)
def test_a_bad_reason_is_refused(reason: str) -> None:
    with pytest.raises(EvidenceError):
        render_evidence_file(_manual_demotion_payload(), reason=reason)


def test_a_reason_for_a_graduation_is_refused() -> None:
    with pytest.raises(EvidenceError):
        render_evidence_file(_graduation_payload(), reason=REASON)
    with pytest.raises(EvidenceError):
        render_evidence_file({**_graduation_payload(), "reason": REASON})


# --- refusals of the payload --------------------------------------------------------------------


def _deep(levels: int) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for _ in range(levels):
        value = {"x": value}
    return value


def _edit(payload: dict[str, Any], key: str, value: object) -> None:
    payload[key] = value


REFUSED_PAYLOADS: Final[tuple[tuple[str, Callable[[dict[str, Any]], None]], ...]] = (
    ("an unknown key", lambda p: _edit(p, "extra", 1)),
    ("a missing key", lambda p: p.pop("signals")),
    ("a missing digest-free key", lambda p: p.pop("passed")),
    ("the rows of the other kind", lambda p: _edit(p, "triggers", [])),
    ("no rows at all", lambda p: p.pop("gates")),
    ("a content hash that is not hex", lambda p: _edit(p, "content_hash", "not-a-hash")),
    ("a content hash one character short", lambda p: _edit(p, "content_hash", "0" * 63)),
    ("an upper-case hash", lambda p: _edit(p, "config_sha256", "A" * 64)),
    ("a doubled prefix", lambda p: _edit(p, "config_sha256", PREFIX + PREFIX + ZERO_HASH)),
    ("a hash that is not text", lambda p: _edit(p, "config_sha256", 12)),
    ("a prefix with nothing after it", lambda p: _edit(p, "content_hash", PREFIX)),
    ("another schema", lambda p: _edit(p, "schema", "yakiire.market.graduation/2")),
    ("another kind", lambda p: _edit(p, "kind", "promotion")),
    ("a kind that cannot be hashed", lambda p: _edit(p, "kind", ["graduation"])),
    ("a stamp that is not a stamp", lambda p: _edit(p, "evaluated_at", "yesterday")),
    ("a tier that does not exist", lambda p: _edit(p, "from_tier", "gold")),
    ("a version that is not three numbers", lambda p: _edit(p, "version", "1.2")),
    ("a NaN in the signals", lambda p: _edit(p, "signals", {"x": float("nan")})),
    ("a value JSON cannot carry", lambda p: _edit(p, "signals", {"x": object()})),
    ("signals nested too deeply", lambda p: _edit(p, "signals", _deep(40))),
    ("a file over the size cap", lambda p: _edit(p, "signals", {"pad": "x" * (300 * 1024)})),
)


@pytest.mark.parametrize("edit", [pytest.param(edit, id=name) for name, edit in REFUSED_PAYLOADS])
def test_a_payload_that_is_not_exactly_the_move_shape_is_refused(
    edit: Callable[[dict[str, Any]], None],
) -> None:
    payload = _graduation_payload()
    edit(payload)
    with pytest.raises(EvidenceError) as caught:
        render_evidence_file(payload)
    assert exit_code_of(caught.value) == 2


def test_a_refusal_names_a_rule_and_never_a_value_of_the_payload() -> None:
    forged = {**_graduation_payload(), FORGED_NAME: FORGED_NAME}
    with pytest.raises(EvidenceError) as unknown:
        render_evidence_file(forged)
    assert FORGED_NAME not in str(unknown.value)
    payload = _graduation_payload()
    payload["content_hash"] = FORGED_NAME
    with pytest.raises(EvidenceError) as bad_hash:
        render_evidence_file(payload)
    assert FORGED_NAME not in str(bad_hash.value)
    with pytest.raises(EvidenceError) as bad_reason:
        render_evidence_file(_manual_demotion_payload(), reason=FORGED_NAME * 40)
    assert FORGED_NAME not in str(bad_reason.value)


# --- the file as bytes and the object -----------------------------------------------------------


def test_equal_inputs_give_identical_bytes_whatever_the_key_order() -> None:
    payload = _graduation_payload()
    reordered = dict(reversed(list(payload.items())))
    assert list(reordered) != list(payload)
    first = render_evidence_file(payload)
    second = render_evidence_file(reordered)
    assert first.data == second.data
    assert first.sha256 == second.sha256
    assert render_evidence_file(payload).data == first.data
    assert first.data.endswith(b"}\n")
    assert not first.data.endswith(b"\n\n")
    obj = json.loads(first.data)
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert first.data == canonical.encode("utf-8") + b"\n"


def test_a_stale_digest_in_the_payload_is_ignored_and_the_input_is_not_changed() -> None:
    payload = _graduation_payload()
    stale = {**payload, "evidence_sha256": PREFIX + ZERO_HASH}
    before = copy.deepcopy(stale)
    rendered = render_evidence_file(stale)
    assert stale == before
    assert rendered.data == render_evidence_file(payload).data
    assert rendered.sha256 != ZERO_HASH


def test_the_rendered_object_is_read_only_and_shares_nothing_with_the_input() -> None:
    payload = _graduation_payload()
    rendered = render_evidence_file(payload)
    payload["gates"].append({"id": "X1"})
    payload["signals"]["plugin"] = "changed"
    assert len(rendered.payload["gates"]) == 12
    assert rendered.payload["signals"]["plugin"] == PLUGIN
    assert isinstance(rendered.payload["gates"], tuple)
    with pytest.raises(TypeError):
        cast(Any, rendered.payload)["plugin"] = "other"
    with pytest.raises(dataclasses.FrozenInstanceError):
        _assign(rendered, "data", b"")


def test_the_rendered_object_is_the_one_that_was_written() -> None:
    rendered = render_evidence_file(_graduation_payload())
    obj = json.loads(rendered.data)
    assert set(rendered.payload) == set(obj)
    for key in ("schema", "kind", "plugin", "version", "content_hash", "evidence_sha256"):
        assert rendered.payload[key] == obj[key]


# --- the path -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("from_tier", "to_tier", "expected"),
    [
        (Tier.DOMAIN, Tier.CORE, "graduations/data-analyst/2026-12-20-domain-to-core.json"),
        (Tier.CORE, Tier.ALWAYS_ON, "graduations/data-analyst/2026-12-20-core-to-always-on.json"),
        (Tier.ALWAYS_ON, Tier.CORE, "graduations/data-analyst/2026-12-20-always-on-to-core.json"),
        (Tier.CORE, Tier.DOMAIN, "graduations/data-analyst/2026-12-20-core-to-domain.json"),
    ],
)
def test_the_path_names_the_plugin_the_day_and_the_move(
    from_tier: Tier, to_tier: Tier, expected: str
) -> None:
    assert evidence_path(PLUGIN, from_tier, to_tier, "2026-12-20T23:59:59Z") == expected


def test_a_plugin_name_of_exactly_64_characters_is_accepted() -> None:
    name = "a" * 64
    path = evidence_path(name, Tier.DOMAIN, Tier.CORE, "2026-01-02T00:00:00Z")
    assert path == f"graduations/{name}/2026-01-02-domain-to-core.json"


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".",
        "..",
        "../etc",
        "a/b",
        "/abs",
        "Data",
        "x" * 65,
        "a b",
        "-a",
        "a-",
        "a--b",
        "a_b",
        "a\nb",
        "a\x00b",
        "caf\u00e9",
        "a.json/../b",
    ],
    ids=repr,
)
def test_a_hostile_plugin_name_is_refused(name: str) -> None:
    with pytest.raises(EvidenceError) as caught:
        evidence_path(name, Tier.DOMAIN, Tier.CORE, "2026-12-20T00:00:00Z")
    assert exit_code_of(caught.value) == 2


@pytest.mark.parametrize(
    "stamp",
    [
        "",
        "x",
        "2026-12-20",
        "2026-12-20 00:00:00",
        "2026-12-20T00:00:00",
        "2026-12-20T00:00:00+00:00",
        "2026-13-01T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-12-20T25:00:00Z",
        "2026-12-20T00:00:00Zz",
        "2026-12-20T00:00:00Z\n",
    ],
    ids=repr,
)
def test_a_stamp_that_is_not_a_real_utc_stamp_is_refused(stamp: str) -> None:
    with pytest.raises(EvidenceError):
        evidence_path(PLUGIN, Tier.DOMAIN, Tier.CORE, stamp)


def test_a_move_that_keeps_the_tier_has_no_path() -> None:
    with pytest.raises(EvidenceError):
        evidence_path(PLUGIN, Tier.CORE, Tier.CORE, "2026-12-20T00:00:00Z")


def test_the_path_belongs_to_the_evidence_it_was_rendered_from() -> None:
    payload = _graduation_payload()
    path = evidence_path(
        payload["plugin"],
        Tier(payload["from_tier"]),
        Tier(payload["to_tier"]),
        payload["evaluated_at"],
    )
    assert path == "graduations/data-analyst/2026-12-20-domain-to-core.json"

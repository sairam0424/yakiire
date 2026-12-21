"""S12 part 2, wave 1 (unit N1): the neutral scan-extension seam, `yakiire.security.extension`.

The seam is plain values and one Protocol. What is pinned: `extension_from` answers "unavailable"
(exit 2, reason `extension_unavailable`) for everything that is not a mapping holding an object
with a callable `prepare` and `finish`, and returns that object otherwise; `requested()` is true
for each option that needs the extension and false for `home` alone; every value type refuses what
it must refuse (unscrubbed external text, an unknown severity or recommendation, a malformed reason
token, too many issues, a floor or an exit code outside its set) and is frozen.
"""

import sys
from collections.abc import Mapping, Sequence
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

import pytest

from yakiire.core.errors import YakiireError
from yakiire.core.terminal import printable
from yakiire.security.baseline import Baseline
from yakiire.security.errors import SecurityError
from yakiire.security.extension import (
    EXTENSION_KEY,
    ExtensionUnavailable,
    ExternalIssue,
    ExternalVerdict,
    Finished,
    Kind,
    Prepared,
    ScanExtension,
    ScanExtras,
    extension_from,
    is_display_safe,
)
from yakiire.security.models import ScanResult

SHA: Final = "ab" * 32
ESC: Final = "\x1b"
RLO: Final = "\u202e"
LINE_SEPARATOR: Final = "\u2028"
PARAGRAPH_SEPARATOR: Final = "\u2029"
SURROGATE: Final = "\ud800"
UNAVAILABLE_MESSAGE: Final = (
    "extension_unavailable: the scan extension is not loaded (the root command did not run)"
)
# What a parsed report can hand the adapter in place of a string: none of these can be hashed, so a
# membership test against a set raises TypeError unless the type is checked first.
UNHASHABLE: Final[tuple[object, ...]] = ([], ["high"], {}, {"a": 1}, {"high"}, bytearray(b"SAFE"))
BACKSLASH: Final = ord("\\")


def _kind(value: object) -> str:
    return type(value).__name__


class Conforming:
    """What a loaded extension looks like to the seam: a callable `prepare` and `finish`."""

    def prepare(self, extras: ScanExtras, *, ruleset_version: str) -> Prepared:
        return Prepared(None, None, None, None, (), 0)

    def finish(
        self,
        extras: ScanExtras,
        prepared: Prepared,
        results: Sequence[ScanResult],
        *,
        folders: Sequence[Path],
        rendered: str,
        exit_code: int,
        target_kind: Kind,
    ) -> Finished:
        return Finished((), exit_code)


class OnlyPrepare:
    def prepare(self, extras: ScanExtras, *, ruleset_version: str) -> Prepared:
        return Prepared(None, None, None, None, (), 0)


class OnlyFinish:
    def finish(self) -> None:
        return None


class NotCallable:
    prepare = "x"
    finish = "y"


def issue(**changes: Any) -> ExternalIssue:
    values: dict[str, Any] = {
        "rule": "R-1",
        "severity": "high",
        "file": "SKILL.md",
        "line": 3,
        "message": "a finding",
    }
    return ExternalIssue(**{**values, **changes})


def ok_verdict(**changes: Any) -> ExternalVerdict:
    values: dict[str, Any] = {
        "name": "skillspector",
        "status": "ok",
        "recommendation": "CAUTION",
        "reason": None,
        "exit": 0,
    }
    return ExternalVerdict(**{**values, **changes})


def error_verdict(**changes: Any) -> ExternalVerdict:
    values: dict[str, Any] = {
        "name": "skillspector",
        "status": "error",
        "recommendation": None,
        "reason": "skillspector_timeout",
    }
    return ExternalVerdict(**{**values, **changes})


def prepared(**changes: Any) -> Prepared:
    values: dict[str, Any] = {
        "tier": None,
        "baseline": None,
        "baseline_sha256": None,
        "external": None,
        "notes": (),
        "exit_floor": 0,
    }
    return Prepared(**{**values, **changes})


# --- the key, the types, the display test -------------------------------------------------------


def test_the_key_is_the_one_the_contract_names() -> None:
    assert EXTENSION_KEY == "yakiire.scan_extension"


@pytest.mark.parametrize(
    "text", ["", "plain", "caf\u00e9", "a b", "\U0001f600", "path/to/file.md", "tab\u00a0nbsp"]
)
def test_text_without_a_terminal_driving_character_is_display_safe(text: str) -> None:
    assert is_display_safe(text)


@pytest.mark.parametrize(
    "text",
    [
        ESC + "[2J",
        RLO,
        "\x00",
        "a\nb",
        "a\rb",
        "a\tb",
        LINE_SEPARATOR,
        PARAGRAPH_SEPARATOR,
        SURROGATE,
        "\u200b",  # zero-width space: a format character (Cf)
        "\x7f",
    ],
)
def test_text_with_a_control_format_surrogate_or_separator_is_not_display_safe(text: str) -> None:
    assert not is_display_safe(text)


# --- extension_from -----------------------------------------------------------------------------


def _case_id(obj: object) -> str:
    keys = ",".join(map(str, obj)) if isinstance(obj, dict) else ""
    return f"{type(obj).__name__}:{keys}"


@pytest.mark.parametrize(
    "obj",
    [
        None,
        {},
        [],
        (EXTENSION_KEY, Conforming()),
        "yakiire.scan_extension",
        42,
        Conforming(),
        {EXTENSION_KEY: None},
        {EXTENSION_KEY: object()},
        {EXTENSION_KEY: OnlyPrepare()},
        {EXTENSION_KEY: OnlyFinish()},
        {EXTENSION_KEY: NotCallable()},
        {"other": Conforming()},
        {EXTENSION_KEY.upper(): Conforming()},
    ],
    ids=_case_id,
)
def test_extension_from_raises_unavailable_for_anything_that_is_not_a_loaded_extension(
    obj: object,
) -> None:
    with pytest.raises(ExtensionUnavailable) as caught:
        extension_from(obj)
    assert caught.value.exit_code == 2
    assert caught.value.reason == "extension_unavailable"
    assert str(caught.value) == UNAVAILABLE_MESSAGE


def test_extension_from_returns_the_object_bound_to_the_key() -> None:
    extension = Conforming()
    assert extension_from({EXTENSION_KEY: extension}) is extension


def test_extension_from_accepts_any_mapping_not_only_a_dict() -> None:
    extension = Conforming()
    wrapped: Mapping[str, object] = MappingProxyType({EXTENSION_KEY: extension, "more": 1})
    assert extension_from(wrapped) is extension


def test_extension_from_never_returns_none() -> None:
    for obj in (None, {}, {EXTENSION_KEY: None}):
        with pytest.raises(ExtensionUnavailable):
            extension_from(obj)


def test_the_unavailable_error_is_a_security_error_of_the_package_with_exit_code_two() -> None:
    error = ExtensionUnavailable()
    assert isinstance(error, SecurityError)
    assert isinstance(error, YakiireError)
    assert ExtensionUnavailable.exit_code == 2
    assert ExtensionUnavailable.reason == "extension_unavailable"


def test_a_conforming_object_satisfies_the_protocol_for_the_type_checker() -> None:
    extension: ScanExtension = Conforming()
    result = extension.prepare(ScanExtras(), ruleset_version="1.0.0")
    assert result.exit_floor == 0
    assert extension.finish(
        ScanExtras(),
        result,
        (),
        folders=(),
        rendered="",
        exit_code=1,
        target_kind="skill",
    ) == Finished((), 1)


# --- ScanExtras ---------------------------------------------------------------------------------


def test_requested_is_false_for_no_option_at_all() -> None:
    assert ScanExtras().requested() is False


def test_requested_is_false_for_home_alone() -> None:
    assert ScanExtras(home=Path("/some/home")).requested() is False


@pytest.mark.parametrize(
    "extras",
    [
        ScanExtras(output=Path("report.txt")),
        ScanExtras(record=True),
        ScanExtras(baseline=Path("baseline.json")),
        ScanExtras(tier="domain"),
        ScanExtras(skillspector=True),
    ],
    ids=["output", "record", "baseline", "tier", "skillspector"],
)
def test_requested_is_true_for_each_option_that_needs_the_extension(extras: ScanExtras) -> None:
    assert extras.requested() is True


def test_requested_stays_true_when_home_is_added() -> None:
    assert ScanExtras(record=True, home=Path("/h")).requested() is True


def test_record_false_and_skillspector_false_do_not_request() -> None:
    assert ScanExtras(record=False, skillspector=False, output=None).requested() is False


# --- ExternalIssue ------------------------------------------------------------------------------


def test_a_clean_issue_is_built_and_compares_by_value() -> None:
    assert issue() == issue()
    assert hash(issue()) == hash(issue())


def test_an_issue_is_accepted_at_every_limit() -> None:
    built = issue(rule="r" * 80, file="f" * 4096, message="m" * 2000, line=0, severity="info")
    assert len(built.rule) == 80 and len(built.file) == 4096 and len(built.message) == 2000


@pytest.mark.parametrize("field", ["rule", "file", "message"])
@pytest.mark.parametrize(
    "bad", [ESC + "[2J", RLO, "a\x00b", "a\nb", LINE_SEPARATOR, SURROGATE, "\u200b"]
)
def test_an_issue_refuses_text_that_was_not_scrubbed(field: str, bad: str) -> None:
    with pytest.raises(ValueError):
        issue(**{field: "x" + bad})


@pytest.mark.parametrize(
    "changes",
    [
        {"severity": "urgent"},
        {"severity": "HIGH"},
        {"severity": ""},
        {"line": -1},
        {"line": True},
        {"line": 1.5},
        {"rule": ""},
        {"rule": "r" * 81},
        {"file": "f" * 4097},
        {"message": "m" * 2001},
        {"rule": None},
        {"file": 3},
    ],
)
def test_an_issue_refuses_a_value_outside_its_field(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        issue(**changes)


def test_the_refusal_of_an_issue_does_not_echo_the_offending_text() -> None:
    with pytest.raises(ValueError) as caught:
        issue(message="SENTINEL-9d2" + ESC)
    assert "SENTINEL-9d2" not in str(caught.value)


# --- ExternalVerdict ----------------------------------------------------------------------------


def test_an_ok_verdict_holds_what_the_scanner_said() -> None:
    verdict = ok_verdict(
        recommendation="DO_NOT_INSTALL",
        issues=(issue(), issue(rule="R-2")),
        version="2.13.1",
        score=7,
        severity="high",
        exit=1,
    )
    assert verdict.status == "ok"
    assert verdict.exit == 1
    assert len(verdict.issues) == 2


@pytest.mark.parametrize("recommendation", ["SAFE", "CAUTION", "DO_NOT_INSTALL"])
def test_an_ok_verdict_takes_each_known_recommendation(recommendation: str) -> None:
    assert ok_verdict(recommendation=recommendation).recommendation == recommendation


def test_an_ok_verdict_takes_exactly_two_hundred_issues() -> None:
    assert len(ok_verdict(issues=(issue(),) * 200).issues) == 200
    with pytest.raises(ValueError):
        ok_verdict(issues=(issue(),) * 201)


@pytest.mark.parametrize(
    "changes",
    [
        {"reason": "skillspector_timeout"},
        {"recommendation": "UNKNOWN"},
        {"recommendation": "safe"},
        {"recommendation": None},
        {"exit": 2},
        {"exit": -1},
        {"exit": None},
        {"exit": True},
        {"severity": "urgent"},
        {"score": -1},
        {"score": True},
        {"score": 1.5},
        {"version": "v" * 65},
        {"version": "1" + ESC},
        {"version": 3},
        {"issues": [issue()]},
        {"issues": ("not an issue",)},
        {"name": "other"},
    ],
)
def test_an_ok_verdict_refuses_what_it_must_refuse(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        ok_verdict(**changes)


def test_an_ok_verdict_takes_the_edge_values_of_its_optional_fields() -> None:
    built = ok_verdict(version="v" * 64, score=0, severity="info", exit=0)
    assert built.score == 0 and len(built.version or "") == 64


def test_an_error_verdict_holds_only_a_reason_token() -> None:
    verdict = error_verdict()
    assert verdict.status == "error"
    assert verdict.reason == "skillspector_timeout"
    assert verdict.recommendation is None and verdict.issues == ()


@pytest.mark.parametrize("reason", ["a", "skillspector_exit_1", "x" * 64, "0", "_", "a_0_b"])
def test_an_error_verdict_takes_a_token_of_the_allowed_alphabet(reason: str) -> None:
    assert error_verdict(reason=reason).reason == reason


@pytest.mark.parametrize(
    "reason",
    [
        "",
        "has space",
        "Capital",
        "x" * 65,
        "dash-ed",
        "dot.ted",
        "new\nline",
        "tab\t",
        "\u0663",  # an Arabic-Indic digit: str.isdigit says yes, the alphabet says no
        "caf\u00e9",
        None,
        3,
    ],
)
def test_an_error_verdict_refuses_a_reason_that_is_not_a_token(reason: object) -> None:
    with pytest.raises(ValueError):
        error_verdict(reason=reason)


@pytest.mark.parametrize(
    "changes",
    [
        {"recommendation": "SAFE"},
        {"version": "1.0"},
        {"score": 0},
        {"severity": "low"},
        {"exit": 1},
        {"issues": (issue(),)},
    ],
)
def test_an_error_verdict_refuses_every_field_but_its_reason(changes: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        error_verdict(**changes)


@pytest.mark.parametrize("status", ["done", "OK", "", None])
def test_a_verdict_refuses_a_status_that_is_not_ok_or_error(status: Any) -> None:
    with pytest.raises(ValueError):
        ExternalVerdict("skillspector", status, None, None)


# --- Prepared -----------------------------------------------------------------------------------


def test_a_prepared_value_with_nothing_set_is_valid() -> None:
    value = prepared()
    assert value.exit_floor == 0 and value.notes == () and value.home is None


@pytest.mark.parametrize("floor", [0, 3])
def test_a_prepared_value_takes_a_floor_of_zero_or_three(floor: int) -> None:
    assert prepared(exit_floor=floor).exit_floor == floor


@pytest.mark.parametrize("floor", [1, 2, 4, -1, True, None])
def test_a_prepared_value_refuses_any_other_floor(floor: object) -> None:
    with pytest.raises(ValueError):
        prepared(exit_floor=floor)


def test_a_prepared_value_refuses_a_hash_without_a_baseline() -> None:
    with pytest.raises(ValueError):
        prepared(baseline_sha256=SHA)


def test_a_prepared_value_takes_a_hash_with_a_baseline() -> None:
    baseline = Baseline("1.0.0", ())
    value = prepared(baseline=baseline, baseline_sha256=SHA, tier="domain")
    assert value.baseline is baseline and value.baseline_sha256 == SHA


@pytest.mark.parametrize("bad", ["", "AB" * 32, "ab" * 31, "ab" * 33, "zz" * 32, "g" * 64, 5])
def test_a_prepared_value_refuses_a_hash_that_is_not_sixty_four_lowercase_hex(bad: object) -> None:
    with pytest.raises(ValueError):
        prepared(baseline=Baseline("1.0.0", ()), baseline_sha256=bad)


@pytest.mark.parametrize("bad", [ESC + "[2J", RLO, "a\nb", "a\x00b", LINE_SEPARATOR])
def test_a_prepared_value_refuses_a_note_that_is_not_display_safe(bad: str) -> None:
    with pytest.raises(ValueError):
        prepared(notes=("reason: ok", "note: " + bad))


def test_a_prepared_value_refuses_notes_that_are_not_a_tuple_of_text() -> None:
    with pytest.raises(ValueError):
        prepared(notes=["reason: ok"])
    with pytest.raises(ValueError):
        prepared(notes=(3,))


def test_a_prepared_value_refuses_an_external_that_cannot_be_called() -> None:
    with pytest.raises(ValueError):
        prepared(external="skillspector")


def test_a_prepared_value_keeps_the_callable_it_was_given() -> None:
    def run(target: Path) -> ExternalVerdict:
        return error_verdict()

    assert prepared(external=run).external is run


# --- Finished -----------------------------------------------------------------------------------


@pytest.mark.parametrize("code", [0, 1, 2, 3])
def test_a_finished_value_takes_an_exit_code_from_zero_to_three(code: int) -> None:
    assert Finished(("note: x",), code).exit_code == code


@pytest.mark.parametrize("code", [4, -1, 255, True, None, 1.0])
def test_a_finished_value_refuses_any_other_exit_code(code: Any) -> None:
    with pytest.raises(ValueError):
        Finished((), code)


@pytest.mark.parametrize("bad", [ESC, RLO, "a\nb"])
def test_a_finished_value_refuses_a_note_that_is_not_display_safe(bad: str) -> None:
    with pytest.raises(ValueError):
        Finished(("note: " + bad,), 0)


# --- frozen and slotted -------------------------------------------------------------------------


VALUES: Final = {
    "ExternalIssue": (issue(), "rule"),
    "ExternalVerdict": (ok_verdict(), "status"),
    "ScanExtras": (ScanExtras(), "record"),
    "Prepared": (prepared(), "exit_floor"),
    "Finished": (Finished((), 0), "exit_code"),
}


@pytest.mark.parametrize("name", sorted(VALUES))
def test_every_value_type_refuses_assignment(name: str) -> None:
    value, field = VALUES[name]
    with pytest.raises(FrozenInstanceError):
        setattr(value, field, "changed")


@pytest.mark.parametrize("name", sorted(VALUES))
def test_every_value_type_has_slots_and_no_dict(name: str) -> None:
    value, _ = VALUES[name]
    assert "__slots__" in vars(type(value))
    assert not hasattr(value, "__dict__")


@pytest.mark.parametrize("name", sorted(VALUES))
def test_every_value_type_can_be_hashed(name: str) -> None:
    value, _ = VALUES[name]
    assert isinstance(hash(value), int)


# --- a value that cannot be hashed is a ValueError, like every other refusal --------------------
# The SkillSpector adapter builds these values from parsed JSON inside a function that must never
# raise for a runtime failure and guards only against ValueError; a TypeError would escape it.


@pytest.mark.parametrize("bad", UNHASHABLE, ids=_kind)
@pytest.mark.parametrize("field", ["rule", "severity", "file", "line", "message"])
def test_an_issue_refuses_a_value_that_cannot_be_hashed_with_a_value_error(
    field: str, bad: object
) -> None:
    with pytest.raises(ValueError):
        issue(**{field: bad})


@pytest.mark.parametrize("bad", UNHASHABLE, ids=_kind)
@pytest.mark.parametrize(
    "field",
    [
        "name",
        "status",
        "recommendation",
        "reason",
        "issues",
        "version",
        "score",
        "severity",
        "exit",
    ],
)
def test_an_ok_verdict_refuses_a_value_that_cannot_be_hashed_with_a_value_error(
    field: str, bad: object
) -> None:
    with pytest.raises(ValueError):
        ok_verdict(**{field: bad})


@pytest.mark.parametrize("bad", UNHASHABLE, ids=_kind)
@pytest.mark.parametrize(
    "field",
    [
        "name",
        "status",
        "reason",
        "recommendation",
        "issues",
        "version",
        "score",
        "severity",
        "exit",
    ],
)
def test_an_error_verdict_refuses_a_value_that_cannot_be_hashed_with_a_value_error(
    field: str, bad: object
) -> None:
    with pytest.raises(ValueError):
        error_verdict(**{field: bad})


@pytest.mark.parametrize("bad", UNHASHABLE, ids=_kind)
@pytest.mark.parametrize("field", ["exit_floor", "notes", "external", "baseline_sha256"])
def test_a_prepared_value_refuses_a_value_that_cannot_be_hashed_with_a_value_error(
    field: str, bad: object
) -> None:
    baseline = Baseline("1.0.0", ())
    with pytest.raises(ValueError):
        prepared(baseline=baseline, **{field: bad})


@pytest.mark.parametrize("bad", UNHASHABLE, ids=_kind)
def test_a_prepared_value_refuses_a_note_that_cannot_be_hashed_with_a_value_error(
    bad: object,
) -> None:
    with pytest.raises(ValueError):
        prepared(notes=(bad,))


@pytest.mark.parametrize("bad", UNHASHABLE, ids=_kind)
def test_a_finished_value_refuses_an_exit_code_or_notes_that_cannot_be_hashed(bad: Any) -> None:
    with pytest.raises(ValueError):
        Finished((), bad)
    with pytest.raises(ValueError):
        Finished(bad, 0)
    with pytest.raises(ValueError):
        Finished((bad,), 0)


# --- the display test against the terminal's own escape --------------------------------------


def test_is_display_safe_agrees_with_what_printable_leaves_alone_for_every_code_point() -> None:
    # printable() doubles a backslash so a name cannot pose as an escape. That is its own rule, not
    # a verdict about display safety, so U+005C is the one code point left out of the comparison.
    disagreements = [
        f"U+{point:04X}"
        for point in range(sys.maxunicode + 1)
        if point != BACKSLASH
        and is_display_safe(chr(point)) != (printable(chr(point)) == chr(point))
    ]
    assert disagreements == []


def test_the_one_code_point_the_comparison_leaves_out_is_the_backslash() -> None:
    assert is_display_safe("\\")
    assert printable("\\") != "\\"

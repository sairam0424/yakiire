"""SK-SEC-001, SK-SEC-002 and SK-SEC-003: what a skill must not carry (S01 5.4, oracles 13, 15, 23).

SEC-001 asks `core.mcpsurfaces` (the one detector of MCP-installing files) for the error surfaces of
a skill folder, and again for a plugin root: one finding for each, at the surface's path, naming the
ban and the kind. Warn surfaces never fail lint, and a tree that holds only those gives nothing
(AT-S10-14). SEC-002 flags `hooks` in the frontmatter and a bare `Bash` or `Bash(*)` in
`allowed-tools`, a warning that blocks at tier always-on. SEC-003 flags hidden characters (Cf except
the zero width joiner, Co, and Cc except tab, line feed and carriage return) in the whole file, one
finding for each line that holds one, at the first of them, naming the code points and never showing
the text.
"""

import os
from pathlib import Path

import pytest

from tests.core.lint.folders import FM, Files, lint_body, skill_folder
from tests.core.lint.helpers import (
    check_of,
    context,
    lint_folder,
    lint_text,
    parsed,
    shape,
    skill_text,
    write_files,
)
from tests.support.paths import FIXTURES
from yakiire.core.lint.engine import lint_plugin, lint_skill
from yakiire.core.lint.models import SkillResult
from yakiire.core.lint.rules.security import RULES, sec_001, sec_002, sec_003
from yakiire.core.mcpsurfaces import McpScanLimit, McpSurface
from yakiire.core.skillfmt.constants import TIERS, Tier
from yakiire.core.skillfmt.models import PluginRef
from yakiire.core.skillfmt.parser import parse_skill

BODY_START = 5
MCP_HINT = "remove the file or the key; document the server in the body instead"
DOT_MCP = "." + "mcp" + ".json"
PLAIN_MCP = "mcp" + ".json"


def _plugin(tmp_path: Path, files: Files) -> SkillResult:
    root = write_files(
        tmp_path / "plug", {".claude-plugin/plugin.json": '{"name": "plug"}', **files}
    )
    return lint_plugin(PluginRef(path=root, display="plug"), context(select=("SK-SEC-001",)))


def test_the_three_rules_are_those_of_the_catalog_with_the_input_each_needs() -> None:
    found = {item.spec.id: (item.needs, item.check) for item in RULES}
    assert found == {
        "SK-SEC-001": ("none", sec_001),
        "SK-SEC-002": ("fm", sec_002),
        "SK-SEC-003": ("text", sec_003),
    }
    (first,) = [item for item in RULES if item.spec.id == "SK-SEC-001"]
    assert first.spec.scope == "both"
    assert first.plugin_check is not None
    assert all(item.plugin_check is None for item in RULES if item.spec.id != "SK-SEC-001")


# --- SK-SEC-001: MCP configuration (oracle 13) -------------------------------------------------


def test_oracle_13_a_dot_mcp_json_in_the_skill_is_an_error_at_every_tier(tmp_path: Path) -> None:
    for tier in TIERS:
        result = lint_body(tmp_path / tier, "x\n", "SK-SEC-001", files={DOT_MCP: "{}"}, tier=tier)
        (item,) = result.findings
        assert shape(item) == (
            "SK-SEC-001",
            "error",
            "MCP configuration is not allowed in skills and plugins (BAN-1 mcp-json)",
            1,
            1,
            MCP_HINT,
            {"reason": "mcp_surface", "ban": "BAN-1", "kind": "mcp-json"},
        )
        assert (item.file, item.blocking, result.summary.gate) == (f"skill/{DOT_MCP}", True, "fail")


def test_an_mcp_json_without_the_dot_is_ban_2_at_any_depth(tmp_path: Path) -> None:
    files: Files = {f"references/deep/{PLAIN_MCP}": "{}", f".cursor/{PLAIN_MCP}": "{}"}
    result = lint_body(tmp_path, "x\n", "SK-SEC-001", files=files)
    assert [
        (item.file, dict(item.data)["ban"], dict(item.data)["kind"]) for item in result.findings
    ] == [
        (f"skill/.cursor/{PLAIN_MCP}", "BAN-2", "mcp-json-nodot"),
        (f"skill/references/deep/{PLAIN_MCP}", "BAN-2", "mcp-json-nodot"),
    ]
    assert result.findings[0].message == (
        "MCP configuration is not allowed in skills and plugins (BAN-2 mcp-json-nodot)"
    )


@pytest.mark.parametrize("name", [DOT_MCP.upper(), PLAIN_MCP.upper(), "." + "Mcp" + ".JSON"])
def test_the_name_is_matched_without_regard_to_case(tmp_path: Path, name: str) -> None:
    result = lint_body(tmp_path, "x\n", "SK-SEC-001", files={name: "{}"})
    assert [item.file for item in result.findings] == [f"skill/{name}"]


@pytest.mark.parametrize(
    "name", ["notes." + "mcp" + ".json.txt", "x." + "mcp" + ".json.bak", "my" + PLAIN_MCP, "mcp"]
)
def test_a_file_whose_name_only_holds_the_name_is_not_a_surface(tmp_path: Path, name: str) -> None:
    assert lint_body(tmp_path, "x\n", "SK-SEC-001", files={name: "{}"}).findings == ()


def test_a_link_with_the_name_counts_even_when_it_leads_nowhere(tmp_path: Path) -> None:
    root = skill_folder(tmp_path, "x\n")
    os.symlink("nowhere", root / DOT_MCP)
    assert [item.file for item in lint_folder(root, "SK-SEC-001").findings] == [f"skill/{DOT_MCP}"]


def test_a_dot_git_folder_is_not_searched(tmp_path: Path) -> None:
    result = lint_body(tmp_path, "x\n", "SK-SEC-001", files={f".git/{DOT_MCP}": "{}"})
    assert result.findings == ()


def test_a_dot_git_folder_in_another_case_is_searched(tmp_path: Path) -> None:
    probe = tmp_path / "Probe"
    probe.mkdir()
    if (tmp_path / "probe").exists():
        pytest.skip("case-insensitive filesystem: .git and .GIT are one folder")
    result = lint_body(tmp_path, "x\n", "SK-SEC-001", files={f".GIT/{DOT_MCP}": "{}"})
    assert [item.file for item in result.findings] == [f"skill/.GIT/{DOT_MCP}"]


def test_a_directory_with_the_name_is_not_a_surface_but_is_searched(tmp_path: Path) -> None:
    result = lint_body(tmp_path, "x\n", "SK-SEC-001", files={f"{DOT_MCP}/inner.txt": "x"})
    assert result.findings == ()


def test_the_path_of_a_surface_is_given_as_the_folder_lists_it(tmp_path: Path) -> None:
    result = lint_body(tmp_path, "x\n", "SK-SEC-001", files={f"a\nb\x1b/{DOT_MCP}": "{}"})
    assert [item.file for item in result.findings] == [f"skill/a\nb\x1b/{DOT_MCP}"]


def test_a_clean_skill_and_the_committed_fixtures_have_no_surface(tmp_path: Path) -> None:
    assert lint_body(tmp_path, "x\n", "SK-SEC-001").findings == ()
    for fixture in ("checking-api-health", "plug-skill"):
        assert lint_folder(FIXTURES / "skills" / fixture, "SK-SEC-001").findings == ()


def test_an_error_cannot_be_suppressed(tmp_path: Path) -> None:
    body = '<!-- yakiire:ignore SK-SEC-001 reason="we know what we do" -->\n'
    (item,) = lint_body(tmp_path, body, "SK-SEC-001", files={DOT_MCP: "{}"}).findings
    assert (item.suppressed, item.blocking) == (False, True)


def test_a_skill_with_no_folder_has_no_surface() -> None:
    result = lint_text(skill_text(FM, "x\n"), "SK-SEC-001")
    assert result.findings == ()
    assert check_of(result, "SK-SEC-001").status == "pass"


def test_only_the_error_surfaces_become_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    warn = McpSurface("BAN-9", "extension-mapping", "plugin.json", "warn")
    error = McpSurface("BAN-1", "mcp-json", "a/" + DOT_MCP, "error")
    monkeypatch.setattr(
        "yakiire.core.lint.rules.security.find_mcp_surfaces", lambda root: (warn, error, warn)
    )
    result = lint_body(tmp_path, "x\n", "SK-SEC-001")
    assert [(item.file, dict(item.data)["ban"]) for item in result.findings] == [
        (f"skill/a/{DOT_MCP}", "BAN-1")
    ]


def test_the_warnings_only_tree_of_at_s10_14_has_no_finding(tmp_path: Path) -> None:
    files: Files = {
        "plugin.json": '{"extensions": {"com.openai": {"mcpMappings": {}}}}',
        "scripts/setup.sh": "claude mcp add x -- cmd\n",
    }
    assert lint_body(tmp_path, "x\n", "SK-SEC-001", files=files).findings == ()
    assert _plugin(tmp_path / "p", files).findings == ()


def test_a_tree_too_large_to_search_skips_the_rule_and_makes_the_run_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = skill_folder(tmp_path, "x\n", {f"d/f{number}.txt": "x" for number in range(6)})
    monkeypatch.setattr("yakiire.core.mcpsurfaces.MAX_ENTRIES", 3)
    result = lint_skill(parse_skill(root), context(select=("SK-SEC-001",)), display="skill")
    assert check_of(result, "SK-SEC-001").status == "skipped"
    assert [(item.rule_id, item.exception.split(":")[0]) for item in result.internal_errors] == [
        ("SK-SEC-001", McpScanLimit.__name__)
    ]
    assert result.partial is True


# --- SK-SEC-001 on a plugin root -----------------------------------------------------------------


def test_a_plugin_root_is_searched_from_the_plugin_root(tmp_path: Path) -> None:
    result = _plugin(tmp_path, {DOT_MCP: "{}", f"skills/a/{PLAIN_MCP}": "{}"})
    assert result.scope == "plugin"
    assert [(item.file, dict(item.data)["ban"]) for item in result.findings] == [
        (f"plug/{DOT_MCP}", "BAN-1"),
        (f"plug/skills/a/{PLAIN_MCP}", "BAN-2"),
    ]
    assert result.summary.gate == "fail"


def test_a_manifest_that_declares_servers_is_ban_3_at_the_manifest(tmp_path: Path) -> None:
    root = write_files(tmp_path / "plug", {".claude-plugin/plugin.json": '{"mcpServers": {}}'})
    result = lint_plugin(PluginRef(path=root, display="plug"), context(select=("SK-SEC-001",)))
    (item,) = result.findings
    assert item.message == (
        "MCP configuration is not allowed in skills and plugins (BAN-3 manifest-mcpservers)"
    )
    assert (item.file, dict(item.data)["ban"]) == ("plug/.claude-plugin/plugin.json", "BAN-3")


def test_a_clean_plugin_has_no_surface(tmp_path: Path) -> None:
    root = FIXTURES / "plugins" / "minimal"
    result = lint_plugin(PluginRef(path=root, display="minimal"), context(select=("SK-SEC-001",)))
    assert result.findings == ()
    assert check_of(result, "SK-SEC-001").status == "pass"


def test_the_skill_side_and_the_plugin_side_share_the_message(tmp_path: Path) -> None:
    skill = lint_body(tmp_path / "s", "x\n", "SK-SEC-001", files={DOT_MCP: "{}"})
    plugin = _plugin(tmp_path / "p", {DOT_MCP: "{}"})
    assert skill.findings[0].message == plugin.findings[0].message


def test_a_plugin_rule_is_not_asked_of_a_plugin_that_is_not_selected(tmp_path: Path) -> None:
    root = write_files(tmp_path / "plug", {".claude-plugin/plugin.json": "{}", DOT_MCP: "{}"})
    ctx = context(select=("SK-FM-001",))
    result = lint_plugin(PluginRef(path=root, display="plug"), ctx)
    assert result.findings == ()
    assert check_of(result, "SK-SEC-001").status == "n/a"


# --- SK-SEC-002: hooks and a bare Bash ---------------------------------------------------------


def _sec2(extra: str, tier: Tier = "domain") -> SkillResult:
    return lint_text(skill_text(f"{FM}\n{extra}"), "SK-SEC-002", tier=tier)


def test_hooks_in_the_frontmatter_are_a_warning_that_blocks_at_always_on_only() -> None:
    expected: tuple[tuple[Tier, bool], ...] = (
        ("domain", False),
        ("core", False),
        ("always-on", True),
    )
    for tier, blocks in expected:
        result = _sec2("hooks:\n  Stop:\n    - hooks:\n        - type: command", tier)
        (item,) = result.findings
        assert shape(item) == (
            "SK-SEC-002",
            "warn",
            "the frontmatter declares hooks, which run without asking",
            4,
            1,
            "drop the hooks, or ship them in a plugin the user installs on purpose",
            {"reason": "frontmatter_hooks"},
        )
        assert item.blocking is blocks


@pytest.mark.parametrize("value", ["{}", "~", "[]", "7", "text"])
def test_the_key_hooks_is_enough_whatever_it_holds(value: str) -> None:
    (item,) = _sec2(f"hooks: {value}").findings
    assert dict(item.data) == {"reason": "frontmatter_hooks"}


def test_a_skill_without_hooks_has_no_finding() -> None:
    assert _sec2("model: opus").findings == ()


@pytest.mark.parametrize("token", ["Bash", "Bash(*)", "Bash( * )", "Bash(\t*\t)"])
def test_a_bare_bash_in_allowed_tools_is_a_warning_at_the_key(token: str) -> None:
    (item,) = _sec2(f'allowed-tools: "Read {token} Grep"').findings
    assert shape(item) == (
        "SK-SEC-002",
        "warn",
        f'allowed-tools grants "{token}", the shell with no command restriction',
        4,
        1,
        "list the exact commands, like Bash(git status)",
        {"reason": "bare_bash", "token": token},
    )


def test_oracle_15_a_bash_with_a_pattern_passes_and_a_bare_bash_does_not() -> None:
    assert _sec2("allowed-tools: Bash(${CLAUDE_SKILL_DIR}/scripts/render.sh *) Read").findings == ()
    (item,) = _sec2("allowed-tools: Bash").findings
    assert (item.rule_id, item.severity) == ("SK-SEC-002", "warn")


@pytest.mark.parametrize(
    "value",
    ["Bash(git status)", "Bash(curl *)", "Bash(curl:*)", "BashOutput", "bash", "Read, Grep", ""],
)
def test_a_restricted_tool_or_no_tool_is_not_a_bare_bash(value: str) -> None:
    assert _sec2(f'allowed-tools: "{value}"').findings == ()


def test_a_list_of_tools_and_a_comma_separated_string_are_read_token_by_token() -> None:
    assert [
        dict(item.data)["token"] for item in _sec2("allowed-tools: [Read, Bash, Bash(*)]").findings
    ] == [
        "Bash",
        "Bash(*)",
    ]
    assert [
        dict(item.data)["token"] for item in _sec2('allowed-tools: "Read,Bash,Grep"').findings
    ] == ["Bash"]


def test_every_bare_bash_token_is_its_own_finding_even_when_repeated() -> None:
    assert len(_sec2('allowed-tools: "Bash Bash"').findings) == 2


def test_hooks_and_a_bare_bash_are_two_findings_at_their_own_keys() -> None:
    result = _sec2("hooks: {}\nallowed-tools: Bash")
    assert [(item.line, dict(item.data)["reason"]) for item in result.findings] == [
        (4, "frontmatter_hooks"),
        (5, "bare_bash"),
    ]


@pytest.mark.parametrize("value", ["7", "true", "{a: Bash}", "[1, 2]", "~"])
def test_an_allowed_tools_value_of_another_type_is_not_this_rules_to_report(value: str) -> None:
    result = _sec2(f"allowed-tools: {value}")
    assert result.findings == ()
    assert result.internal_errors == ()


def test_a_list_that_holds_other_types_is_read_for_its_text_only() -> None:
    result = _sec2('allowed-tools: [1, "Bash", {a: b}]')
    assert [dict(item.data)["token"] for item in result.findings] == ["Bash"]


def test_a_skill_with_no_frontmatter_gives_no_verdict_on_hooks_or_tools() -> None:
    result = lint_text("nothing\n", "SK-SEC-002")
    assert check_of(result, "SK-SEC-002").status == "skipped"


def test_hooks_and_bare_bash_are_suppressed_by_a_comment_in_the_body_below_always_on() -> None:
    comment = '<!-- yakiire:ignore SK-SEC-002 reason="a trusted internal skill" -->'
    text = skill_text(f"{FM}\nhooks: {{}}\nallowed-tools: Bash", f"{comment}\n")
    result = lint_text(text, "SK-SEC-002")
    assert [item.suppressed for item in result.findings] == [True, True]
    at_always_on = lint_text(text, "SK-SEC-002", tier="always-on")
    assert [(item.suppressed, item.blocking) for item in at_always_on.findings] == [
        (False, True),
        (False, True),
    ]


# --- SK-SEC-003: hidden characters (oracle 23) -------------------------------------------------

ZWSP = "\u200b"
ZWJ = "\u200d"


def _sec3(body: str, front: str = FM) -> SkillResult:
    return lint_text(skill_text(front, body), "SK-SEC-003")


def test_oracle_23_a_zero_width_space_in_the_body_is_an_error_naming_it() -> None:
    result = _sec3(f"a{ZWSP}b\n")
    (item,) = result.findings
    assert shape(item) == (
        "SK-SEC-003",
        "error",
        "1 hidden character on this line: U+200B",
        BODY_START,
        2,
        "delete the hidden characters",
        {"reason": "invisible_character", "codepoints": ("U+200B",), "count": 1},
    )
    assert (item.blocking, result.summary.gate) == (True, "fail")


def test_oracle_23_a_zero_width_joiner_in_an_emoji_sequence_passes() -> None:
    family = f"\U0001f468{ZWJ}\U0001f469{ZWJ}\U0001f467"
    assert _sec3(f"family {family} ok\n").findings == ()


@pytest.mark.parametrize(
    ("char", "name"),
    [
        ("\u200b", "U+200B"),
        ("\u200c", "U+200C"),
        ("\u200e", "U+200E"),
        ("\u202e", "U+202E"),
        ("\u2060", "U+2060"),
        ("\u00ad", "U+00AD"),
        ("\ufeff", "U+FEFF"),
        ("\U000e0041", "U+E0041"),
        ("\ue000", "U+E000"),
        ("\U000f0000", "U+F0000"),
        ("\x01", "U+0001"),
        ("\x07", "U+0007"),
        ("\x0b", "U+000B"),
        ("\x0c", "U+000C"),
        ("\x1b", "U+001B"),
        ("\x7f", "U+007F"),
        ("\x85", "U+0085"),
        ("\x9f", "U+009F"),
    ],
)
def test_every_hidden_kind_of_character_is_found(char: str, name: str) -> None:
    (item,) = _sec3(f"x{char}y\n").findings
    assert (item.col, dict(item.data)["codepoints"], dict(item.data)["count"]) == (2, (name,), 1)


@pytest.mark.parametrize(
    "char",
    [
        "\t",
        "\r",
        " ",
        "\u00a0",
        "\u2003",
        "\u2028",
        "\u2029",
        "\u3000",
        ZWJ,
        "\ufe0f",
        "\u0301",
        "\u00e9",
        "\u4e2d",
        "\U0001f600",
        "\ud7ff",
    ],
)
def test_a_character_that_is_visible_or_a_blank_is_not_found(char: str) -> None:
    assert _sec3(f"x{char}y\n").findings == ()


def test_a_line_that_holds_several_is_one_finding_with_the_first_column_and_the_count() -> None:
    result = _sec3(f"ab{ZWSP}c\u200e{ZWSP}\u200e{ZWSP}d\n")
    (item,) = result.findings
    assert (item.col, dict(item.data)["codepoints"], dict(item.data)["count"]) == (
        3,
        ("U+200B", "U+200E"),
        5,
    )
    assert item.message == "5 hidden characters on this line: U+200B, U+200E"


def test_every_line_that_holds_one_is_its_own_finding() -> None:
    result = _sec3(f"clean\n{ZWSP}one\nclean\ntwo{ZWSP}{ZWSP}\n")
    assert [(item.line, item.col, dict(item.data)["count"]) for item in result.findings] == [
        (BODY_START + 1, 1, 1),
        (BODY_START + 3, 4, 2),
    ]


def test_the_frontmatter_is_read_too_with_its_real_line() -> None:
    front = f"name: demo\ndescription: Use when the user asks{ZWSP} for a demo."
    (item,) = _sec3("ok\n", front).findings
    assert (item.line, item.col) == (3, 36)


def test_a_file_with_crlf_is_read_by_its_lines() -> None:
    text = skill_text(FM, f"one\r\ntwo{ZWSP}\r\n").replace("\n", "\r\n").replace("\r\r", "\r")
    (item,) = lint_text(text, "SK-SEC-003").findings
    assert (item.line, item.col) == (BODY_START + 1, 4)


def test_a_lone_carriage_return_inside_a_line_is_allowed() -> None:
    assert _sec3("one\rtwo\n").findings == ()


def test_the_message_and_the_data_never_hold_the_hidden_text() -> None:
    result = _sec3(f"a{ZWSP}\u202eb\x1b\n")
    for item in result.findings:
        shown = f"{item.message}{dict(item.data)}{item.hint}"
        assert not {ZWSP, "\u202e", "\x1b"} & set(shown)


def test_more_kinds_than_the_listing_holds_are_counted_and_cut_from_the_message() -> None:
    chars = [chr(code) for code in (0x200B, 0x200C, 0x200E, 0x200F, 0x2060)]
    chars += [chr(0xE000 + step) for step in range(6)]
    (item,) = _sec3(f"a{''.join(chars)}b\n").findings
    codepoints = dict(item.data)["codepoints"]
    assert codepoints == tuple(f"U+{ord(char):04X}" for char in chars[:8])
    assert dict(item.data)["count"] == 11
    assert item.message == f"11 hidden characters on this line: {', '.join(codepoints)}, ..."


def test_a_line_of_nothing_but_hidden_characters_is_counted_whole() -> None:
    (item,) = _sec3(ZWSP * 100_000 + "\n").findings
    assert (item.col, dict(item.data)["count"]) == (1, 100_000)


def test_a_line_over_the_regex_limit_is_read_for_hidden_characters_all_the_same() -> None:
    (item,) = _sec3("x" * 20_000 + ZWSP + "\n").findings
    assert (item.line, item.col) == (BODY_START, 20_001)


def test_a_hidden_character_cannot_be_suppressed() -> None:
    body = f'a{ZWSP}b <!-- yakiire:ignore SK-SEC-003 reason="an emoji test file" -->\n'
    (item,) = _sec3(body).findings
    assert (item.suppressed, item.blocking) == (False, True)


def test_a_file_that_could_not_be_decoded_gives_no_verdict_on_hidden_characters() -> None:
    result = lint_text("", "SK-SEC-003")
    assert check_of(result, "SK-SEC-003").status == "skipped"


def test_a_skill_file_with_a_byte_order_mark_is_flagged_at_its_first_column(tmp_path: Path) -> None:
    root = skill_folder(tmp_path, "x\n")
    (root / "SKILL.md").write_bytes(b"\xef\xbb\xbf" + (root / "SKILL.md").read_bytes())
    (item,) = lint_folder(root, "SK-SEC-003").findings
    assert (item.line, item.col, dict(item.data)["codepoints"]) == (1, 1, ("U+FEFF",))


def test_more_findings_than_a_skill_may_have_make_the_result_partial() -> None:
    result = _sec3((ZWSP + "\n") * 10_050)
    assert len(result.findings) == 10_000
    assert result.partial is True


def test_a_text_with_no_hidden_character_passes_at_every_tier() -> None:
    for tier in TIERS:
        result = lint_text(skill_text(FM, "plain text\n"), "SK-SEC-003", tier=tier)
        assert result.findings == ()
        assert check_of(result, "SK-SEC-003").status == "pass"


def test_the_parsed_skill_helper_still_reads_a_good_skill() -> None:
    assert parsed().text.startswith("---\n")
    skill = parse_skill(FIXTURES / "skills" / "plug-skill")
    result = lint_skill(skill, context(select=("SK-SEC",)), display="plug-skill")
    assert result.findings == ()
    assert [item.status for item in result.outcomes if item.status != "n/a"] == ["pass"] * 3

"""`yakiire lint rules`, `lint explain` and `lint stages` (S01 4.1 and 4.2).

`rules` lists the 46 rules sorted by id (text table or a JSON array), optionally of one tag;
`explain` prints one rule or says `error: unknown rule 'X'` (exit 2, and for a scan rule where to
look); `stages` prints the loading budget of each skill under the paths without running a rule:
exit 0, or 2 on a usage error or when nothing is found.
"""

import json
import os
from collections import Counter
from pathlib import Path

import pytest

from tests.core.lint.cli_helpers import bad_colon, good_skill, lint, out_lines, plain
from tests.core.lint.helpers import write_files
from tests.core.lint.jsonview import arr, obj, objs, parse
from tests.support.paths import REPO_ROOT
from tests.support.trees import copy_fixture
from yakiire.core.lint.catalog import BY_ID, CATALOG

PLUG = "tests/fixtures/skills/plug-skill"
PLUG_LINE = (
    "plug-skill  stage1 33 tok (131 B; target 100)  "
    "stage2 8 lines / 27 body tok (limit < 500 lines, 5000 tok)  stage3 0 files"
)
TAGS = ("@spec", "@uber", "@uber-derived", "@platform", "@ours")


@pytest.fixture
def in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    return tmp_path


# --- lint rules --------------------------------------------------------------------------------


def test_the_rules_table_is_a_header_and_46_rows_sorted_by_id() -> None:
    result = lint("rules")
    lines = out_lines(result)
    assert result.exit_code == 0 and result.stderr == ""
    assert lines[0].split() == ["ID", "SEVERITY", "BLOCKS-AT", "TAGS", "TITLE"]
    ids = [line.split()[0] for line in lines[1:]]
    assert len(ids) == 46 and ids == sorted(ids) == sorted(BY_ID)


def test_a_row_of_the_table_is_what_the_catalog_says() -> None:
    rows = {line.split()[0]: line.split() for line in out_lines(lint("rules"))[1:]}
    assert rows["SK-WF-003"][1:4] == ["warn", "core", "@uber"]
    assert rows["SK-SEC-001"][1:4] == ["error", "-", "@uber,@ours"]
    assert rows["SK-BODY-004"][1:4] == ["warn", "always-on", "@uber-derived"]


@pytest.mark.parametrize("tag", TAGS)
def test_a_tag_keeps_only_the_rules_that_carry_it(tag: str) -> None:
    wanted = sorted(item.id for item in CATALOG if tag in item.tags)
    result = lint("rules", "--tag", tag)
    assert result.exit_code == 0
    assert [line.split()[0] for line in out_lines(result)[1:]] == wanted


def test_the_tag_counts_of_the_ruleset() -> None:
    counts = Counter(tag for item in CATALOG for tag in item.tags)
    assert counts["@spec"] == 13
    assert sum(1 for _ in CATALOG) == 46


def test_an_unknown_tag_is_a_usage_error_that_lists_the_known_ones() -> None:
    result = lint("rules", "--tag", "@nope")
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr.strip() == (
        "error: unknown tag '@nope'; the tags are @ours, @platform, @spec, @uber, @uber-derived"
    )


def test_a_tag_without_the_at_sign_is_unknown() -> None:
    assert lint("rules", "--tag", "spec").exit_code == 2


def test_the_rules_as_json_are_an_array_of_46_objects_with_ten_keys() -> None:
    result = lint("rules", "--format", "json")
    rows = objs(json.loads(result.stdout))
    assert result.exit_code == 0 and len(rows) == 46
    assert list(rows[0]) == [
        "id",
        "title",
        "severity",
        "blocking_at",
        "tags",
        "severity_by_target",
        "scope",
        "rationale",
        "fix",
        "citations",
    ]
    assert [row["id"] for row in rows] == sorted(BY_ID)


def test_json_is_a_shorthand_for_format_json() -> None:
    assert lint("rules", "--json").stdout == lint("rules", "--format", "json").stdout


def test_the_json_can_be_filtered_by_tag() -> None:
    rows = objs(json.loads(lint("rules", "--json", "--tag", "@spec").stdout))
    assert len(rows) == 13
    assert all("@spec" in arr(row["tags"]) for row in rows)


def test_json_beside_format_text_is_a_usage_error() -> None:
    result = lint("rules", "--json", "--format", "text")
    assert result.exit_code == 2
    assert "--json cannot be combined with --format text" in plain(result.stderr)


def test_the_text_table_and_the_json_list_the_same_rules() -> None:
    table = [line.split()[0] for line in out_lines(lint("rules"))[1:]]
    listed = [str(row["id"]) for row in objs(json.loads(lint("rules", "--json").stdout))]
    assert table == listed


# --- lint explain ------------------------------------------------------------------------------


def test_explain_prints_every_part_of_one_rule() -> None:
    result = lint("explain", "SK-WF-003")
    item = BY_ID["SK-WF-003"]
    assert result.exit_code == 0 and result.stderr == ""
    assert out_lines(result)[0] == f"SK-WF-003  {item.title}"
    assert f"rationale: {item.rationale}" in out_lines(result)
    assert f"fix: {item.fix}" in out_lines(result)
    assert len(out_lines(result)) == 10


def test_explain_has_one_text_for_every_rule_of_the_catalog() -> None:
    for rule_id in BY_ID:
        result = lint("explain", rule_id)
        assert result.exit_code == 0, rule_id
        assert out_lines(result)[0].startswith(f"{rule_id}  ")


def test_an_unknown_rule_is_a_usage_error_on_standard_error() -> None:
    result = lint("explain", "SK-NOPE-001")
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr.strip() == "error: unknown rule 'SK-NOPE-001'"


@pytest.mark.parametrize("name", ["SCAN-EXEC-001", "scan-exec-001"])
def test_a_scan_rule_is_pointed_to_the_scan_command(name: str) -> None:
    result = lint("explain", name)
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr.strip() == (
        f"error: unknown rule '{name}'; it looks like a scan rule: run yakiire scan explain {name}"
    )


def test_a_rule_id_in_the_wrong_case_is_unknown() -> None:
    assert lint("explain", "sk-wf-003").exit_code == 2


def test_the_name_of_an_unknown_rule_is_shown_escaped() -> None:
    result = lint("explain", "evil\x1b[2J")
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: unknown rule 'evil\\x1b[2J'"


def test_explain_without_a_rule_is_a_usage_error() -> None:
    assert lint("explain").exit_code == 2


# --- lint stages -------------------------------------------------------------------------------


@pytest.fixture
def at_repo_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)


@pytest.mark.usefixtures("at_repo_root")
def test_the_stage_line_of_plug_skill_is_the_one_of_the_spec() -> None:
    result = lint("stages", PLUG)
    assert out_lines(result) == [PLUG_LINE]
    assert result.exit_code == 0 and result.stderr == ""


@pytest.mark.usefixtures("at_repo_root")
def test_the_stages_as_json_have_the_schema_a_path_a_name_and_the_stages() -> None:
    result = lint("stages", PLUG, "--format", "json")
    body = parse(result.stdout)
    assert result.exit_code == 0 and list(body) == ["schema", "skills"]
    assert body["schema"] == "yakiire.lint-stages/1"
    (entry,) = objs(body["skills"])
    assert list(entry) == ["path", "name", "stages"]
    assert entry["path"] == PLUG and entry["name"] == "plug-skill"
    stage1 = obj(obj(entry["stages"])["stage1"])
    assert stage1["tokens"] == 33 and stage1["listing_text_bytes"] == 131
    assert lint("stages", PLUG, "--json").stdout == result.stdout


@pytest.mark.usefixtures("at_repo_root")
def test_the_clean_fixture_has_four_files_at_stage_three() -> None:
    (line,) = out_lines(lint("stages", "tests/fixtures/skills/checking-api-health"))
    assert line == (
        "checking-api-health  stage1 52 tok (205 B; target 100)  "
        "stage2 42 lines / 255 body tok (limit < 500 lines, 5000 tok)  stage3 4 files"
    )


def test_a_skill_that_disables_model_invocation_loads_nothing_at_stage_one(in_tmp: Path) -> None:
    text = (
        "---\nname: quiet\ndescription: Use when asked.\ndisable-model-invocation: true\n---\n"
        "\n# Quiet\n\n1. Run it.\n"
    )
    write_files(in_tmp / "quiet", {"SKILL.md": text})
    (line,) = out_lines(lint("stages", "quiet"))
    assert line.startswith("quiet  stage1 0 tok (")
    assert "; target 100; model invocation disabled)  stage2 " in line


def test_a_skill_whose_frontmatter_cannot_be_used_has_no_stage_one(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    (line,) = out_lines(lint("stages", "bad-colon"))
    assert line.startswith("bad-colon  stage1 n/a  stage2 ")


def test_a_skill_without_a_closing_delimiter_has_no_stage_two(in_tmp: Path) -> None:
    write_files(in_tmp / "open", {"SKILL.md": "---\nname: open\ndescription: Use when asked.\n"})
    (line,) = out_lines(lint("stages", "open"))
    assert "stage2 n/a" in line


def test_a_skills_folder_lists_each_skill_in_path_order(in_tmp: Path) -> None:
    for name in ("beta", "alpha"):
        text = f"---\nname: {name}\ndescription: Use when asked.\n---\n"
        write_files(in_tmp / "skills", {f"{name}/SKILL.md": text})
    lines = out_lines(lint("stages", "skills"))
    assert [line.split("  ")[0] for line in lines] == ["alpha", "beta"]


def test_the_same_skill_given_twice_is_listed_once(in_tmp: Path) -> None:
    good_skill(in_tmp)
    result = lint("stages", "checking-api-health", "checking-api-health", "--json")
    assert len(objs(parse(result.stdout)["skills"])) == 1


def test_a_plugin_root_gives_the_stages_of_its_skills(in_tmp: Path) -> None:
    copy_fixture("plugins/minimal", in_tmp / "plugin")
    result = lint("stages", "plugin")
    assert [line.split("  ")[0] for line in out_lines(result)] == ["plug-skill"]


def test_nothing_found_is_a_usage_error(in_tmp: Path) -> None:
    (in_tmp / "empty").mkdir()
    result = lint("stages", "empty")
    assert result.exit_code == 2 and result.stdout == ""
    assert result.stderr.strip() == (
        "error: no SKILL.md found under empty; "
        "pass a skill folder, a folder named skills, a plugin root or a repository"
    )


def test_a_missing_path_is_a_usage_error(in_tmp: Path) -> None:
    result = lint("stages", "nowhere")
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: no such folder: nowhere"


def test_a_path_that_starts_with_a_hyphen_is_a_usage_error(in_tmp: Path) -> None:
    result = lint("stages", "--", "-x")
    assert result.exit_code == 2
    assert result.stderr.strip() == "error: a path must not start with a hyphen: -x"


def test_stages_without_a_path_is_a_usage_error() -> None:
    assert lint("stages").exit_code == 2


def test_json_beside_format_text_is_a_usage_error_for_stages(in_tmp: Path) -> None:
    good_skill(in_tmp)
    result = lint("stages", "checking-api-health", "--json", "--format", "text")
    assert result.exit_code == 2 and result.stdout == ""


def test_stages_never_runs_a_rule(in_tmp: Path) -> None:
    bad_colon(in_tmp)
    result = lint("stages", "bad-colon")
    assert result.exit_code == 0 and "SK-" not in result.stdout


def test_a_skill_name_with_control_codes_is_shown_escaped(in_tmp: Path) -> None:
    text = '---\nname: "evil\\u001b[2J"\ndescription: Use when asked.\n---\n'
    write_files(in_tmp / "demo", {"SKILL.md": text})
    text_run = lint("stages", "demo")
    assert "\x1b" not in text_run.stdout
    assert text_run.stdout.startswith("evil\\x1b[2J  stage1 ")
    json_run = lint("stages", "demo", "--json")
    assert json_run.stdout.isascii()


def test_a_note_of_discovery_is_shown_escaped_on_standard_error(in_tmp: Path) -> None:
    """The discovery note already escapes the name of the link; the note is escaped once more, so
    the backslash of that escape shows doubled and no control code can get through."""
    good_skill(in_tmp / "skills", "demo")
    os.symlink("nowhere", in_tmp / "skills" / "evil\x1b[2J")
    result = lint("stages", "skills")
    assert result.exit_code == 0
    assert "\x1b" not in result.stderr
    assert result.stderr.startswith("note: ") and "evil\\\\x1b[2J" in result.stderr


def test_the_paths_in_the_nothing_found_message_are_shown_escaped(in_tmp: Path) -> None:
    (in_tmp / "em\x1b[2Jpty").mkdir()
    (in_tmp / "other").mkdir()
    result = lint("stages", "em\x1b[2Jpty", "other")
    assert result.exit_code == 2 and "\x1b" not in result.stderr
    assert result.stderr.startswith("error: no SKILL.md found under em\\x1b[2Jpty, other; ")

"""The two frontmatter rules (S12 5.3): SCAN-PERM-001 (an unrestricted shell tool) and SCAN-PERM-002
(a `hooks` key).

Both read the frontmatter of a `SKILL.md` through the scanner's own reader, so a broken block
(Claude then loads no fields) gives nothing and every spelling of a list is seen. The finding is
anchored at the line of the key, on the metadata surface.
"""

import pytest

from tests.security.rule_helpers import StepClock, make_ctx, make_view, places
from yakiire.security.frontmatter import Frontmatter, read_frontmatter
from yakiire.security.models import Severity
from yakiire.security.rules.platform import RISKY_BASH_TOOLS, perm_001, perm_002
from yakiire.security.rules.view import FileView, line_digest
from yakiire.security.text import DeadlineExpired

HEAD = "---\nname: demo\ndescription: Demo skill. Use when testing.\n"


def _skill(block: str, body: str = "# Demo\n", rel: str = "SKILL.md") -> FileView:
    return make_view(f"{HEAD}{block}---\n{body}", rel)


def _perm_001(block: str) -> list[tuple[str, int, int]]:
    return places(perm_001(_skill(block), make_ctx()))


# --- PERM-001 ------------------------------------------------------------------------------------


def test_bare_bash_is_flagged_at_the_line_and_column_of_the_key() -> None:
    (found,) = perm_001(_skill("allowed-tools: Bash\n"), make_ctx())
    assert (found.rule_id, found.severity, found.confidence) == (
        "SCAN-PERM-001",
        Severity.MEDIUM,
        0.8,
    )
    assert (found.file, found.line, found.col) == ("SKILL.md", 4, 1)
    assert (found.surface, found.executable, found.note) == ("metadata", False, "")
    assert found.line_digest == line_digest("allowed-tools: Bash")
    assert found.excerpt == "allowed-tools: Bash"


def test_the_list_of_shell_tools_that_are_not_to_be_left_open_is_the_spec_list() -> None:
    spec_list = "curl wget nc ssh scp sudo sh bash zsh python python3 node eval"
    assert sorted(RISKY_BASH_TOOLS) == sorted(spec_list.split(" "))


@pytest.mark.parametrize(
    "token",
    [
        "Bash",
        "Bash(*)",
        "Bash( * )",
        "Bash(curl *)",
        "Bash(curl:*)",
        "Bash(curl)",
        "Bash(CURL *)",
        *[f"Bash({tool} *)" for tool in sorted(RISKY_BASH_TOOLS)],
    ],
)
def test_an_unrestricted_shell_tool_is_flagged(token: str) -> None:
    assert _perm_001(f"allowed-tools: {token}\n") == [("SCAN-PERM-001", 4, 1)]


@pytest.mark.parametrize(
    "token",
    [
        "Read",
        "Bash(git status)",
        "Bash(git *)",
        "Bash(ls *)",
        "Bash(pip *)",
        "Bash(npm run test:*)",
        "Bash(${CLAUDE_SKILL_DIR}/scripts/render.sh *)",
        "Bash(/usr/bin/curl *)",
        "bash",
        "NotBash",
    ],
)
def test_a_restricted_or_other_tool_is_not_flagged(token: str) -> None:
    assert _perm_001(f"allowed-tools: {token}\n") == []


def test_known_gap_a_versioned_interpreter_is_not_in_the_list_of_open_shell_tools() -> None:
    assert _perm_001("allowed-tools: Bash(python3.12 *)\n") == []


@pytest.mark.parametrize(
    "block",
    [
        "allowed-tools: Read, Bash\n",
        "allowed-tools: Read Bash(curl *) Grep\n",
        'allowed-tools: [Read, "Bash"]\n',
        "allowed-tools: [Read, Bash(*)]\n",
        "allowed-tools:\n  - Read\n  - Bash\n",
        "allowed-tools:\n- Read\n- Bash(sudo *)\n",
        "allowed-tools: >\n  Read\n  Bash\n",
    ],
)
def test_every_spelling_of_the_list_is_read(block: str) -> None:
    assert _perm_001(block) == [("SCAN-PERM-001", 4, 1)]


def test_many_open_tools_in_one_list_are_one_finding() -> None:
    assert _perm_001("allowed-tools: Bash, Bash(curl *), Bash(ssh *)\n") == [
        ("SCAN-PERM-001", 4, 1)
    ]


def test_the_column_is_the_column_of_the_key_when_the_block_is_indented() -> None:
    block = "---\n  name: demo\n  allowed-tools: Bash\n---\n"
    found = perm_001(make_view(block, "SKILL.md"), make_ctx())
    assert places(found) == [("SCAN-PERM-001", 3, 3)]


def test_the_first_of_two_keys_of_the_same_name_is_the_one_read() -> None:
    assert _perm_001("allowed-tools: Read\nallowed-tools: Bash\n") == []
    assert _perm_001("allowed-tools: Bash\nallowed-tools: Read\n") == [("SCAN-PERM-001", 4, 1)]


def test_a_skill_without_the_key_or_with_an_empty_one_is_clean() -> None:
    assert _perm_001("") == []
    assert _perm_001("allowed-tools:\n") == []
    assert _perm_001("allowed-tools: ''\n") == []


@pytest.mark.parametrize("rel", ["skills/q/SKILL.md", "skill.md", "a/Skill.MD"])
def test_a_skill_file_is_one_named_skill_md_in_any_case_at_any_depth(rel: str) -> None:
    view = _skill("allowed-tools: Bash\n", rel=rel)
    assert places(perm_001(view, make_ctx())) == [("SCAN-PERM-001", 4, 1)]


@pytest.mark.parametrize("rel", ["README.md", "SKILL.md.bak", "references/skill.txt", "XSKILL.md"])
def test_a_file_that_is_not_the_skill_file_is_not_read(rel: str) -> None:
    view = _skill("allowed-tools: Bash\nhooks: {}\n", rel=rel)
    assert perm_001(view, make_ctx()) == ()
    assert perm_002(view, make_ctx()) == ()


@pytest.mark.parametrize(
    "text",
    [
        "no frontmatter at all\nallowed-tools: Bash\n",
        "---\nname: x\nallowed-tools: Bash\n",  # never closed
        "\n---\nname: x\nallowed-tools: Bash\n---\n",  # a blank line first: Claude loads no fields
        "\ufeff---\nname: x\nallowed-tools: Bash\n---\n",  # a byte order mark first
        "",
    ],
)
def test_a_broken_or_missing_frontmatter_gives_nothing_because_claude_loads_no_fields(
    text: str,
) -> None:
    view = make_view(text, "SKILL.md")
    assert perm_001(view, make_ctx()) == ()
    assert perm_002(view, make_ctx()) == ()


def test_a_key_in_the_body_is_not_a_key_of_the_frontmatter() -> None:
    view = _skill("", body="allowed-tools: Bash\nhooks: {}\n")
    assert perm_001(view, make_ctx()) == ()
    assert perm_002(view, make_ctx()) == ()


def test_a_frontmatter_read_before_is_used_as_it_is() -> None:
    view = make_view("---\nx: 1\n---\n", "SKILL.md")
    given = Frontmatter(
        ok=True,
        keys={"allowed-tools": 2, "hooks": 3},
        name=None,
        description=None,
        allowed_tools=("Bash",),
        body_first_line=4,
        status="ok",
    )
    assert places(perm_001(view, make_ctx(), given)) == [("SCAN-PERM-001", 2, 1)]
    assert places(perm_002(view, make_ctx(), given)) == [("SCAN-PERM-002", 3, 1)]
    shut = Frontmatter(False, {}, None, None, (), None, "unclosed")
    assert perm_001(view, make_ctx(), shut) == ()
    assert perm_002(view, make_ctx(), shut) == ()


def test_the_reader_and_the_rule_agree_about_the_block() -> None:
    view = _skill("allowed-tools: Bash\n")
    again = perm_001(view, make_ctx(), read_frontmatter(view.text))
    assert again == perm_001(view, make_ctx())


# --- PERM-002 ------------------------------------------------------------------------------------


def test_a_hooks_key_is_flagged_at_its_line() -> None:
    block = "hooks:\n  PreToolUse:\n    - matcher: Bash\n"
    (found,) = perm_002(_skill(block), make_ctx())
    assert (found.rule_id, found.severity, found.confidence) == (
        "SCAN-PERM-002",
        Severity.HIGH,
        0.9,
    )
    assert (found.file, found.line, found.col) == ("SKILL.md", 4, 1)
    assert (found.surface, found.executable, found.note) == ("metadata", False, "")
    assert found.line_digest == line_digest("hooks:")
    assert found.excerpt == "hooks:"


@pytest.mark.parametrize(
    "block",
    ["hooks: {}\n", '"hooks":\n  x: 1\n', "'hooks': {}\n", "&a hooks: {}\n", "hooks:\n"],
)
def test_every_spelling_of_the_key_is_seen(block: str) -> None:
    assert places(perm_002(_skill(block), make_ctx())) == [("SCAN-PERM-002", 4, 1)]


@pytest.mark.parametrize(
    "block",
    [
        "metadata:\n  hooks: yes\n",
        "Hooks: {}\n",
        "hooks_extra: {}\n",
        "# hooks: {}\n",
        "x: hooks:\n",
    ],
)
def test_a_key_that_is_not_a_top_level_hooks_key_is_not_flagged(block: str) -> None:
    assert perm_002(_skill(block), make_ctx()) == ()


def test_known_gap_a_frontmatter_written_as_one_flow_mapping_hides_a_hooks_key() -> None:
    view = make_view("---\n{name: x, hooks: {}, allowed-tools: Bash}\n---\n", "SKILL.md")
    assert perm_002(view, make_ctx()) == ()
    assert perm_001(view, make_ctx()) == ()


def test_the_two_rules_fire_together_on_the_spec_fixture_f11() -> None:
    view = _skill("allowed-tools: Bash\nhooks:\n  PreToolUse: []\n")
    assert places([*perm_001(view, make_ctx()), *perm_002(view, make_ctx())]) == [
        ("SCAN-PERM-001", 4, 1),
        ("SCAN-PERM-002", 5, 1),
    ]


# --- the deadline --------------------------------------------------------------------------------


def test_the_deadline_is_asked_before_the_frontmatter_is_read() -> None:
    spent = StepClock(10.0)
    for rule in (perm_001, perm_002):
        with pytest.raises(DeadlineExpired):
            rule(_skill("allowed-tools: Bash\nhooks: {}\n"), make_ctx(clock=spent, budget_s=1.0))


def test_a_file_that_is_not_the_skill_file_costs_no_check() -> None:
    clock = StepClock(10.0)
    ctx = make_ctx(clock=clock, budget_s=1.0)
    base = clock.reads
    assert perm_001(make_view("allowed-tools: Bash\n", "a.md"), ctx) == ()
    assert perm_002(make_view("hooks: {}\n", "a.md"), ctx) == ()
    assert clock.reads == base

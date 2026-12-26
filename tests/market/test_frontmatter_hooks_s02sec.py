"""Frontmatter hooks are read from the loaded YAML mapping, and what cannot be read is hooks.

A domain plugin must carry no code. A `hooks` key in the frontmatter of a skill or an agent file is
code however YAML spells it, and a block that cannot be split or loaded is judged as if it had one.
`frontmatter_hooks_state` says which of the three cases a text is, and discovery counts 'present'
and 'unreadable' alike.

Mutants this module is written to catch: discovery that drops the state test, a search for a
`hooks:` line at column 0 in place of the mapping lookup, a mapping that did not load taken for
'absent', and a block that cannot be split taken for 'absent'.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import make_context
from tests.market.support.fakes import FakeInspector, FakeScanner
from yakiire.core.skillfmt.split import DEFAULT_MAX_FRONTMATTER_BYTES
from yakiire.market.checks.code import CodeComponentsCheck
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher, discover_plugins, frontmatter_hooks_state
from yakiire.market.models import PluginRecord
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, Severity

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PLUGIN: Final = "plugins/domain/sales/demo"
SKILL_MD: Final = "skills/a/SKILL.md"
AGENT_MD: Final = "agents/helper.md"
# One comment line of 1,024 bytes, and a block of them exactly as long as the splitter accepts.
COMMENT_LINE: Final = "#" + "a" * 1022 + "\n"
AT_LIMIT: Final = COMMENT_LINE * (DEFAULT_MAX_FRONTMATTER_BYTES // len(COMMENT_LINE))

PRESENT: Final = {
    "whole-block-indented": "---\n  name: a\n  description: d\n  hooks: {PreToolUse: []}\n---\n",
    "flow-mapping": "---\n{name: a, description: d, hooks: {}}\n---\n",
    "tagged-key": "---\nname: a\n!!str hooks: {}\n---\n",
    "escaped-key": '---\nname: a\n"h\\x6f\\x6fks": {}\n---\n',
    "bom-and-crlf": "\ufeff---\r\n  name: a\r\n  hooks: {}\r\n---\r\n",
}
UNREADABLE: Final = {
    "invalid-yaml": "---\nname: [never closed\n---\nBody.\n",
    "unclosed-block": "---\nname: a\n",
    "only-the-opening-line": "---",
    "block-over-the-limit": f"---\n{AT_LIMIT}#\n---\nBody.\n",
    "closer-followed-by-a-tab": "---\nname: a\n---\t\nBody.\n",
    "two-bracketed-words": "---\nargument-hint: [a] [b]\n---\nBody.\n",
    "not-a-mapping": "---\n- name\n- hooks\n---\n",
    "alias": "---\nname: &n a\nother: *n\n---\n",
}
ABSENT: Final = {
    "hooks-under-metadata": "---\nname: a\nmetadata:\n  hooks: {}\n---\n",
    "empty-block": "---\n---\nBody.\n",
    "block-at-the-limit": f"---\n{AT_LIMIT}---\nBody.\n",
    "hooks-only-in-the-body": "---\nname: a\n---\nhooks:\n  Stop: []\n",
    "no-opening-line": "name: a\nhooks: {}\n",
    "blank-line-first": "\n---\nhooks: {}\n---\n",
    "empty-text": "",
}
PLAIN: Final = "---\nname: a\ndescription: Does a.\n---\nBody.\n"


@pytest.mark.parametrize("text", PRESENT.values(), ids=PRESENT.keys())
def test_a_hooks_key_is_present_however_yaml_spells_it(text: str) -> None:
    assert frontmatter_hooks_state(text) == "present"


@pytest.mark.parametrize("text", UNREADABLE.values(), ids=UNREADABLE.keys())
def test_an_opened_block_that_cannot_be_read_is_unreadable(text: str) -> None:
    assert frontmatter_hooks_state(text) == "unreadable"


@pytest.mark.parametrize("text", ABSENT.values(), ids=ABSENT.keys())
def test_no_top_level_hooks_key_is_absent(text: str) -> None:
    assert frontmatter_hooks_state(text) == "absent"


def test_the_limit_fixture_is_exactly_the_splitter_limit() -> None:
    assert len(AT_LIMIT.encode("utf-8")) == DEFAULT_MAX_FRONTMATTER_BYTES


def _discover(root: Path, files: dict[str, str]) -> tuple[PluginRecord, list[CheckFinding]]:
    """One domain plugin holding `files`, its discovered record and what MK-009 says of it."""
    base = root.joinpath(*PLUGIN.split("/"))
    manifest = '{"name": "demo", "version": "1.0.0", "description": "The demo plugin."}'
    for rel, text in {".claude-plugin/plugin.json": manifest, **files}.items():
        target = base.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
    ports = Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=None,
        clock=lambda: datetime(2026, 12, 25, tzinfo=UTC),
    )
    records = discover_plugins(root, DEFAULT_CONFIG, ports)
    context = make_context(root=root, cfg=DEFAULT_CONFIG, plugins=records, selected=records)
    (record,) = records
    return record, list(CodeComponentsCheck().run(context))


def _assert_refused(record: PluginRecord, findings: list[CheckFinding]) -> None:
    assert record.code_components == ("frontmatter-hooks",)
    assert [(found.severity, found.message) for found in findings] == [
        (Severity.ERROR, "code component frontmatter-hooks is not allowed at tier domain")
    ]


@pytest.mark.parametrize(
    "text",
    [*PRESENT.values(), *UNREADABLE.values()],
    ids=[*PRESENT.keys(), *UNREADABLE.keys()],
)
def test_a_domain_skill_with_hooks_or_an_unreadable_block_fails_mk_009(
    tmp_path: Path, text: str
) -> None:
    _assert_refused(*_discover(tmp_path, {SKILL_MD: text}))


@pytest.mark.parametrize("key", ["whole-block-indented", "flow-mapping"])
def test_a_domain_agent_file_is_judged_the_same_way(tmp_path: Path, key: str) -> None:
    _assert_refused(*_discover(tmp_path, {SKILL_MD: PLAIN, AGENT_MD: PRESENT[key]}))


def test_a_domain_agent_file_with_an_unreadable_block_fails_mk_009(tmp_path: Path) -> None:
    text = UNREADABLE["closer-followed-by-a-tab"]
    _assert_refused(*_discover(tmp_path, {SKILL_MD: PLAIN, AGENT_MD: text}))


def test_a_column_zero_hooks_key_is_still_found(tmp_path: Path) -> None:
    _assert_refused(*_discover(tmp_path, {SKILL_MD: "---\nname: a\nhooks: {}\n---\n"}))


@pytest.mark.parametrize(
    "key", ["hooks-under-metadata", "empty-block", "hooks-only-in-the-body", "no-opening-line"]
)
def test_a_domain_plugin_without_a_hooks_key_passes_mk_009(tmp_path: Path, key: str) -> None:
    record, findings = _discover(tmp_path, {SKILL_MD: ABSENT[key], AGENT_MD: PLAIN})
    assert record.code_components == ()
    assert findings == []


# --- after the review of the build: a fence only a Python reader would not see, and `.MD` --------

MARK: Final = chr(0xFEFF)
HOOKED: Final = "---\nname: a\ndescription: d\nhooks: {}\n---\n"
HIDDEN_FENCE: Final = {
    "mark-after-the-fence": f"---{MARK}\nhooks: {{}}\n---\n",
    "two-marks-before-the-fence": f"{MARK}{MARK}---\nhooks: {{}}\n---\n",
}


@pytest.mark.parametrize("text", HIDDEN_FENCE.values(), ids=HIDDEN_FENCE.keys())
def test_a_fence_hidden_from_python_by_a_byte_order_mark_is_unreadable(
    tmp_path: Path, text: str
) -> None:
    """A JavaScript reader counts U+FEFF as white space, so it opens a block where `rstrip` of
    Python does not."""
    assert frontmatter_hooks_state(text) == "unreadable"
    _assert_refused(*_discover(tmp_path, {SKILL_MD: text}))


def test_an_agent_file_with_an_upper_case_suffix_is_read(tmp_path: Path) -> None:
    _assert_refused(*_discover(tmp_path, {SKILL_MD: PLAIN, "agents/helper.MD": HOOKED}))


@pytest.mark.parametrize("mark", [chr(0x85), chr(0x2028), chr(0x2029)], ids=["85", "2028", "2029"])
def test_a_line_break_of_yaml_alone_never_hides_the_hooks_key(mark: str) -> None:
    for text in (f"---\nname: a{mark}hooks: {{}}\n---\n", f"---\n# c{mark}hooks: {{}}\n---\n"):
        assert frontmatter_hooks_state(text) != "absent"


def test_a_line_cut_at_the_read_limit_does_not_close_the_block(tmp_path: Path) -> None:
    """A line `---x` that straddles the limit reads as `---`; the block is then far too long."""
    limit = 256 * 1024
    head = "---\nname: a\n"
    body = head + COMMENT_LINE * ((limit - len(head)) // len(COMMENT_LINE) - 1)
    body += "#" * (limit - len(body) - 4) + "\n"
    text = body + "---x: 1\nhooks: {}\n---\n"
    assert len(body) + 3 == limit
    _assert_refused(*_discover(tmp_path, {SKILL_MD: text}))

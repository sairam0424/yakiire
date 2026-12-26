"""Discovery reads enough of a file for the largest frontmatter the splitter accepts.

The splitter accepts a block of 65,536 bytes, counted after CRLF became LF. With a byte order
mark, both fences and short CRLF lines, such a file is up to twice as long on disk. A shorter read
cuts the closing line off: the block is then unreadable, which counts as hooks, so a plain domain
skill is refused.

Mutants this module is written to catch: a read cap of 64 KiB or of 128 KiB, a read cap of 64 KiB
with a discovery that counts only a block it could load, and a cut block taken for 'absent'.
"""

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest

from tests.market.support import fixtures
from tests.market.support.fakechecks import make_context
from tests.market.support.fakes import FakeInspector, FakeScanner
from yakiire.core.skillfmt.split import DEFAULT_MAX_FRONTMATTER_BYTES, split_frontmatter
from yakiire.market.checks.code import CodeComponentsCheck
from yakiire.market.config_model import DEFAULT_CONFIG
from yakiire.market.discover import CoreFolderHasher, discover_plugins
from yakiire.market.models import PluginRecord
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, Severity

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

PLUGIN: Final = "plugins/domain/sales/demo"
SKILL_MD: Final = "skills/a/SKILL.md"
AGENT_MD: Final = "agents/helper.md"
PLAIN: Final = "---\nname: a\ndescription: Does a.\n---\nBody.\n"

FIRST_KEYS: Final = "name: a\ndescription: Does a.\n"
# The two last lines have one length, so both blocks are padded alike.
HOOKS_LINE: Final = "hooks: {}\n"
OTHER_LINE: Final = "other: {}\n"
FILLERS: Final = {"comment-lines": "#\n", "empty-lines": "\n"}


def _as_written(text: str) -> str:
    return text


def _bom_and_crlf(text: str) -> str:
    return "\ufeff" + text.replace("\n", "\r\n")


ENCODINGS: Final[dict[str, Callable[[str], str]]] = {
    "lf": _as_written,
    "bom-and-crlf": _bom_and_crlf,
}


def _block(filler: str, last: str) -> str:
    """A frontmatter block of exactly the splitter limit: its `last` key is past 64 KiB."""
    count, odd = divmod(DEFAULT_MAX_FRONTMATTER_BYTES - len(FIRST_KEYS) - len(last), len(filler))
    return FIRST_KEYS + filler * count + "\n" * odd + last


def _file(block: str) -> str:
    return f"---\n{block}---\nBody.\n"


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


@pytest.mark.parametrize("filler", FILLERS.values(), ids=FILLERS.keys())
def test_the_fixture_is_the_largest_block_the_splitter_accepts(filler: str) -> None:
    block = _block(filler, HOOKS_LINE)
    assert len(block.encode("utf-8")) == DEFAULT_MAX_FRONTMATTER_BYTES
    assert split_frontmatter(_file(block)).status == "ok"
    assert split_frontmatter(_file("\n" + block)).status == "too_large"


@pytest.mark.parametrize("encode", ENCODINGS.values(), ids=ENCODINGS.keys())
@pytest.mark.parametrize("filler", FILLERS.values(), ids=FILLERS.keys())
def test_the_largest_block_with_hooks_fails_mk_009(
    tmp_path: Path, filler: str, encode: Callable[[str], str]
) -> None:
    text = encode(_file(_block(filler, HOOKS_LINE)))
    _assert_refused(*_discover(tmp_path, {SKILL_MD: text}))


@pytest.mark.parametrize("encode", ENCODINGS.values(), ids=ENCODINGS.keys())
@pytest.mark.parametrize("filler", FILLERS.values(), ids=FILLERS.keys())
def test_the_largest_block_without_hooks_passes_mk_009(
    tmp_path: Path, filler: str, encode: Callable[[str], str]
) -> None:
    text = encode(_file(_block(filler, OTHER_LINE)))
    record, findings = _discover(tmp_path, {SKILL_MD: text})
    assert record.code_components == ()
    assert findings == []


def test_an_agent_file_with_the_largest_block_and_hooks_is_seen(tmp_path: Path) -> None:
    text = _bom_and_crlf(_file(_block(FILLERS["empty-lines"], HOOKS_LINE)))
    _assert_refused(*_discover(tmp_path, {SKILL_MD: PLAIN, AGENT_MD: text}))


def test_an_agent_file_with_the_largest_block_and_no_hooks_passes(tmp_path: Path) -> None:
    text = _bom_and_crlf(_file(_block(FILLERS["empty-lines"], OTHER_LINE)))
    record, findings = _discover(tmp_path, {SKILL_MD: PLAIN, AGENT_MD: text})
    assert record.code_components == ()
    assert findings == []


@pytest.mark.parametrize("rel", [SKILL_MD, AGENT_MD], ids=["skill", "agent"])
def test_a_block_that_closes_past_the_read_counts_as_hooks(tmp_path: Path, rel: str) -> None:
    text = _file(FIRST_KEYS + "#\n" * (200 * 1024))
    _assert_refused(*_discover(tmp_path, {SKILL_MD: PLAIN, rel: text}))


def test_a_block_past_128_kib_on_disk_without_hooks_passes_mk_009(tmp_path: Path) -> None:
    # Only empty lines before the key: with CRLF the closing line lies across the 128 KiB mark.
    block = "\n" * (DEFAULT_MAX_FRONTMATTER_BYTES - len(OTHER_LINE)) + OTHER_LINE
    text = _bom_and_crlf(_file(block))
    assert len(text.encode("utf-8")) > 128 * 1024
    record, findings = _discover(tmp_path, {SKILL_MD: text})
    assert record.code_components == ()
    assert findings == []

"""Ports, listing sizes, the streamed line count, code components and frontmatter hooks.

The listing sizes are checked twice: on arithmetic worked out here, and on the real skills of the
market-min fixture against the 80 and 90 of the spec table. The line count is compared with the core
`count_lines` on the decoded text, for fixed texts and for any text under any chunking. The ten code
components are each detected alone, then all together in the stable order. The three fakes of
`tests.market.support.fakes` are checked against the shape of the three protocols, by signature and
by a call through `Ports`.

Mutation check: a cap of 1535, a dropped separator for `when_to_use`, a detector without workflows,
a frontmatter scan of the whole file, a line count that forgets the unfinished last line, or a
`lint` protocol without its tier argument turns the tests named after each of them red.
"""

import inspect
from collections.abc import Collection, Iterable, Mapping
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.market import oracles
from tests.market.support import fixtures
from tests.market.support.fakes import (
    CLEAN_LINT,
    SAFE_VERDICT,
    FakeHasher,
    FakeInspector,
    FakeScanner,
    manifest_of,
)
from yakiire.core.folderhash import FileDigest, TreeManifest
from yakiire.core.skillfmt.parser import read_stage1
from yakiire.core.skillfmt.tokens import count_lines
from yakiire.market.listing import (
    CODE_COMPONENT_IDS,
    count_lines_chunks,
    detect_code_components,
    frontmatter_has_hooks,
    listing_chars,
    qualified_name,
)
from yakiire.market.models import Tier
from yakiire.market.ports import (
    FileDigestLike,
    FolderHasherPort,
    LintCounts,
    PluginScannerPort,
    Ports,
    ScanRecommendation,
    ScanVerdict,
    SkillDoc,
    SkillInspector,
    TreeManifestLike,
)

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

FIXTURE_ROOT: Final = Path(__file__).parent / "fixtures" / "market-min"
REVIEW_PR_DIR: Final = FIXTURE_ROOT / "plugins" / "always-on" / "pr-tools" / "skills" / "review-pr"
RUN_QUERY_DIR: Final = (
    FIXTURE_ROOT / "plugins" / "domain" / "data" / "data-analyst" / "skills" / "run-query"
)
ALWAYS_ON_PLUGINS: Final = FIXTURE_ROOT / "plugins" / "always-on"

# The ten ids, written here a second time so that a loss in the module is seen.
IDS_IN_ORDER: Final = (
    "hooks-dir",
    "hooks-json",
    "manifest-hooks",
    "bin",
    "monitors-dir",
    "manifest-monitors",
    "lsp-json",
    "manifest-lsp-servers",
    "workflows",
    "frontmatter-hooks",
)


# --- listing_chars ---------------------------------------------------------------------------


def _fixture_chars(plugin: str, skill_dir: Path) -> int:
    stage1 = read_stage1(skill_dir)
    assert stage1.description is not None
    return listing_chars(
        qualified_name(plugin, skill_dir.name), stage1.description, stage1.when_to_use
    )


def test_qualified_name_joins_plugin_and_skill_with_a_colon() -> None:
    assert qualified_name("pr-tools", "review-pr") == "pr-tools:review-pr"


def test_listing_chars_of_the_two_fixture_skills_match_the_spec_table() -> None:
    assert _fixture_chars("pr-tools", REVIEW_PR_DIR) == oracles.LISTING_CHARS["review-pr"]
    assert _fixture_chars("data-analyst", RUN_QUERY_DIR) == oracles.LISTING_CHARS["run-query"]


def test_always_on_budget_of_the_fixture_is_80_chars_and_one_skill() -> None:
    skill_dirs = sorted(ALWAYS_ON_PLUGINS.glob("*/skills/*"))
    total = sum(_fixture_chars(skill_dir.parent.parent.name, skill_dir) for skill_dir in skill_dirs)
    assert total == oracles.ALWAYS_ON_BUDGET["chars_total"]
    assert len(skill_dirs) == oracles.ALWAYS_ON_BUDGET["skills_total"]


def test_listing_chars_is_name_plus_two_plus_description_without_when_to_use() -> None:
    assert listing_chars("a:b", "x" * 10, None) == 3 + 2 + 10


def test_listing_chars_adds_one_separator_for_when_to_use() -> None:
    assert listing_chars("a:b", "x" * 10, "y" * 4) == 3 + 2 + 10 + 1 + 4


def test_listing_chars_counts_an_empty_when_to_use_as_present() -> None:
    assert listing_chars("a:b", "x" * 10, "") == 3 + 2 + 10 + 1


def test_listing_chars_caps_the_description_at_1536_without_when_to_use() -> None:
    assert listing_chars("a:b", "x" * 1535, None) == 5 + 1535
    assert listing_chars("a:b", "x" * 1536, None) == 5 + 1536
    assert listing_chars("a:b", "x" * 1537, None) == 5 + 1536
    assert listing_chars("a:b", "x" * 50_000, None) == 5 + 1536


def test_listing_chars_caps_description_and_when_to_use_together_at_1536() -> None:
    # 1000 + 1 + 535 is exactly the cap, so the separator is what separates 1536 from 1535.
    assert listing_chars("a:b", "x" * 1000, "y" * 535) == 5 + 1536
    assert listing_chars("a:b", "x" * 1000, "y" * 534) == 5 + 1535
    assert listing_chars("a:b", "x" * 1530, "y" * 10) == 5 + 1536
    assert listing_chars("a:b", "x" * 5, "y" * 5000) == 5 + 1536


def test_the_cap_does_not_cap_the_qualified_name() -> None:
    assert listing_chars("q" * 100, "x" * 2000, None) == 100 + 2 + 1536


# --- count_lines_chunks ----------------------------------------------------------------------

TEXTS: Final = (
    "",
    "a",
    "a\n",
    "\n",
    "\n\n",
    "a\nb",
    "a\nb\n",
    "a\r\nb",
    "a\r\nb\r\n",
    "a\rb",
    "\r",
    "a\u2028b",
    "a\u2029b\n",
    "caf\u00e9\nna\u00efve\n\u4e2d\u6587",
    "x" * 70_000 + "\n" + "y" * 70_000,
)


def _split(data: bytes, cut_a: int, cut_b: int) -> list[bytes]:
    low, high = sorted((cut_a % (len(data) + 1), cut_b % (len(data) + 1)))
    return [data[:low], data[low:high], data[high:]]


@pytest.mark.parametrize("text", TEXTS)
def test_count_lines_chunks_equals_the_core_count_on_one_chunk(text: str) -> None:
    assert count_lines_chunks([text.encode()]) == count_lines(text)


@pytest.mark.parametrize("text", TEXTS)
def test_count_lines_chunks_equals_the_core_count_on_a_three_chunk_split(text: str) -> None:
    data = text.encode()
    chunks = _split(data, len(data) // 3, 2 * len(data) // 3)
    assert b"".join(chunks) == data
    assert count_lines_chunks(chunks) == count_lines(text)


@pytest.mark.parametrize("text", TEXTS[:14])
def test_count_lines_chunks_equals_the_core_count_byte_by_byte(text: str) -> None:
    data = text.encode()
    assert count_lines_chunks(bytes([byte]) for byte in data) == count_lines(text)


def test_the_empty_input_is_one_line() -> None:
    assert count_lines_chunks([]) == 1
    assert count_lines_chunks([b""]) == 1
    assert count_lines_chunks([b"", b"", b""]) == 1


def test_an_unfinished_last_line_counts_and_a_finished_one_does_not() -> None:
    assert count_lines_chunks([b"a"]) == 1
    assert count_lines_chunks([b"a\n"]) == 1
    assert count_lines_chunks([b"a\nb"]) == 2
    assert count_lines_chunks([b"a\nb\n"]) == 2


def test_an_empty_chunk_after_the_last_line_feed_changes_nothing() -> None:
    assert count_lines_chunks([b"a\n", b""]) == 1
    assert count_lines_chunks([b"a\nb", b"", b""]) == 2


def test_a_line_feed_at_a_chunk_boundary_is_counted_once() -> None:
    assert count_lines_chunks([b"a\n", b"b\n", b"c"]) == 3
    assert count_lines_chunks([b"a", b"\n", b"b"]) == 2


def test_count_lines_chunks_reads_a_one_shot_iterator() -> None:
    chunks: Iterable[bytes] = iter([b"one\n", b"two\n", b"three"])
    assert count_lines_chunks(chunks) == 3


@settings(max_examples=60, deadline=None, derandomize=True, database=None)
@given(
    text=st.text(max_size=300),
    cut_a=st.integers(min_value=0, max_value=10_000),
    cut_b=st.integers(min_value=0, max_value=10_000),
)
def test_count_lines_chunks_agrees_with_the_core_count_for_any_text_and_split(
    text: str, cut_a: int, cut_b: int
) -> None:
    data = text.encode()
    assert count_lines_chunks(_split(data, cut_a, cut_b)) == count_lines(text)


# --- detect_code_components ------------------------------------------------------------------

SURFACES: Final[dict[str, dict[str, Any]]] = {
    "hooks-dir": {"dir_names": ["hooks"]},
    "hooks-json": {"file_names": ["hooks.json"]},
    "manifest-hooks": {"manifest": {"hooks": {"PreToolUse": []}}},
    "bin": {"dir_names": ["bin"]},
    "monitors-dir": {"dir_names": ["monitors"]},
    "manifest-monitors": {"manifest": {"experimental": {"monitors": []}}},
    "lsp-json": {"file_names": [".lsp.json"]},
    "manifest-lsp-servers": {"manifest": {"lspServers": {}}},
    "workflows": {"dir_names": ["workflows"]},
    "frontmatter-hooks": {"frontmatter_hooks_files": ["skills/a/SKILL.md"]},
}


def _detect(
    file_names: Collection[str] = (),
    dir_names: Collection[str] = (),
    manifest: Mapping[str, object] | None = None,
    frontmatter_hooks_files: Collection[str] = (),
) -> tuple[str, ...]:
    return detect_code_components(file_names, dir_names, manifest, frontmatter_hooks_files)


def test_the_module_lists_the_ten_ids_in_the_stable_order() -> None:
    assert CODE_COMPONENT_IDS == IDS_IN_ORDER
    assert set(SURFACES) == set(IDS_IN_ORDER)


@pytest.mark.parametrize("surface", IDS_IN_ORDER)
def test_each_code_component_is_detected_alone(surface: str) -> None:
    assert _detect(**SURFACES[surface]) == (surface,)


def test_all_ten_code_components_together_come_back_in_stable_order() -> None:
    combined: dict[str, Any] = {
        "file_names": ["hooks.json", ".lsp.json"],
        "dir_names": ["workflows", "bin", "hooks", "monitors"],
        "manifest": {"lspServers": {}, "hooks": {}, "experimental": {"monitors": []}},
        "frontmatter_hooks_files": ["skills/a/SKILL.md"],
    }
    assert _detect(**combined) == IDS_IN_ORDER


def test_a_plugin_with_no_code_surface_has_no_component() -> None:
    assert _detect() == ()
    assert _detect(file_names=["README.md"], dir_names=["skills"], manifest={"name": "x"}) == ()


def test_a_name_in_the_wrong_list_is_not_a_surface() -> None:
    assert _detect(file_names=["hooks", "bin", "monitors", "workflows"]) == ()
    assert _detect(dir_names=["hooks.json", ".lsp.json"]) == ()


def test_a_monitors_key_outside_experimental_is_not_a_surface() -> None:
    assert _detect(manifest={"monitors": []}) == ()
    assert _detect(manifest={"experimental": {}}) == ()
    assert _detect(manifest={"experimental": "monitors"}) == ()
    assert _detect(manifest={"experimental": None}) == ()


def test_a_manifest_key_counts_by_presence_whatever_its_value() -> None:
    assert _detect(manifest={"hooks": None}) == ("manifest-hooks",)
    assert _detect(manifest={"lspServers": []}) == ("manifest-lsp-servers",)


def test_detection_reads_a_tuple_or_a_set_of_names_as_well_as_a_list() -> None:
    assert _detect(dir_names=("bin",), file_names={"hooks.json"}) == ("hooks-json", "bin")


def test_any_frontmatter_hooks_file_is_enough() -> None:
    assert _detect(frontmatter_hooks_files=["a", "b"]) == ("frontmatter-hooks",)
    assert _detect(frontmatter_hooks_files=()) == ()


# --- frontmatter_has_hooks -------------------------------------------------------------------

HOOKS_PRESENT: Final = {
    "plain key": "---\nname: x\nhooks:\n  PreToolUse: []\n---\nbody\n",
    "key first": "---\nhooks: {}\nname: x\n---\n",
    "key last before the close": "---\nname: x\nhooks:\n---\n",
    "blank before the colon": "---\nhooks :\n  a: b\n---\n",
    "double-quoted key": '---\n"hooks":\n  a: b\n---\n',
    "single-quoted key": "---\n'hooks': {}\n---\n",
    "crlf line ends": "---\r\nname: x\r\nhooks:\r\n  a: b\r\n---\r\nbody\r\n",
    "byte order mark": "\ufeff---\nhooks: {}\n---\n",
    "trailing blank on the fences": "---  \nhooks: {}\n---  \n",
}

HOOKS_ABSENT: Final = {
    "indented under another key": "---\nmetadata:\n  hooks:\n    a: b\n---\n",
    "in the body after the close": "---\nname: x\n---\nhooks:\n  a: b\n",
    "in a comment": "---\nname: x\n# hooks:\nname2: y\n---\n",
    "comment after a space": "---\n #hooks: {}\n---\n",
    "key with a longer name": "---\nhooks_dir: x\nhookshot: y\n---\n",
    "key that only starts like it": "---\nhook: x\n---\n",
    "value that mentions it": "---\ndescription: hooks: are fine\n---\n",
    "second block only": "---\nname: x\n---\nbody\n---\nhooks: {}\n---\n",
    "no frontmatter at all": "hooks:\n  a: b\n",
    "text before the opening fence": "intro\n---\nhooks: {}\n---\n",
    "opening fence never closed": "---\nname: x\nhooks: {}\n",
    "empty text": "",
    "only the fence": "---",
    "empty block": "---\n---\n",
    "a fence with a prefix": "----\nhooks: {}\n----\n",
}


@pytest.mark.parametrize("text", HOOKS_PRESENT.values(), ids=HOOKS_PRESENT.keys())
def test_a_top_level_hooks_key_in_the_frontmatter_is_seen(text: str) -> None:
    assert frontmatter_has_hooks(text) is True


@pytest.mark.parametrize("text", HOOKS_ABSENT.values(), ids=HOOKS_ABSENT.keys())
def test_everything_else_is_not_a_frontmatter_hooks_key(text: str) -> None:
    assert frontmatter_has_hooks(text) is False


def test_the_scan_stops_at_the_closing_fence_even_in_a_huge_body() -> None:
    body = "filler line\n" * 50_000 + "hooks:\n  a: b\n"
    assert frontmatter_has_hooks("---\nname: x\n---\n" + body) is False
    assert frontmatter_has_hooks("---\nhooks: {}\n---\n" + body) is True


# --- the ports and the fakes -----------------------------------------------------------------

FIXED_NOW: Final = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
SKILL_DIR: Final = Path("/skills/review-pr")
PLUGIN_DIR: Final = Path("/plugins/pr-tools")
DOC: Final = SkillDoc(
    name="review-pr", description="Reviews a pull request.", when_to_use=None, lines=5
)


def _fakes() -> tuple[FakeHasher, FakeInspector, FakeScanner]:
    hasher = FakeHasher({PLUGIN_DIR: manifest_of({"README.md": b"hi\n"}, "ab" * 32)})
    inspector = FakeInspector({SKILL_DIR: DOC})
    scanner = FakeScanner({PLUGIN_DIR: ScanVerdict(recommendation="CAUTION", complete=False)})
    return hasher, inspector, scanner


def test_the_fakes_satisfy_the_three_protocols() -> None:
    hasher, inspector, scanner = _fakes()
    assert isinstance(hasher, FolderHasherPort)
    assert isinstance(inspector, SkillInspector)
    assert isinstance(scanner, PluginScannerPort)


def test_a_core_manifest_and_digest_satisfy_the_manifest_protocols() -> None:
    manifest = manifest_of({"a.txt": b"abc"})
    assert isinstance(manifest, TreeManifest)
    assert isinstance(manifest, TreeManifestLike)
    assert isinstance(manifest.files[0], FileDigest)
    assert isinstance(manifest.files[0], FileDigestLike)


def test_the_protocols_name_the_parameters_the_spec_and_the_deviation_give() -> None:
    assert list(inspect.signature(SkillInspector.inspect).parameters) == ["self", "d"]
    assert list(inspect.signature(SkillInspector.lint).parameters) == ["self", "d", "tier"]
    assert list(inspect.signature(PluginScannerPort.scan).parameters) == ["self", "d"]
    manifest_parameters = inspect.signature(FolderHasherPort.manifest).parameters
    assert list(manifest_parameters) == ["self", "path", "budget_bytes"]
    assert manifest_parameters["budget_bytes"].kind is inspect.Parameter.KEYWORD_ONLY
    assert manifest_parameters["budget_bytes"].default is None


def test_each_fake_has_the_same_parameters_as_its_protocol() -> None:
    pairs = (
        (FakeInspector.inspect, SkillInspector.inspect),
        (FakeInspector.lint, SkillInspector.lint),
        (FakeScanner.scan, PluginScannerPort.scan),
        (FakeHasher.manifest, FolderHasherPort.manifest),
    )
    for fake, protocol in pairs:
        fake_parameters = inspect.signature(fake).parameters
        protocol_parameters = inspect.signature(protocol).parameters
        assert list(fake_parameters) == list(protocol_parameters)
        for name, parameter in protocol_parameters.items():
            assert fake_parameters[name].kind == parameter.kind
            assert fake_parameters[name].default == parameter.default


def test_ports_carry_the_five_inputs_and_call_through_to_the_fakes() -> None:
    hasher, inspector, scanner = _fakes()
    ports = Ports(
        hasher=hasher, inspector=inspector, scanner=scanner, git=None, clock=lambda: FIXED_NOW
    )
    assert ports.git is None
    assert ports.clock() == FIXED_NOW
    manifest = ports.hasher.manifest(PLUGIN_DIR, budget_bytes=1024)
    assert manifest.folder_hash == "ab" * 32
    assert manifest.total_bytes == 3
    assert hasher.budgets == [1024]
    assert ports.inspector.inspect(SKILL_DIR) == DOC
    assert ports.scanner.scan(PLUGIN_DIR) == ScanVerdict(recommendation="CAUTION", complete=False)
    assert scanner.scanned == [PLUGIN_DIR]


def test_the_lint_call_carries_the_tier_it_was_made_at() -> None:
    hasher, inspector, scanner = _fakes()
    ports = Ports(
        hasher=hasher, inspector=inspector, scanner=scanner, git=None, clock=lambda: FIXED_NOW
    )
    assert ports.inspector.lint(SKILL_DIR, Tier.CORE) == CLEAN_LINT
    ports.inspector.lint(SKILL_DIR, Tier.DOMAIN)
    assert inspector.lint_calls == [(SKILL_DIR, Tier.CORE), (SKILL_DIR, Tier.DOMAIN)]


def test_the_fakes_answer_from_their_tables_and_refuse_what_is_not_in_them() -> None:
    other = Path("/elsewhere")
    counts = LintCounts(blocking_failures=2, nonblocking_passed=3, nonblocking_total=4, warnings=1)
    inspector = FakeInspector({SKILL_DIR: DOC}, {(SKILL_DIR, Tier.CORE): counts})
    assert inspector.lint(SKILL_DIR, Tier.CORE) == counts
    assert inspector.lint(SKILL_DIR, Tier.DOMAIN) == CLEAN_LINT
    with pytest.raises(KeyError):
        inspector.inspect(other)
    assert FakeScanner({}).scan(other) == SAFE_VERDICT
    failing = FakeHasher({}, {other: ValueError("refused")})
    with pytest.raises(ValueError, match="refused"):
        failing.manifest(other)
    with pytest.raises(KeyError):
        FakeHasher({}).manifest(other)


def _assign(target: Any, name: str, value: object) -> None:
    setattr(target, name, value)


def test_ports_are_frozen() -> None:
    hasher, inspector, scanner = _fakes()
    ports = Ports(
        hasher=hasher, inspector=inspector, scanner=scanner, git=None, clock=lambda: FIXED_NOW
    )
    with pytest.raises(FrozenInstanceError):
        _assign(ports, "git", None)


def test_the_value_types_are_frozen_hashable_and_compare_by_value() -> None:
    first = SkillDoc(name="a", description="d", when_to_use="w", lines=3)
    second = SkillDoc(name="a", description="d", when_to_use="w", lines=3)
    assert first == second
    assert hash(first) == hash(second)
    with pytest.raises(FrozenInstanceError):
        _assign(first, "lines", 4)
    counts = LintCounts(blocking_failures=0, nonblocking_passed=1, nonblocking_total=2, warnings=3)
    assert hash(counts) == hash(counts)
    assert hash(ScanVerdict(recommendation="SAFE", complete=True)) is not None


@pytest.mark.parametrize("recommendation", ["SAFE", "CAUTION", "DO_NOT_INSTALL"])
def test_a_scan_verdict_accepts_the_three_recommendations(
    recommendation: ScanRecommendation,
) -> None:
    assert (
        ScanVerdict(recommendation=recommendation, complete=True).recommendation == recommendation
    )


@pytest.mark.parametrize("recommendation", ["safe", "UNKNOWN", "", "Safe "])
def test_a_scan_verdict_refuses_any_other_recommendation(recommendation: Any) -> None:
    with pytest.raises(ValueError, match="recommendation"):
        ScanVerdict(recommendation=recommendation, complete=True)

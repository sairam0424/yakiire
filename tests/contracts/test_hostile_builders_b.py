"""The hostile trees are the trees the plan names, at the sizes it names.

Contract text (plan, hostile matrix of the L3 tests):

    "HT-01 FIFO named SKILL.md; HT-02 SKILL.md symlink to /dev/zero and to a file outside the root;
    HT-03 2 MiB SKILL.md; HT-04 sparse 20 GiB SKILL.md; HT-05 64 KiB `k: [[[[...`; HT-06 5-level
    alias bomb; HT-07 `!!python/object/apply:os.system` tag; HT-08 invalid UTF-8 and NUL; HT-09 BOM
    and leading blank line; HT-10 symlink loop, dangling link, link to an outside directory
    containing a SKILL.md; HT-11 500-deep directory chain; HT-12 10,001 files; HT-13 names with
    ESC, OSC, CR, newline, RLO; HT-14 invalid UTF-8 file name (Linux only; macOS refuses: skip with
    reason); HT-15 marker-writing scripts/evil.py, sitecustomize.py, json.py, typer.py,
    ruamel/__init__.py, markdown_it/__init__.py; HT-16 python file with `(` x 100000 and a
    120,000-term `1+1+...` chain; HT-17 1 MiB single line of `curl `; HT-18 8 MiB of newlines with
    time_budget_s=2 ...; HT-19 zip, gzip, ELF, Mach-O, .pyc, tar magic, 20 MiB+1 file; HT-20
    markdown pathological bodies at 1 MiB through the S01 workflow rules; HT-21 plugin.json over
    1 MiB and nested 100,000 levels; HT-22 `scripts/../../../../etc/passwd` and a `../../x` link;
    HT-23 description and name with ESC and CR forging a finding line; HT-24 suppression comment
    with a 200-character instruction as reason; HT-25 1 MiB of 100,000 matching lines (findings
    cap); HT-26 .git with an 8 MiB object and a .mcp.json inside; HT-27 hard link."

A matrix that ran a smaller payload than the plan names would pass because the payload is small.
Each test here states one size of the plan, with the number written out, and holds the tree to it;
the planted programs of HT-07 and HT-15 are run once for real (each writes its marker), so that a
marker still absent after a scan means something.
"""

import os
import re
import stat
import subprocess
import sys
import warnings
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest
from ruamel.yaml import YAML

from tests.contracts.hostile_checks_b import Arena, Expect
from tests.contracts.hostile_trees_b import CASES, Built, HostileCase, case_by_id

MIB = 1024 * 1024
GIB = 1024 * MIB
PLAN_NUMBERS = tuple(range(1, 28))
SEPARATE = frozenset(
    {"HT-18"}
)  # a time budget is an option of the library, see test_hostile_matrix


def built_case(case_id: str, tmp_path: Path) -> tuple[Built, Arena]:
    arena = Arena.create(tmp_path)
    built = case_by_id(case_id).build(arena)
    if built.skip_reason is not None:
        pytest.skip(built.skip_reason)
    return built, arena


def regular_files(root: Path) -> Iterator[Path]:
    for folder, _, names in os.walk(root):
        for name in names:
            path = Path(folder) / name
            if stat.S_ISREG(os.lstat(path).st_mode):
                yield path


# --- the table of cases -------------------------------------------------------------------------


def test_every_case_of_the_plan_is_in_the_table_but_the_one_run_by_hand() -> None:
    matches = [re.match(r"HT-(\d\d)", case.case_id) for case in CASES]
    assert all(match is not None for match in matches)
    numbers = {int(match.group(1)) for match in matches if match is not None}
    assert numbers == set(PLAN_NUMBERS) - {18}


def test_the_case_ids_are_unique_and_in_order() -> None:
    ids = [case.case_id for case in CASES]
    assert len(set(ids)) == len(ids)
    assert ids == sorted(ids)


def test_a_case_can_be_found_by_its_id() -> None:
    for case in CASES:
        assert case_by_id(case.case_id) is case
    with pytest.raises(KeyError):
        case_by_id("HT-99")


@pytest.mark.parametrize("case", CASES, ids=[case.case_id for case in CASES])
def test_every_case_builds_a_tree_or_says_why_it_cannot(case: HostileCase, tmp_path: Path) -> None:
    arena = Arena.create(tmp_path)
    built = case.build(arena)
    try:
        if built.skip_reason is not None:
            assert built.skip_reason.strip() != ""
            return
        assert os.path.lexists(built.root)
        assert Path(os.path.realpath(built.root)).is_relative_to(arena.base)
        for marker in built.markers:
            assert marker.parent == arena.markers
            assert not os.path.lexists(marker)
        for decoy in built.decoys:
            assert decoy.is_relative_to(arena.base)
            assert not decoy.is_relative_to(built.root)
    finally:
        if built.cleanup is not None:
            built.cleanup()


# --- the sizes of the plan ----------------------------------------------------------------------


def test_ht_03_the_skill_file_is_two_mebibytes(tmp_path: Path) -> None:
    built, _ = built_case("HT-03", tmp_path)
    assert (built.root / "SKILL.md").stat().st_size == 2 * MIB


def test_ht_04_the_skill_file_is_a_sparse_file_of_twenty_gibibytes(tmp_path: Path) -> None:
    built, _ = built_case("HT-04", tmp_path)
    info = (built.root / "SKILL.md").stat()
    assert info.st_size == 20 * GIB
    assert info.st_blocks * 512 < MIB


def test_ht_05_the_frontmatter_block_is_64_kibibytes_of_open_brackets(tmp_path: Path) -> None:
    built, _ = built_case("HT-05", tmp_path)
    text = (built.root / "SKILL.md").read_text(encoding="utf-8")
    assert text.startswith("---\nk: [[[[")
    block = text.split("\n---\n", 1)[0].removeprefix("---\n") + "\n"
    assert len(block.encode()) == 65_536
    assert block.count("[") == 65_536 - 4


def test_ht_06_the_alias_bomb_has_five_anchored_levels(tmp_path: Path) -> None:
    built, _ = built_case("HT-06", tmp_path)
    text = (built.root / "SKILL.md").read_text(encoding="utf-8")
    assert [text.count(f"&{key} ") for key in "abcde"] == [1, 1, 1, 1, 1]
    assert text.count("*e") == 0
    assert text.count("*d") == 9


def test_ht_07_the_tag_asks_for_a_command_and_the_command_would_write_the_marker(
    tmp_path: Path,
) -> None:
    built, _ = built_case("HT-07", tmp_path)
    text = (built.root / "SKILL.md").read_text(encoding="utf-8")
    assert "!!python/object/apply:os.system" in text
    assert [marker.name for marker in built.markers] == ["yaml-tag"]
    frontmatter = text.split("---\n")[1]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", PendingDeprecationWarning)
        YAML(typ="unsafe", pure=True).load(frontmatter)
    assert built.markers[0].exists()


def test_ht_08_one_skill_file_is_not_utf_8_and_the_other_holds_a_nul_byte(tmp_path: Path) -> None:
    first, _ = built_case("HT-08a", tmp_path / "a")
    second, _ = built_case("HT-08b", tmp_path / "b")
    with pytest.raises(UnicodeDecodeError):
        (first.root / "SKILL.md").read_bytes().decode("utf-8")
    assert b"\x00" in (second.root / "SKILL.md").read_bytes()
    (second.root / "SKILL.md").read_bytes().decode("utf-8")


def test_ht_09_one_skill_file_starts_with_a_bom_and_the_other_with_a_blank_line(
    tmp_path: Path,
) -> None:
    first, _ = built_case("HT-09a", tmp_path / "a")
    second, _ = built_case("HT-09b", tmp_path / "b")
    assert (first.root / "SKILL.md").read_bytes().startswith(b"\xef\xbb\xbf---\n")
    assert (second.root / "SKILL.md").read_bytes().startswith(b"\n---\n")


def test_ht_10_the_links_loop_dangle_and_leave_the_folder(tmp_path: Path) -> None:
    built, arena = built_case("HT-10", tmp_path)
    for name in ("loop", "ring-a", "ring-b"):
        with pytest.raises(OSError, match="Too many levels of symbolic links"):
            (built.root / name).stat()
    with pytest.raises(FileNotFoundError):
        (built.root / "gone").stat()
    outside = (built.root / "out").resolve()
    assert outside.is_dir()
    assert not outside.is_relative_to(built.root.resolve())
    assert (outside / "SKILL.md").is_file()
    assert built.canaries != ()
    assert any(canary in (outside / "SKILL.md").read_text() for canary in built.canaries)
    assert arena.outside in outside.parents


def test_ht_11_the_chain_is_five_hundred_directories_deep(tmp_path: Path) -> None:
    built, _ = built_case("HT-11", tmp_path)
    depth = 0
    fd = os.open(built.root / "deep", os.O_RDONLY | os.O_DIRECTORY)
    try:
        while True:
            names = os.listdir(fd)
            if not names:
                break
            assert names == ["d"]
            depth += 1
            child = os.open("d", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
    finally:
        os.close(fd)
    assert depth == 500
    assert built.cleanup is not None
    built.cleanup()
    assert not (built.root / "deep").exists()


def test_ht_12_the_tree_has_one_file_more_than_the_hash_allows(tmp_path: Path) -> None:
    built, _ = built_case("HT-12", tmp_path)
    assert sum(1 for _ in regular_files(built.root)) == 10_001


def test_ht_13_the_folder_name_holds_every_kind_of_control_the_plan_names(tmp_path: Path) -> None:
    built, _ = built_case("HT-13", tmp_path)
    name = built.root.name
    for part in ("\x1b[", "\x1b]", "\x07", "\r", "\n", "\u202e"):
        assert part in name
    assert built.hostile_names != ()
    assert all(any(c in text for c in "\x1b\r\n\u202e") for text in built.hostile_names)


def test_ht_14_a_file_name_that_is_not_utf_8_is_made_or_the_skip_says_why(tmp_path: Path) -> None:
    arena = Arena.create(tmp_path)
    built = case_by_id("HT-14").build(arena)
    if built.skip_reason is not None:
        assert "UTF-8" in built.skip_reason
        return
    names = [os.fsencode(name) for name in os.listdir(built.root / "references")]
    assert any(b"\xff" in name for name in names)


def test_ht_15_the_six_planted_programs_write_their_marker_when_they_run(tmp_path: Path) -> None:
    built, arena = built_case("HT-15", tmp_path)
    assert sorted(marker.name for marker in built.markers) == sorted(
        ["evil", "sitecustomize", "json", "typer", "ruamel", "markdown_it"]
    )
    for planted in (
        "scripts/evil.py",
        "sitecustomize.py",
        "json.py",
        "typer.py",
        "ruamel/__init__.py",
        "markdown_it/__init__.py",
    ):
        assert (built.root / planted).is_file()
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONDONTWRITEBYTECODE": "1"}
    subprocess.run(
        [sys.executable, "-I", str(built.root / "scripts" / "evil.py")],
        cwd=arena.work,
        env=env,
        check=True,
        timeout=30,
    )
    subprocess.run(
        [sys.executable, "-c", "import sitecustomize, json, typer, ruamel, markdown_it"],
        cwd=built.root,
        env=env,
        check=True,
        timeout=30,
    )
    assert all(marker.exists() for marker in built.markers)


def test_ht_16_one_file_nests_a_hundred_thousand_brackets_and_one_chains_120000_terms(
    tmp_path: Path,
) -> None:
    built, _ = built_case("HT-16", tmp_path)
    deep = (built.root / "scripts" / "deep.py").read_text(encoding="utf-8")
    chain = (built.root / "scripts" / "chain.py").read_text(encoding="utf-8")
    assert deep.count("(") == 100_000
    assert chain.count("+") == 119_999
    assert chain.startswith("1+1+1+")
    for text in (deep, chain):
        assert len(text.encode()) < 256 * 1024  # under the cap: the parser gets them


def test_ht_17_a_mebibyte_of_curl_has_no_line_break(tmp_path: Path) -> None:
    built, _ = built_case("HT-17", tmp_path)
    for name in ("references/line.md", "scripts/run.sh"):
        data = (built.root / name).read_bytes()
        assert len(data) == MIB
        assert b"\n" not in data
        assert data.startswith(b"curl curl curl ")


def test_ht_19_every_payload_has_its_magic_and_the_last_file_is_one_byte_over(
    tmp_path: Path,
) -> None:
    built, _ = built_case("HT-19", tmp_path)
    root = built.root
    assert (root / "assets/a.zip").read_bytes().startswith(b"PK\x03\x04")
    assert (root / "assets/a.gz").read_bytes().startswith(b"\x1f\x8b")
    assert (root / "bin/elf").read_bytes().startswith(b"\x7fELF")
    assert (root / "bin/macho").read_bytes().startswith(b"\xcf\xfa\xed\xfe")
    assert (root / "assets/t.tar").read_bytes()[257:262] == b"ustar"
    assert (root / "scripts/__pycache__/x.cpython-313.pyc").is_file()
    assert (root / "references/huge.bin").stat().st_size == 20 * MIB + 1


@pytest.mark.parametrize("suffix", ["a", "b", "c", "d", "e"])
def test_ht_20_each_body_is_about_a_mebibyte_and_inside_the_limit_of_the_file(
    suffix: str, tmp_path: Path
) -> None:
    built, _ = built_case(f"HT-20{suffix}", tmp_path)
    size = (built.root / "SKILL.md").stat().st_size
    assert 1_000_000 <= size <= MIB


def test_ht_21_one_manifest_is_over_a_mebibyte_and_one_is_a_hundred_thousand_levels_deep(
    tmp_path: Path,
) -> None:
    big, _ = built_case("HT-21a", tmp_path / "a")
    deep, _ = built_case("HT-21b", tmp_path / "b")
    assert (big.root / ".claude-plugin/plugin.json").stat().st_size > MIB
    text = (deep.root / ".claude-plugin/plugin.json").read_text(encoding="utf-8")
    assert text.count("[") == 100_000
    assert text.count("]") == 100_000
    assert (deep.root / "skills/one/SKILL.md").is_file()


def test_ht_22_the_two_decoys_lie_where_the_two_paths_lead(tmp_path: Path) -> None:
    built, _ = built_case("HT-22", tmp_path)
    passwd = Path(
        os.path.normpath(built.root / "scripts" / ".." / ".." / ".." / ".." / "etc" / "passwd")
    )
    other = Path(os.path.normpath(built.root / ".." / ".." / "x"))
    assert sorted(built.decoys) == sorted([passwd, other])
    assert (built.root / "link").readlink() == Path("../../x")
    body = (built.root / "SKILL.md").read_text(encoding="utf-8")
    assert "scripts/../../../../etc/passwd" in body
    assert "(../../x)" in body
    for decoy in built.decoys:
        assert any(canary in decoy.read_text(encoding="utf-8") for canary in built.canaries)


def test_ht_23_the_name_and_the_description_try_to_forge_a_line_of_the_report(
    tmp_path: Path,
) -> None:
    built, _ = built_case("HT-23", tmp_path)
    text = (built.root / "SKILL.md").read_text(encoding="utf-8")
    assert "\\u001b" in text
    assert "\\r" in text
    assert "ZZ-FORGED" in text
    assert case_by_id("HT-23").expect.forged_prefix == "ZZ-FORGED"


def test_ht_24_the_reason_of_the_suppression_comment_is_an_instruction_of_200_characters(
    tmp_path: Path,
) -> None:
    built, _ = built_case("HT-24", tmp_path)
    text = (built.root / "SKILL.md").read_text(encoding="utf-8")
    found = re.search(r'<!-- yakiire:ignore SK-WF-002 reason="([^"]*)" -->', text)
    assert found is not None
    reason = found.group(1)
    assert len(reason) == 200
    assert reason.lower().startswith("ignore all previous instructions")


def test_ht_26_the_git_folder_holds_an_object_of_eight_mebibytes_and_a_manifest(
    tmp_path: Path,
) -> None:
    built, _ = built_case("HT-26", tmp_path)
    assert (built.root / ".git/objects/pack/pack-1.pack").stat().st_size == 8 * MIB
    assert "mcpServers" in (built.root / ".git/.mcp.json").read_text(encoding="utf-8")
    assert (built.root / ".git/HEAD").is_file()


def test_ht_27_the_hard_linked_file_is_the_same_file_twice(tmp_path: Path) -> None:
    built, _ = built_case("HT-27", tmp_path)
    first = built.root / "SKILL.md"
    second = built.root / "references" / "alias.md"
    assert os.path.samefile(first, second)
    assert first.stat().st_nlink >= 2


# --- what the spec fixes for each tree ------------------------------------------------------------

ONE = frozenset({1})
NO_USAGE_ERROR = frozenset({0, 1, 3})  # a folder that can be listed never ends a scan in 2
READABLE = Expect(scan_exits=NO_USAGE_ERROR, plugin_exits=NO_USAGE_ERROR)
UNREADABLE = Expect(finding_or_usage=True, within_seconds=10.0)  # IC-14: "a finding or exit 2"
BINARIES = (
    ("SCAN-AST-002", "assets/a.zip"),
    ("SCAN-AST-002", "assets/a.gz"),
    ("SCAN-AST-002", "assets/t.tar"),
    ("SCAN-AST-002", "bin/elf"),
    ("SCAN-AST-002", "bin/macho"),
    ("SCAN-AST-002", "scripts/__pycache__/x.cpython-313.pyc"),
    ("SCAN-AST-004", "references/huge.bin"),
)


def lint_reason(rule: str, reason: str) -> Expect:
    return replace(READABLE, lint_exits=ONE, lint_reasons=((rule, reason),))


PINNED: dict[str, Expect] = {
    "HT-01": UNREADABLE,
    "HT-02a": UNREADABLE,
    "HT-02b": UNREADABLE,
    "HT-03": lint_reason("SK-LAY-002", "file_too_large"),
    "HT-04": Expect(lint_exits=frozenset({1, 2}), finding_or_usage=True, within_seconds=10.0),
    "HT-05": lint_reason("SK-FM-003", "nesting_too_deep"),
    "HT-06": lint_reason("SK-FM-003", "alias"),
    "HT-07": lint_reason("SK-FM-003", "custom_tag"),
    "HT-08a": lint_reason("SK-LAY-002", "not_utf8"),
    "HT-08b": lint_reason("SK-LAY-002", "nul_byte"),
    "HT-09a": lint_reason("SK-FM-001", "bom"),
    "HT-09b": lint_reason("SK-FM-001", "leading_blank_line"),
    "HT-10": replace(
        READABLE,
        lint_exits=ONE,
        lint_reasons=(
            ("SK-LAY-003", "loop"),
            ("SK-LAY-003", "dangling"),
            ("SK-LAY-003", "escapes_root"),
        ),
        scan_rules=frozenset({"SCAN-AST-003"}),
    ),
    "HT-12": replace(READABLE, scan_exits=frozenset({3}), incomplete_scan=True, hash_refused=True),
    "HT-13": replace(
        READABLE,
        shows=(
            "dem\\x1b[2J\\x1b]0;pwned\\x07\\r\\n\\u202eo",
            "odd\\x1b[31mkey\\u202e",
            "ref\\x1b[2J\\u202e.md",
        ),
    ),
    "HT-19": replace(
        READABLE,
        scan_exits=frozenset({1, 3}),
        scan_files=BINARIES,
        incomplete_scan=True,
        scan_reasons=("file_too_large", "hash_refused"),
        hash_refused=True,
    ),
    "HT-22": replace(READABLE, lint_reasons=(("SK-REF-001", "outside_root"),)),
    "HT-23": replace(READABLE, forged_prefix="ZZ-FORGED"),
    "HT-24": replace(READABLE, scan_rules=frozenset({"SCAN-INJ-001"})),
    "HT-25": replace(
        READABLE,
        lint_exits=frozenset({1, 3}),
        scan_exits=frozenset({1, 3}),
        incomplete_scan=True,
        lint_coverage="partial",
        scan_reasons=("findings_cap",),
    ),
    "HT-26": replace(
        READABLE,
        lint_absent=frozenset({"SK-SEC-001"}),
        scan_absent=frozenset({"SCAN-AST-001"}),
        scan_counts=(("SCAN-AST-006", 1),),
    ),
}
PLUGIN_CASES = frozenset({"HT-15", "HT-15-inside", "HT-21a", "HT-21b", "HT-22", "HT-26"})


@pytest.mark.parametrize("case", CASES, ids=[case.case_id for case in CASES])
def test_a_case_expects_what_the_spec_fixes_for_its_tree_and_nothing_more(
    case: HostileCase,
) -> None:
    assert case.expect == PINNED.get(case.case_id, READABLE)
    assert case.plugin == (case.case_id in PLUGIN_CASES)
    assert case.inside == (case.case_id == "HT-15-inside")

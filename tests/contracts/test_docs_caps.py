"""What a limit ends in, as SECURITY.md and the README say it, put to the real commands.

The section "The caps, and what happens at one" does not say one thing about every limit, because
the commands do not do one thing: a scan that reaches a limit is incomplete and exits with 3, and
`lint` ends in five different ways (partial coverage and 3, an error and 1, a usage error and 2, a
note and 0, and a quiet 0 in which some rules are only marked `skipped`). An earlier version said
that every limit exits with 3, which a `yakiire-lint.toml` over its cap (2) and a line over its cap
(0) showed to be false, so each ending is run here, once, on a small folder built past the cap, and
the sentence is built from the status that the run ended with. A status or a word that is changed
in a document, and a command whose ending is changed, are both red tests.

The cheap limits are run. A walk of 200,000 entries, more than 10,000 findings for one skill and the
60 seconds of a run cost too much to build here; they are read from the code (`discovery.py`,
`runner.py`, `engine.py`) and pinned by the tests of those modules.
"""

import base64
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.helpers_b import (
    MANIFEST_FILE,
    OVERRIDE_PHRASE,
    CliRun,
    Sandbox,
    as_list,
    as_object,
    as_text,
    lint_rule_ids,
    plugin_files,
    skill_text,
)
from tests.contracts.test_docs_blind_spot_count import NUMBER_WORDS
from tests.contracts.test_docs_precedence import BAD_FIXTURE, NO_SUCH_FOLDER
from tests.contracts.test_docs_scoped import CAPS, CHANGELOG, README, SECURITY
from tests.contracts.test_docs_support import KIB, MIB, read_doc, section, squash
from yakiire.core.folderhash import MAX_FILES
from yakiire.core.lint.config import MAX_CONFIG_BYTES
from yakiire.core.mcpsurfaces import MAX_MANIFEST_BYTES
from yakiire.core.skillfmt.constants import (
    DISCOVERY_ENTRY_CAP,
    MAX_FLOW_DEPTH,
    MAX_FRONTMATTER_BYTES,
    MAX_REGEX_LINE_CHARS,
    MAX_SKILL_MD_BYTES,
)
from yakiire.core.skillfmt.tree import READ_BUDGET_BYTES, READ_BUDGET_FILES, TREE_ENTRY_CAP
from yakiire.security.cli import PARTIAL_NOTE
from yakiire.security.models import DEFAULT_MAX_FILE_BYTES, MAX_BLOB_DEPTH, MAX_DECODED_BYTES

LIMITED_BY_FILES: Final = "files"
LIMITED_BY_BYTES: Final = "bytes"
KNOWN_LIMITS: Final = "Known limits"
EXPECTED_ERRORS: Final = {
    "SKILL.md over its cap": "SK-LAY-002",
    "frontmatter over its cap": "SK-LAY-002",
    "not UTF-8": "SK-LAY-002",
    "flow collections too deep": "SK-FM-003",
}
SKIPPED_BY_THE_BUDGET: Final = frozenset({"SK-REF-002", "SK-REF-003", "SK-SCRIPT-001"})
SKIPPED_BY_THE_LISTING: Final = SKIPPED_BY_THE_BUDGET | {"SK-LAY-003"}
ENDINGS_SENTENCE: Final = re.compile(
    r"`lint` ends in (\w+) different ways, and the last (\w+) are quiet"
)
MAX_CHARS_OPTION: Final = "50"
BLOB_PHRASES: Final = 4  # enough text that the outer blob has the 200 characters of a blob
FAILING_SKILL: Final = "---\nname: bad\n---\n# Bad\n"
WITHIN_THE_LIMITS: Final = "within"
TOO_DEEP: Final = "deep"
TOO_BIG: Final = "big"


@dataclass(frozen=True, slots=True, eq=False)
class Observed:
    """What each command ended in on a folder built past one cap."""

    scan_alone: CliRun
    scan_with_band: CliRun
    scan_with_missing: CliRun
    scan_wide: CliRun
    lint_manifest: CliRun
    lint_manifest_failing: CliRun
    lint_many: CliRun
    lint_errors: Mapping[str, CliRun]
    lint_toml: CliRun
    lint_line: CliRun
    lint_line_json: CliRun
    lint_tree: CliRun
    lint_budget: Mapping[str, CliRun]
    blobs: Mapping[str, CliRun]
    scan_extras: Mapping[str, CliRun]


def _sparse(path: Path, size: int) -> None:
    with path.open("wb") as handle:
        handle.truncate(size)


def _big_manifest(box: Sandbox, name: str) -> None:
    files = plugin_files("demo", prefix=name)
    files[f"{name}/{MANIFEST_FILE}"] = (
        '{"name": "demo-plugin", "pad": "' + "z" * MAX_MANIFEST_BYTES + '"}'
    )
    box.write(files)


def _error_folders(box: Sandbox) -> None:
    deep = "[" * (MAX_FLOW_DEPTH + 1) + "]" * (MAX_FLOW_DEPTH + 1)
    long_description = "d" * (MAX_FRONTMATTER_BYTES + 1)
    box.write(
        {
            "big/SKILL.md": skill_text("big", "w " * (MAX_SKILL_MD_BYTES // 2 + 1)),
            "fm/SKILL.md": skill_text("fm").replace("Use when asked to run fm.", long_description),
            "utf/SKILL.md": b"---\nname: utf\ndescription: Use when testing.\n---\n# \xff\xfe\n",
            "deep/SKILL.md": skill_text("deep").replace("\n---\n", f"\nmetadata: {deep}\n---\n", 1),
        }
    )


def _budget_skill(box: Sandbox, name: str, count: int, size: int) -> None:
    links = "\n".join(f"- [r{index}](references/r{index:03d}.md)" for index in range(count))
    body = f"# Demo\n\n1. Read the files below and check the output.\n\n{links}\n"
    files: dict[str, str | bytes] = {f"{name}/SKILL.md": skill_text(name, body)}
    for index in range(count):
        files[f"{name}/references/r{index:03d}.md"] = b"a" * size
    box.write(files)


def _lint_errors(box: Sandbox) -> dict[str, CliRun]:
    _error_folders(box)
    folders = dict(zip(EXPECTED_ERRORS, ("big", "fm", "utf", "deep"), strict=True))
    return {label: box.run("lint", "check", folder, "--json") for label, folder in folders.items()}


def _lint_budget(box: Sandbox) -> dict[str, CliRun]:
    _budget_skill(box, "by-files", READ_BUDGET_FILES + 20, 10)
    _budget_skill(box, "by-bytes", READ_BUDGET_BYTES // MIB + 1, MIB - 1)
    return {
        LIMITED_BY_FILES: box.run("lint", "check", "by-files", "--json"),
        LIMITED_BY_BYTES: box.run("lint", "check", "by-bytes", "--json"),
    }


def _wrapped(layers: int, payload: bytes) -> bytes:
    """`payload` in base64, `layers` times over."""
    for _ in range(layers):
        payload = base64.b64encode(payload)
    return payload


def _scan_blobs(box: Sandbox) -> dict[str, CliRun]:
    phrase = (OVERRIDE_PHRASE + " ").encode("ascii") * BLOB_PHRASES
    padding = b"a " * (MAX_DECODED_BYTES // 2 + 1)
    blobs = {
        WITHIN_THE_LIMITS: _wrapped(MAX_BLOB_DEPTH, phrase),
        TOO_DEEP: _wrapped(MAX_BLOB_DEPTH + 1, phrase),
        TOO_BIG: _wrapped(1, phrase + padding),
    }
    box.write({f"{name}.txt": b"note: " + blob + b"\n" for name, blob in blobs.items()})
    return {name: box.run("scan", "text", f"{name}.txt") for name in blobs}


def _scan_extras(box: Sandbox) -> dict[str, CliRun]:
    """A file that is not text and a text over the limit, which the scan does not read."""
    box.write(
        {
            "nul/SKILL.md": skill_text("nul"),
            "nul/bin.txt": b"abc\x00def\n",
            "text.txt": f"{OVERRIDE_PHRASE} {'x' * 100}\n",
        }
    )
    return {
        "not UTF-8": box.run("scan", "skill", "utf"),
        "NUL": box.run("scan", "skill", "nul"),
        "text": box.run("scan", "text", "text.txt", "--max-chars", MAX_CHARS_OPTION),
    }


def _observe(box: Sandbox) -> Observed:
    box.write({"over/SKILL.md": skill_text("over"), "wide/SKILL.md": skill_text("wide")})
    _sparse(box.work / "over" / "notes.txt", DEFAULT_MAX_FILE_BYTES + 1)
    box.write({f"wide/f{index:05d}.txt": b"a\n" for index in range(MAX_FILES)})
    _big_manifest(box, "plain")
    _big_manifest(box, "failing")
    box.write({"failing/skills/bad/SKILL.md": FAILING_SKILL})
    box.write(
        {
            f"many/skills/s{n:03d}/SKILL.md": skill_text(f"s{n:03d}")
            for n in range(DISCOVERY_ENTRY_CAP + 1)
        }
    )
    box.write(
        {
            "toml/demo/SKILL.md": skill_text("demo"),
            "toml/yakiire-lint.toml": "# " + "x" * MAX_CONFIG_BYTES + "\n",
            "line/SKILL.md": skill_text(
                "line", "# Demo\n\n" + "y" * (MAX_REGEX_LINE_CHARS + 1) + "\n"
            ),
            "tree/SKILL.md": skill_text("tree"),
        }
    )
    box.write({f"tree/f{index:05d}.txt": b"a\n" for index in range(TREE_ENTRY_CAP + 1)})
    return Observed(
        scan_alone=box.run("scan", "skill", "over"),
        scan_with_band=box.run("scan", "skill", "over", str(BAD_FIXTURE)),
        scan_with_missing=box.run("scan", "skill", "over", NO_SUCH_FOLDER),
        scan_wide=box.run("scan", "skill", "wide"),
        lint_manifest=box.run("lint", "check", "plain"),
        lint_manifest_failing=box.run("lint", "check", "failing"),
        lint_many=box.run("lint", "check", "many"),
        lint_errors=_lint_errors(box),
        lint_toml=box.run("lint", "check", "toml"),
        lint_line=box.run("lint", "check", "line"),
        lint_line_json=box.run("lint", "check", "line", "--json"),
        lint_tree=box.run("lint", "check", "tree", "--json"),
        lint_budget=_lint_budget(box),
        blobs=_scan_blobs(box),
        scan_extras=_scan_extras(box),
    )


@pytest.fixture(scope="module")
def seen(tmp_path_factory: pytest.TempPathFactory) -> Observed:
    with pytest.MonkeyPatch.context() as patch:
        return _observe(Sandbox.create(tmp_path_factory.mktemp("caps"), patch))


def _caps() -> str:
    return squash(section(read_doc(SECURITY), CAPS))


def _skipped(run: CliRun) -> frozenset[str]:
    results = (as_object(item) for item in as_list(run.document["skills"]))
    checks = (as_object(check) for item in results for check in as_list(item["checks"]))
    return frozenset(as_text(check["rule_id"]) for check in checks if check["status"] == "skipped")


def _coverage(run: CliRun) -> str:
    return as_text(run.document["coverage"])


# --- the scan --------------------------------------------------------------------------------


def test_a_scan_over_a_limit_is_incomplete_and_the_section_gives_its_three_statuses(
    seen: Observed,
) -> None:
    assert PARTIAL_NOTE in seen.scan_alone.stderr.splitlines()
    assert "scan_status fail" in seen.scan_alone.stdout.splitlines()[1]
    phrase = (
        f"the exit status is {seen.scan_alone.exit_code} (or {seen.scan_with_band.exit_code} when "
        "a band reached `--fail-on` as well, and "
        f"{seen.scan_with_missing.exit_code} when another path could not be scanned) and "
        "`scan_status` is `fail` whatever the score"
    )
    assert phrase in _caps()


def test_a_tree_of_more_files_than_the_listing_takes_is_cut_and_the_section_says_so(
    seen: Observed,
) -> None:
    header = seen.scan_wide.stdout.splitlines()[1]
    assert seen.scan_wide.exit_code == seen.scan_alone.exit_code
    assert "tree_over_caps" in header and "hash_refused" in header
    phrase = (
        f"a tree of more than {MAX_FILES:,} regular files is not listed to the end "
        "(`tree_over_caps`: the files after that point are not scanned)"
    )
    assert phrase in _caps()


def test_a_file_that_is_not_text_and_a_text_over_the_limit_are_not_scanned_and_say_so(
    seen: Observed,
) -> None:
    for label, run in seen.scan_extras.items():
        assert run.exit_code == seen.scan_alone.exit_code, label
        assert PARTIAL_NOTE in run.stderr.splitlines(), label
    assert "complete no: not_utf8" in seen.scan_extras["not UTF-8"].stdout
    assert "complete no: contains_nul" in seen.scan_extras["NUL"].stdout
    assert "findings 0  complete no: over_max_chars" in seen.scan_extras["text"].stdout
    assert "A file that is not UTF-8 or holds a NUL byte is not scanned." in _caps()
    assert "scans none of a text that is over the limit" in _caps()


def test_a_blob_past_the_base64_limits_is_reported_as_a_blob_and_the_scan_stays_complete(
    seen: Observed,
) -> None:
    assert "SCAN-INJ-001" in seen.blobs[WITHIN_THE_LIMITS].stdout
    for name in (TOO_DEEP, TOO_BIG):
        shown = seen.blobs[name].stdout
        assert "complete yes" in shown.splitlines()[0], name
        assert "SCAN-INJ-006" in shown and "SCAN-INJ-001" not in shown, name
    phrase = (
        f"A blob that is nested deeper than {MAX_BLOB_DEPTH} layers, or that decodes to more than "
        f"{MAX_DECODED_BYTES // KIB} KiB, is reported as a base64 blob (`SCAN-INJ-006`) and not "
        "decoded further"
    )
    assert phrase in _caps()
    assert "are not limits of this kind" in _caps()
    assert "they decide what a rule can match, and the result stays complete" in _caps()


# --- lint: partial coverage ------------------------------------------------------------------


def test_a_manifest_or_a_skills_folder_over_its_cap_is_partial_coverage_with_a_note(
    seen: Observed,
) -> None:
    assert "note: rule SK-SEC-001 failed" in seen.lint_manifest.stderr
    assert "`SK-SEC-001`, fails to run" in _caps()
    assert f"more than {DISCOVERY_ENTRY_CAP} skills" in seen.lint_many.stderr
    assert seen.lint_many.exit_code == seen.lint_manifest.exit_code
    phrase = (
        f"Partial coverage and a note, exit status {seen.lint_manifest.exit_code} (or "
        f"{seen.lint_manifest_failing.exit_code} when a gate failed as well)"
    )
    assert phrase in _caps()


# --- lint: an error, a usage error, a note, and nothing -------------------------------------


def test_a_file_over_a_size_cap_or_not_text_is_an_error_that_fails_the_gate(
    seen: Observed,
) -> None:
    codes = {label: run.exit_code for label, run in seen.lint_errors.items()}
    assert set(codes.values()) == {1}, codes
    for label, rule in EXPECTED_ERRORS.items():
        assert rule in lint_rule_ids(seen.lint_errors[label]), label
    assert f"An error, exit status {codes['not UTF-8']}" in _caps()


def test_a_config_over_its_cap_is_a_usage_error_and_nothing_is_checked(seen: Observed) -> None:
    assert seen.lint_toml.stdout == ""
    assert "larger than the size limit" in seen.lint_toml.stderr
    phrase = (
        f"A usage error, exit status {seen.lint_toml.exit_code}: a `yakiire-lint.toml` over its "
        "cap. Nothing is checked."
    )
    assert phrase in _caps()


def test_a_line_over_its_cap_is_a_note_and_the_run_can_pass(seen: Observed) -> None:
    note = f"1 line(s) over {MAX_REGEX_LINE_CHARS:,} characters were not read by the pattern rules"
    assert note in seen.lint_line.stderr
    assert "note: " in seen.lint_line.stderr
    phrase = (
        f"A note and nothing else, exit status {seen.lint_line.exit_code} when nothing else is "
        f"wrong: a line over its cap. The `coverage` of the report stays "
        f"`{_coverage(seen.lint_line_json)}`"
    )
    assert phrase in _caps()


def test_a_skill_past_the_listing_cap_or_the_read_budget_skips_rules_and_says_nothing(
    seen: Observed,
) -> None:
    runs = {
        "the listing": seen.lint_tree,
        **{f"the budget {k}": v for k, v in seen.lint_budget.items()},
    }
    for label, run in runs.items():
        assert run.exit_code == 0 and run.stderr == "", label
        assert _coverage(run) == "complete", label
    assert _skipped(seen.lint_tree) >= SKIPPED_BY_THE_LISTING
    for run in seen.lint_budget.values():
        assert _skipped(run) >= SKIPPED_BY_THE_BUDGET
    phrase = (
        f"Not even a note, exit status {seen.lint_tree.exit_code} when nothing else is wrong: "
        f"when a skill folder holds more than {TREE_ENTRY_CAP:,} entries, or the rules have read "
        f"{READ_BUDGET_FILES} files or {READ_BUDGET_BYTES // MIB} MiB of it, the rules that need "
        "the rest are `skipped` in the `checks` of the JSON report"
    )
    assert phrase in _caps()
    for rule in sorted(SKIPPED_BY_THE_LISTING):
        assert f"`{rule}`" in _caps(), rule


def test_the_section_counts_the_endings_of_lint_and_the_quiet_ones_as_the_runs_show(
    seen: Observed,
) -> None:
    section_text = section(read_doc(SECURITY), CAPS)
    endings = [line for line in section_text.splitlines() if line.startswith("  - ")]
    found = ENDINGS_SENTENCE.search(squash(section_text))
    assert found is not None
    said, quiet = (NUMBER_WORDS[word] for word in found.groups())
    assert said == len(endings)
    quiet_runs = (seen.lint_line, seen.lint_tree, *seen.lint_budget.values())
    assert {run.exit_code for run in quiet_runs} == {0}
    assert quiet == len({bool(run.stderr) for run in quiet_runs})
    assert endings[-2].startswith("  - A note and nothing else")
    assert endings[-1].startswith("  - Not even a note")


# --- the other documents say the same -----------------------------------------------------


def test_the_readme_says_which_lint_limits_do_not_end_in_exit_3(seen: Observed) -> None:
    limits = squash(section(read_doc(README), "Limits you should know"))
    toml = f"a `yakiire-lint.toml` over {MAX_CONFIG_BYTES // KIB} KiB is a usage error"
    assert f"{toml} (exit status {seen.lint_toml.exit_code})" in limits
    line = f"a line over {MAX_REGEX_LINE_CHARS:,} characters is not read and a note says so"
    assert f"{line} (exit status {seen.lint_line.exit_code})" in limits
    quiet = (
        f"a skill folder of more than {TREE_ENTRY_CAP:,} entries, or one whose rules have read "
        f"{READ_BUDGET_FILES} files or {READ_BUDGET_BYTES // MIB} MiB, has its link and reference "
        "rules marked `skipped` in the JSON report and nothing else"
    )
    assert quiet in limits


def test_the_changelog_names_the_quiet_lint_limits_among_the_known_limits() -> None:
    known = squash(section(read_doc(CHANGELOG), KNOWN_LIMITS))
    phrase = (
        f"`lint` says only `skipped` in its JSON report when a skill folder is over "
        f"{TREE_ENTRY_CAP:,} entries or its rules have read {READ_BUDGET_FILES} files or "
        f"{READ_BUDGET_BYTES // MIB} MiB"
    )
    assert phrase in known

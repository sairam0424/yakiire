"""What the adapter makes of the JSON of `claude plugin validate` (S01 2, D-S01-18, KU-S01-3).

The manifest block and every item of `contents` give findings of SK-EXT-001: an entry of `errors`
is an `error`, one of `warnings` a `warn`, each at line 1 column 1 of the file the block names, as
a path below the plugin root, with `data` of the tool's `code` and `path`. An entry is an object
with a message or plain text. Anything else, and every key the adapter reads being missing or of
the wrong type, is a skip with a reason: the program changed its output, and a skip says so where a
guess would hide a problem. The `directory` block, which the program prints for a marketplace
listing, is not read. The fixtures in `tests/fixtures/claude-validate` are written by hand in the
shape claude 2.1.337 printed.
"""

import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

import pytest

from tests.core.lint.claude_fakes import (
    PRINT_ANSWER,
    PRINT_ANSWER_AND_FAIL,
    canned,
    install_fake,
)
from yakiire.core.lint.claude_validate import MAX_MESSAGE_CHARS, ValidateOutcome, run_validate
from yakiire.core.lint.models import Finding

MANIFEST: Final = ".claude-plugin/plugin.json"
DRIFT_PREFIX: Final = "claude plugin validate printed JSON this adapter does not know: "
SHOWN_LIMIT: Final = 80
BLANKS: Final = ["", " ", "\t", "\n", " \t\n "]

type Entries = Sequence[object]


def _document(
    errors: Entries = (),
    warnings: Entries = (),
    contents: Entries = (),
    *,
    success: object = None,
    manifest_file: object = "",
) -> dict[str, object]:
    """A document of the shape the program prints, around the given entries."""
    manifest: dict[str, object] = {"errors": list(errors), "warnings": list(warnings)}
    if manifest_file != "":
        manifest["file"] = manifest_file
    has_error = bool(errors) or any(
        isinstance(block, Mapping) and bool(block.get("errors")) for block in contents
    )
    return {
        "success": (not has_error) if success is None else success,
        "manifest": manifest,
        "contents": list(contents),
    }


def _run(
    tmp_path: Path, document: object, *, root: Path | None = None, fail: bool = False
) -> ValidateOutcome:
    plugin = root if root is not None else tmp_path / "plugin"
    plugin.mkdir(exist_ok=True)
    text = document if isinstance(document, str) else json.dumps(document)
    validate = PRINT_ANSWER_AND_FAIL if fail else PRINT_ANSWER
    fake = install_fake(tmp_path / "bin", validate=validate, answer=text)
    return run_validate(plugin, claude_bin=os.fspath(fake))


def _findings(tmp_path: Path, document: object, *, root: Path | None = None) -> tuple[Finding, ...]:
    outcome = _run(tmp_path, document, root=root)
    assert outcome.status == "ok", outcome.reason
    return outcome.findings


def _drift(tmp_path: Path, document: object) -> str:
    outcome = _run(tmp_path, document)
    assert outcome.status == "skipped"
    assert outcome.findings == ()
    assert outcome.reason is not None
    assert outcome.reason.startswith(DRIFT_PREFIX), outcome.reason
    return outcome.reason.removeprefix(DRIFT_PREFIX)


def _entry(
    message: str = "a problem", path: str = "name", code: object = None
) -> dict[str, object]:
    return {"path": path, "message": message, "code": code}


# --- one finding ---------------------------------------------------------------------------------


def test_an_error_entry_of_the_manifest_becomes_an_error_finding_of_the_rule(
    tmp_path: Path,
) -> None:
    (found,) = _findings(tmp_path, _document(errors=[_entry("No good", "name", "bad_name")]))
    assert (found.rule_id, found.severity, found.message) == ("SK-EXT-001", "error", "No good")
    assert (found.file, found.line, found.col) == (MANIFEST, 1, 1)
    assert found.hint is None
    assert dict(found.data) == {"code": "bad_name", "path": "name"}
    assert found.source == "claude-plugin-validate"


def test_a_warning_entry_becomes_a_warn_finding(tmp_path: Path) -> None:
    (found,) = _findings(tmp_path, _document(warnings=[_entry("Odd", "bogus")]))
    assert (found.severity, found.message, dict(found.data)) == (
        "warn",
        "Odd",
        {"code": None, "path": "bogus"},
    )


def test_a_finding_is_neither_blocking_nor_suppressed_nor_spanned_as_the_adapter_makes_it(
    tmp_path: Path,
) -> None:
    findings = _findings(tmp_path, _document(errors=[_entry()], warnings=[_entry()]))
    assert [(item.blocking, item.suppressed, item.span) for item in findings] == [
        (False, False, None),
        (False, False, None),
    ]


def test_the_findings_come_in_the_order_of_the_tool_errors_before_warnings_block_by_block(
    tmp_path: Path,
) -> None:
    contents = [
        {"errors": [_entry("c0e")], "warnings": [_entry("c0w")]},
        {"errors": [_entry("c1e")], "warnings": [_entry("c1w")]},
    ]
    document = _document(
        errors=[_entry("m1e"), _entry("m2e")], warnings=[_entry("m1w")], contents=contents
    )
    found = _findings(tmp_path, document)
    assert [(item.severity, item.message) for item in found] == [
        ("error", "m1e"),
        ("error", "m2e"),
        ("warn", "m1w"),
        ("error", "c0e"),
        ("warn", "c0w"),
        ("error", "c1e"),
        ("warn", "c1w"),
    ]


def test_the_ok_fixture_gives_no_finding_and_the_bad_fixture_five(tmp_path: Path) -> None:
    root = tmp_path / "plugin"
    assert _findings(tmp_path, canned("ok", root)) == ()
    found = _findings(tmp_path, canned("bad", root))
    assert [(item.severity, item.file, dict(item.data)) for item in found] == [
        ("error", MANIFEST, {"code": None, "path": "name"}),
        ("error", MANIFEST, {"code": "invalid_type", "path": "version"}),
        ("warn", MANIFEST, {"code": None, "path": "bogus"}),
        ("warn", "skills/nofm/SKILL.md", {"code": None, "path": "frontmatter"}),
        ("error", "commands/old.md", {"code": None, "path": ""}),
    ]
    assert found[0].message == (
        'Plugin name cannot contain spaces. Use kebab-case (e.g., "my-plugin")'
    )
    assert found[4].message == "Command file is empty"


# --- the kinds of entry --------------------------------------------------------------------------


def test_a_plain_text_entry_is_a_finding_with_no_path_and_no_code(tmp_path: Path) -> None:
    found = _findings(tmp_path, _document(errors=["it broke"], warnings=["it is odd"]))
    assert [(item.severity, item.message, dict(item.data)) for item in found] == [
        ("error", "it broke", {"code": None, "path": ""}),
        ("warn", "it is odd", {"code": None, "path": ""}),
    ]


@pytest.mark.parametrize(
    ("code", "kept"),
    [("E1", "E1"), ("", ""), (None, None), (5, None), (True, None), (1.5, None), ([], None)],
)
def test_the_code_is_kept_when_it_is_text_and_dropped_otherwise(
    tmp_path: Path, code: object, kept: str | None
) -> None:
    (found,) = _findings(tmp_path, _document(errors=[_entry(code=code)]))
    assert found.data["code"] == kept


def test_a_missing_code_is_none(tmp_path: Path) -> None:
    (found,) = _findings(tmp_path, _document(errors=[{"message": "m", "path": "p"}]))
    assert dict(found.data) == {"code": None, "path": "p"}


@pytest.mark.parametrize("path", [5, None, ["a"], {"a": 1}, True])
def test_a_path_that_is_not_text_is_an_empty_path(tmp_path: Path, path: object) -> None:
    entry: dict[str, object] = {"message": "m", "path": path}
    (found,) = _findings(tmp_path, _document(errors=[entry]))
    assert found.data["path"] == ""


def test_a_missing_path_is_an_empty_path(tmp_path: Path) -> None:
    (found,) = _findings(tmp_path, _document(errors=[{"message": "m"}]))
    assert found.data["path"] == ""


def test_keys_the_adapter_does_not_read_are_ignored(tmp_path: Path) -> None:
    entry = {"message": "m", "path": "p", "code": "c", "fix": "f", "title": "t", "extra": [1]}
    document = _document(errors=[entry])
    document["provides"] = {"skills": ["x"]}
    document["hosts"] = None
    document["advice"] = ["something"]
    document["directory"] = {"findings": [{"severity": "error", "message": "not read"}]}
    document["_synthetic"] = "a label"
    (found,) = _findings(tmp_path, document)
    assert (found.message, dict(found.data)) == ("m", {"code": "c", "path": "p"})


def test_the_directory_block_is_not_read(tmp_path: Path) -> None:
    directory = {"findings": [{"severity": "error", "blocking": True, "message": "README"}]}
    document = _document()
    document["directory"] = directory
    assert _findings(tmp_path, document) == ()


# --- the words of a finding ----------------------------------------------------------------------


def test_the_message_limit_is_five_hundred_characters() -> None:
    assert MAX_MESSAGE_CHARS == 500


@pytest.mark.parametrize("length", [1, 499, 500])
def test_a_message_up_to_the_limit_is_kept_whole(tmp_path: Path, length: int) -> None:
    message = "m" * length
    (found,) = _findings(tmp_path, _document(errors=[_entry(message)]))
    assert found.message == message


@pytest.mark.parametrize("length", [501, 502, 5000])
def test_a_longer_message_is_cut_at_the_limit_and_ends_with_an_ellipsis(
    tmp_path: Path, length: int
) -> None:
    (found,) = _findings(tmp_path, _document(errors=[_entry("m" * length)]))
    assert found.message == "m" * MAX_MESSAGE_CHARS + "..."


def test_a_long_plain_text_entry_is_cut_the_same_way(tmp_path: Path) -> None:
    (found,) = _findings(tmp_path, _document(warnings=["w" * 600]))
    assert found.message == "w" * MAX_MESSAGE_CHARS + "..."


@pytest.mark.parametrize("length", [1, 79, 80])
def test_a_path_up_to_eighty_characters_is_kept_whole(tmp_path: Path, length: int) -> None:
    path = "p" * length
    (found,) = _findings(tmp_path, _document(errors=[_entry(path=path)]))
    assert found.data["path"] == path


@pytest.mark.parametrize("length", [81, 82, 900])
def test_a_longer_path_is_cut_at_eighty_characters_and_ends_with_an_ellipsis(
    tmp_path: Path, length: int
) -> None:
    (found,) = _findings(tmp_path, _document(errors=[_entry(path="p" * length)]))
    assert found.data["path"] == "p" * SHOWN_LIMIT + "..."


def test_a_message_keeps_its_unicode_and_its_inner_blanks(tmp_path: Path) -> None:
    message = "  café\tnaïve\n日本  "
    (found,) = _findings(tmp_path, _document(errors=[_entry(message)]))
    assert found.message == message


# --- an entry that says nothing is not an entry --------------------------------------------------


@pytest.mark.parametrize("blank", BLANKS)
def test_an_object_entry_with_a_blank_message_is_a_skip(tmp_path: Path, blank: str) -> None:
    detail = _drift(tmp_path, _document(errors=[_entry(blank)]))
    assert detail == "manifest.errors[0] has no message"


@pytest.mark.parametrize("blank", BLANKS)
def test_a_plain_text_entry_that_is_blank_is_a_skip(tmp_path: Path, blank: str) -> None:
    detail = _drift(tmp_path, _document(warnings=["fine", blank]))
    assert detail == "manifest.warnings[1] has no message"


@pytest.mark.parametrize("message", [None, 5, ["a"], {"a": 1}, True])
def test_an_object_entry_whose_message_is_not_text_is_a_skip(
    tmp_path: Path, message: object
) -> None:
    detail = _drift(tmp_path, _document(errors=[{"path": "p", "message": message}]))
    assert detail == "manifest.errors[0] has no message"


def test_an_object_entry_without_a_message_is_a_skip(tmp_path: Path) -> None:
    detail = _drift(tmp_path, _document(errors=[{"path": "p", "code": "c"}]))
    assert detail == "manifest.errors[0] has no message"


@pytest.mark.parametrize("entry", [5, None, ["a"], True, 1.5])
def test_an_entry_that_is_neither_text_nor_an_object_is_a_skip(
    tmp_path: Path, entry: object
) -> None:
    detail = _drift(tmp_path, _document(errors=["ok", entry]))
    assert detail == "manifest.errors[1] is neither text nor an object"


def test_the_skip_names_the_block_the_list_and_the_place_of_the_entry(tmp_path: Path) -> None:
    contents = [{"errors": [], "warnings": []}, {"errors": [], "warnings": [_entry("a"), 7]}]
    detail = _drift(tmp_path, _document(contents=contents))
    assert detail == "contents[1].warnings[1] is neither text nor an object"


# --- the keys the adapter reads ------------------------------------------------------------------


@pytest.mark.parametrize("document", [[], [1], "text", 5, None, True])
def test_a_top_level_that_is_not_an_object_is_a_skip(tmp_path: Path, document: object) -> None:
    assert _drift(tmp_path, json.dumps(document)) == "the top level is not an object"


@pytest.mark.parametrize("success", ["true", 1, 0, None, [], {}])
def test_a_success_that_is_not_a_boolean_is_a_skip(tmp_path: Path, success: object) -> None:
    document = _document()
    document["success"] = success
    assert _drift(tmp_path, document) == "success is missing or not a boolean"


def test_a_missing_success_is_a_skip(tmp_path: Path) -> None:
    document = _document()
    del document["success"]
    assert _drift(tmp_path, document) == "success is missing or not a boolean"


@pytest.mark.parametrize("manifest", [None, [], "text", 5, True])
def test_a_manifest_that_is_not_an_object_is_a_skip(tmp_path: Path, manifest: object) -> None:
    document = _document()
    document["manifest"] = manifest
    assert _drift(tmp_path, document) == "manifest is missing or not an object"


def test_a_missing_manifest_is_a_skip(tmp_path: Path) -> None:
    document = _document()
    del document["manifest"]
    assert _drift(tmp_path, document) == "manifest is missing or not an object"


@pytest.mark.parametrize("contents", [None, {}, "text", 5, True])
def test_contents_that_is_not_a_list_is_a_skip(tmp_path: Path, contents: object) -> None:
    document = _document()
    document["contents"] = contents
    assert _drift(tmp_path, document) == "contents is missing or not a list"


def test_missing_contents_is_a_skip(tmp_path: Path) -> None:
    document = _document()
    del document["contents"]
    assert _drift(tmp_path, document) == "contents is missing or not a list"


@pytest.mark.parametrize("key", ["errors", "warnings"])
@pytest.mark.parametrize("value", [None, {}, "text", 5])
def test_a_manifest_list_that_is_not_a_list_is_a_skip(
    tmp_path: Path, key: str, value: object
) -> None:
    document = _document()
    manifest = document["manifest"]
    assert isinstance(manifest, dict)
    manifest[key] = value
    assert _drift(tmp_path, document) == f"manifest.{key} is missing or not a list"


@pytest.mark.parametrize("key", ["errors", "warnings"])
def test_a_missing_manifest_list_is_a_skip(tmp_path: Path, key: str) -> None:
    document = _document()
    manifest = document["manifest"]
    assert isinstance(manifest, dict)
    del manifest[key]
    assert _drift(tmp_path, document) == f"manifest.{key} is missing or not a list"


@pytest.mark.parametrize("key", ["errors", "warnings"])
def test_a_missing_list_of_an_item_of_contents_is_a_skip(tmp_path: Path, key: str) -> None:
    block: dict[str, object] = {"errors": [], "warnings": []}
    del block[key]
    detail = _drift(tmp_path, _document(contents=[block]))
    assert detail == f"contents[0].{key} is missing or not a list"


@pytest.mark.parametrize("item", ["text", 5, None, [], True])
def test_an_item_of_contents_that_is_not_an_object_is_a_skip(tmp_path: Path, item: object) -> None:
    detail = _drift(tmp_path, _document(contents=[{"errors": [], "warnings": []}, item]))
    assert detail == "contents[1] is not an object"


def test_the_drift_fixture_is_a_skip(tmp_path: Path) -> None:
    detail = _drift(tmp_path, canned("drift", tmp_path / "plugin"))
    assert detail == "manifest is missing or not an object"


def test_the_keys_are_checked_in_the_order_success_manifest_contents_then_the_blocks(
    tmp_path: Path,
) -> None:
    document: dict[str, object] = {"success": 1, "manifest": 1, "contents": 1}
    assert _drift(tmp_path, document) == "success is missing or not a boolean"
    document["success"] = True
    assert _drift(tmp_path, document) == "manifest is missing or not an object"
    document["manifest"] = {"errors": [], "warnings": []}
    assert _drift(tmp_path, document) == "contents is missing or not a list"
    document["contents"] = [1]
    assert _drift(tmp_path, document) == "contents[0] is not an object"
    document["manifest"] = {"errors": [], "warnings": 1}
    assert _drift(tmp_path, document) == "manifest.warnings is missing or not a list"


# --- a failure the adapter cannot see ------------------------------------------------------------


def test_a_failure_with_no_error_listed_is_a_skip_not_a_pass(tmp_path: Path) -> None:
    document = _document(warnings=[_entry("only a warning")], success=False)
    assert _drift(tmp_path, document) == "success is false but no error is listed"


def test_a_failure_with_nothing_listed_is_a_skip(tmp_path: Path) -> None:
    assert _drift(tmp_path, _document(success=False)) == "success is false but no error is listed"


def test_a_failure_with_an_error_in_the_manifest_is_read(tmp_path: Path) -> None:
    (found,) = _findings(tmp_path, _document(errors=[_entry()], success=False))
    assert found.severity == "error"


def test_a_failure_with_an_error_in_contents_only_is_read(tmp_path: Path) -> None:
    block = {"file": "x", "errors": ["bad"], "warnings": []}
    (found,) = _findings(tmp_path, _document(contents=[block], success=False))
    assert found.severity == "error"


def test_a_success_that_lists_an_error_is_read_as_listed(tmp_path: Path) -> None:
    (found,) = _findings(tmp_path, _document(errors=[_entry()], success=True))
    assert found.severity == "error"


def test_a_success_that_lists_only_warnings_is_read(tmp_path: Path) -> None:
    (found,) = _findings(tmp_path, _document(warnings=[_entry()], success=True))
    assert found.severity == "warn"


# --- which file a finding is at ------------------------------------------------------------------


def _file_of(tmp_path: Path, reported: object, *, root: Path | None = None) -> str:
    block: dict[str, object] = {"errors": ["problem"], "warnings": []}
    if reported is not None:
        block["file"] = reported
    (found,) = _findings(tmp_path, _document(contents=[block], success=False), root=root)
    return found.file


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        (".claude-plugin/plugin.json", MANIFEST),
        ("skills/a/SKILL.md", "skills/a/SKILL.md"),
        ("skills/deep/er/x.md", "skills/deep/er/x.md"),
        ("skills//a///SKILL.md", "skills/a/SKILL.md"),
        ("./skills/a/SKILL.md", "skills/a/SKILL.md"),
        ("skills/./a/../b.md", "skills/b.md"),
    ],
)
def test_a_file_below_the_plugin_root_is_shown_as_a_path_below_it(
    tmp_path: Path, relative: str, expected: str
) -> None:
    assert _file_of(tmp_path, f"{tmp_path / 'plugin'}/{relative}") == expected


@pytest.mark.parametrize(
    "relative", ["", "/", ".", "./", "..", "../x", "../y/z", "a/../../x", "a/../../y", "a/../.."]
)
def test_a_file_that_is_the_root_itself_or_climbs_out_of_it_is_shown_as_the_manifest(
    tmp_path: Path, relative: str
) -> None:
    assert _file_of(tmp_path, f"{tmp_path / 'plugin'}/{relative}") == MANIFEST


def test_the_plugin_root_itself_is_shown_as_the_manifest(tmp_path: Path) -> None:
    assert _file_of(tmp_path, str(tmp_path / "plugin")) == MANIFEST


@pytest.mark.parametrize("suffix", ["2", "-extra", "_backup", "x/y"])
def test_a_sibling_folder_that_starts_with_the_name_of_the_root_is_not_inside_it(
    tmp_path: Path, suffix: str
) -> None:
    assert _file_of(tmp_path, f"{tmp_path / 'plugin'}{suffix}/skills/a/SKILL.md") == MANIFEST


def test_an_absolute_file_outside_the_root_is_shown_as_the_manifest(tmp_path: Path) -> None:
    assert _file_of(tmp_path, "/somewhere/else/SKILL.md") == MANIFEST


@pytest.mark.parametrize(
    ("reported", "expected"),
    [
        ("skills/a/SKILL.md", "skills/a/SKILL.md"),
        ("a.md", "a.md"),
        ("skills//a.md", "skills/a.md"),
        ("../x.md", MANIFEST),
        ("..", MANIFEST),
        (".", MANIFEST),
    ],
)
def test_a_relative_file_is_taken_as_below_the_root_when_it_does_not_climb(
    tmp_path: Path, reported: str, expected: str
) -> None:
    assert _file_of(tmp_path, reported) == expected


@pytest.mark.parametrize("reported", [None, 5, True, ["a"], {"a": 1}, *BLANKS])
def test_a_file_that_is_missing_blank_or_not_text_is_shown_as_the_manifest(
    tmp_path: Path, reported: object
) -> None:
    assert _file_of(tmp_path, reported) == MANIFEST


def test_a_file_under_the_real_path_of_a_linked_root_is_found(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    assert _file_of(tmp_path, f"{real}/skills/a/SKILL.md", root=link) == "skills/a/SKILL.md"


def test_a_file_under_the_linked_name_of_a_linked_root_is_found(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    assert _file_of(tmp_path, f"{link}/skills/a/SKILL.md", root=link) == "skills/a/SKILL.md"


def test_the_manifest_block_is_shown_at_the_file_it_names_when_that_is_below_the_root(
    tmp_path: Path,
) -> None:
    named = f"{tmp_path / 'plugin'}/.claude-plugin/marketplace.json"
    document = _document(errors=[_entry()], manifest_file=named)
    (found,) = _findings(tmp_path, document)
    assert found.file == ".claude-plugin/marketplace.json"


def test_the_manifest_block_names_the_manifest_when_the_file_is_the_folder(
    tmp_path: Path,
) -> None:
    document = _document(errors=[_entry()], manifest_file=str(tmp_path / "plugin"))
    (found,) = _findings(tmp_path, document)
    assert found.file == MANIFEST


def test_the_manifest_block_names_the_manifest_when_it_names_no_file(tmp_path: Path) -> None:
    (found,) = _findings(tmp_path, _document(errors=[_entry()]))
    assert found.file == MANIFEST


def test_a_plugin_root_that_is_the_root_of_the_file_system_still_gives_relative_files(
    tmp_path: Path,
) -> None:
    block: dict[str, object] = {"file": "/skills/a/SKILL.md", "errors": ["bad"], "warnings": []}
    document = _document(contents=[block], success=False)
    fake = install_fake(tmp_path / "bin", answer=json.dumps(document))
    outcome = run_validate(Path("/"), claude_bin=os.fspath(fake))
    assert outcome.status == "ok", outcome.reason
    assert [item.file for item in outcome.findings] == ["skills/a/SKILL.md"]


@pytest.mark.parametrize("blank", BLANKS[1:])
def test_a_blank_only_path_and_a_blank_only_code_are_kept_as_text(
    tmp_path: Path, blank: str
) -> None:
    (found,) = _findings(tmp_path, _document(errors=[_entry(path=blank, code=blank)]))
    assert dict(found.data) == {"code": blank, "path": blank}


def test_a_long_file_name_below_the_root_is_not_cut(tmp_path: Path) -> None:
    name = "skills/" + "d/" * 200 + "SKILL.md"
    assert _file_of(tmp_path, f"{tmp_path / 'plugin'}/{name}") == name


@pytest.mark.parametrize("name", ["pluginx", "box", "x"])
def test_a_root_whose_name_ends_in_the_letter_x_still_gives_relative_files(
    tmp_path: Path, name: str
) -> None:
    root = tmp_path / name
    assert _file_of(tmp_path, f"{root}/skills/a/SKILL.md", root=root) == "skills/a/SKILL.md"

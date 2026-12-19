"""S12 step 7 (lane S12P2): the strict parse of the baseline (S12 4.2 Baseline, 5.12, D-S12-26).

A baseline is a file in a repository, so every byte of it is untrusted: the parse refuses what it
does not know instead of guessing, and no refusal echoes the text that caused it (it names the
place and the kind of problem, and the length of a withheld value).
"""

import ast
import json
import subprocess
import sys
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Final

import pytest

from tests.support.paths import SRC
from yakiire.core.safeio import UnsafeFile
from yakiire.security import baseline as baseline_module
from yakiire.security.baseline import (
    BASELINE_SCHEMA,
    MAX_BASELINE_BYTES,
    MAX_ENTRIES,
    Baseline,
    BaselineEntry,
    BaselineError,
    load_baseline,
    parse_baseline,
)
from yakiire.security.catalog import CATALOG
from yakiire.security.errors import SecurityError

FINGERPRINT: Final = "ab" * 32
SENTINEL: Final = "SENTINEL-8f3c1d"


def entry(**changes: object) -> dict[str, object]:
    base: dict[str, object] = {
        "fingerprint": FINGERPRINT,
        "rule_id": "SCAN-EXEC-001",
        "file": "scripts/install.sh",
        "reason": "known installer, reviewed",
        "approved_by": "alice",
    }
    return {**base, **changes}


def document(*entries: dict[str, object], **changes: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema": BASELINE_SCHEMA,
        "ruleset_version": "1.0.0",
        "entries": list(entries),
    }
    return {**base, **changes}


def refusal(text: str) -> BaselineError:
    with pytest.raises(BaselineError) as caught:
        parse_baseline(text)
    return caught.value


# --- what is accepted -----------------------------------------------------------------------------


def test_a_valid_baseline_is_read_field_for_field_in_file_order() -> None:
    second = entry(fingerprint="cd" * 32, rule_id="SCAN-EXEC-002", file="a.py", approved_by="bob")
    parsed = parse_baseline(json.dumps(document(entry(), second)))
    assert parsed == Baseline(
        ruleset_version="1.0.0",
        entries=(
            BaselineEntry(
                fingerprint=FINGERPRINT,
                rule_id="SCAN-EXEC-001",
                file="scripts/install.sh",
                reason="known installer, reviewed",
                approved_by="alice",
            ),
            BaselineEntry(
                fingerprint="cd" * 32,
                rule_id="SCAN-EXEC-002",
                file="a.py",
                reason="known installer, reviewed",
                approved_by="bob",
            ),
        ),
    )
    assert isinstance(parsed.entries, tuple)


def test_a_baseline_with_no_entries_is_valid() -> None:
    assert parse_baseline(json.dumps(document())).entries == ()


def test_a_baseline_and_its_entries_cannot_change() -> None:
    parsed = parse_baseline(json.dumps(document(entry())))
    with pytest.raises(FrozenInstanceError):
        delattr(parsed, "ruleset_version")
    with pytest.raises(FrozenInstanceError):
        delattr(parsed.entries[0], "fingerprint")


def test_every_rule_of_the_catalogue_is_accepted_whatever_their_number() -> None:
    entries = [
        entry(fingerprint=f"{index:064x}", rule_id=spec.id) for index, spec in enumerate(CATALOG)
    ]
    parsed = parse_baseline(json.dumps(document(*entries)))
    assert [each.rule_id for each in parsed.entries] == [spec.id for spec in CATALOG]


def test_the_limits_are_the_ones_of_the_plan() -> None:
    assert MAX_BASELINE_BYTES == 1024 * 1024
    assert MAX_ENTRIES == 10_000
    assert BASELINE_SCHEMA == "yakiire.security.baseline/1"


# --- what is refused: the entry fields -----------------------------------------------------------

BAD_FIELDS: Final = [
    ("fingerprint", "ab" * 31 + "a"),
    ("fingerprint", "ab" * 32 + "a"),
    ("fingerprint", "AB" * 32),
    ("fingerprint", "ab" * 31 + "zz"),
    ("fingerprint", "ab" * 32 + "\n"),
    ("fingerprint", ""),
    ("rule_id", "SCAN-NOPE-999"),
    ("rule_id", "scan-exec-001"),
    ("rule_id", "SCAN-EXEC-001 "),
    ("rule_id", ""),
    ("file", ""),
    ("file", "/etc/passwd"),
    ("file", "/"),
    ("file", ".."),
    ("file", "../x"),
    ("file", "a/../b"),
    ("file", "a/.."),
    ("file", "a" * 4097),
    ("file", "x\0y"),
    ("file", "a\nb"),
    ("file", "a\x1b[0mb"),
    ("file", "a\u2028b"),
    ("file", "a\ud800b"),
    ("reason", ""),
    ("reason", "a"),
    ("reason", "ab"),
    ("reason", "a" * 201),
    ("reason", "   "),
    ("reason", "\t\t\t"),
    ("reason", "a\nb"),
    ("reason", "a\x1b[0mb"),
    ("reason", "a\u202eb"),
    ("reason", "a\u200bb"),
    ("reason", "a\u2028b"),
    ("reason", "a\x00b"),
    ("approved_by", ""),
    ("approved_by", " "),
    ("approved_by", "a" * 201),
    ("approved_by", "a\nb"),
    ("approved_by", "a\u202eb"),
    ("approved_by", "\x1b"),
]
WRONG_TYPES: Final = [5, None, True, ["x"], {"a": 1}, 1.5]


@pytest.mark.parametrize(("field", "value"), BAD_FIELDS)
def test_a_bad_entry_field_is_refused_and_the_error_names_the_place(
    field: str, value: object
) -> None:
    error = refusal(json.dumps(document(entry(**{field: value}))))
    assert f"entries[0] {field}" in str(error)


@pytest.mark.parametrize("field", ["fingerprint", "rule_id", "file", "reason", "approved_by"])
@pytest.mark.parametrize("value", WRONG_TYPES)
def test_an_entry_field_that_is_not_a_string_is_refused(field: str, value: object) -> None:
    error = refusal(json.dumps(document(entry(**{field: value}))))
    assert f"entries[0] {field}" in str(error)


ACCEPTED_FIELDS: Final = [
    ("file", "scripts/install.sh"),
    ("file", "a"),
    ("file", "a..b"),
    ("file", "..."),
    ("file", "dir/.hidden"),
    ("file", "é/ü.py"),
    ("file", "a b/c d"),
    ("file", "a" * 4096),
    ("reason", "abc"),
    ("reason", "ab "),
    ("reason", "a" * 200),
    ("reason", "non-ASCII é ü 日本"),
    ("approved_by", "x"),
    ("approved_by", "local"),
    ("approved_by", "a" * 200),
    ("approved_by", "Dr. Ünal"),
]


@pytest.mark.parametrize(("field", "value"), ACCEPTED_FIELDS)
def test_the_edges_of_the_entry_fields_are_accepted(field: str, value: str) -> None:
    parsed = parse_baseline(json.dumps(document(entry(**{field: value}))))
    assert getattr(parsed.entries[0], field) == value


def test_two_entries_with_one_fingerprint_are_refused_whatever_else_they_say() -> None:
    other = entry(file="other.sh", reason="another reason", approved_by="bob")
    error = refusal(json.dumps(document(entry(), other)))
    assert "entries[1]" in str(error)
    assert "duplicate" in str(error)


def test_the_entry_count_is_capped_and_the_cap_itself_is_valid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The text cap would stop 10,001 entries first (an entry is at least 150 bytes), so the text cap
    # is lifted here to reach the count cap on its own.
    monkeypatch.setattr(baseline_module, "MAX_BASELINE_BYTES", 16 * 1024 * 1024)

    def many(count: int) -> str:
        return json.dumps(document(*[entry(fingerprint=f"{i:064x}") for i in range(count)]))

    assert len(parse_baseline(many(MAX_ENTRIES)).entries) == MAX_ENTRIES
    error = refusal(many(MAX_ENTRIES + 1))
    assert "entries" in str(error)
    assert str(MAX_ENTRIES) in str(error)


# --- what is refused: the document ---------------------------------------------------------------


def test_text_of_exactly_one_mib_is_read_and_one_byte_more_is_refused() -> None:
    valid = json.dumps(document(entry()))
    padded = valid + " " * (MAX_BASELINE_BYTES - len(valid))
    assert len(padded.encode("utf-8")) == MAX_BASELINE_BYTES
    assert len(parse_baseline(padded).entries) == 1
    assert "larger than" in str(refusal(padded + " "))


def test_the_text_cap_counts_bytes_not_characters() -> None:
    text = '{"x": "' + "é" * (MAX_BASELINE_BYTES // 2) + '"}'
    assert len(text) < MAX_BASELINE_BYTES < len(text.encode("utf-8"))
    assert "larger than" in str(refusal(text))


@pytest.mark.parametrize("key", ["schema", "ruleset_version", "entries"])
def test_a_missing_top_level_key_is_refused(key: str) -> None:
    obj = document(entry())
    del obj[key]
    assert key in str(refusal(json.dumps(obj)))


@pytest.mark.parametrize("key", ["fingerprint", "rule_id", "file", "reason", "approved_by"])
def test_a_missing_entry_key_is_refused(key: str) -> None:
    thin = entry()
    del thin[key]
    error = refusal(json.dumps(document(thin)))
    assert key in str(error)
    assert "entries[0]" in str(error)


def test_an_unknown_top_level_key_is_refused() -> None:
    assert "unknown key" in str(refusal(json.dumps(document(entry(), extra=1))))


def test_an_unknown_entry_key_is_refused() -> None:
    error = refusal(json.dumps(document(entry(severity="high"))))
    assert "unknown key" in str(error)
    assert "entries[0]" in str(error)


@pytest.mark.parametrize(
    "schema", ["yakiire.security.baseline/2", "yakiire.security.baseline", "", 1, None]
)
def test_another_schema_is_refused(schema: object) -> None:
    assert "schema" in str(refusal(json.dumps(document(entry(), schema=schema))))


@pytest.mark.parametrize("version", ["1.0.0", "0.9.0", "2.0.0-rc1", "10.20.30", "1"])
def test_a_ruleset_version_of_a_sensible_shape_is_read_as_it_is(version: str) -> None:
    assert parse_baseline(json.dumps(document(ruleset_version=version))).ruleset_version == version


@pytest.mark.parametrize(
    "version", ["", " 1.0.0", "1.0.0\n", "1 0", "a" * 65, 1, None, ["1.0.0"], "\u0661.0.0"]
)
def test_a_ruleset_version_of_another_shape_is_refused(version: object) -> None:
    assert "ruleset_version" in str(refusal(json.dumps(document(ruleset_version=version))))


@pytest.mark.parametrize("entries", [None, {}, "x", 5, {"a": 1}])
def test_entries_that_are_not_a_list_are_refused(entries: object) -> None:
    assert "entries" in str(refusal(json.dumps(document(entries=entries))))


@pytest.mark.parametrize("item", [None, "x", 5, [], [entry()]])
def test_an_entry_that_is_not_an_object_is_refused(item: object) -> None:
    error = refusal(json.dumps(document(entries=[item])))
    assert "entries[0]" in str(error)


@pytest.mark.parametrize("top", [[], "x", 5, None, True])
def test_a_top_level_value_that_is_not_an_object_is_refused(top: object) -> None:
    refusal(json.dumps(top))


GOOD: Final = json.dumps(document(entry()))
BROKEN_TEXTS: Final = [
    "",
    "   ",
    "{",
    "not json",
    GOOD + " x",
    GOOD + GOOD,
    "\ufeff" + GOOD,
    '{"schema": "yakiire.security.baseline/1", "schema": "yakiire.security.baseline/1",'
    ' "ruleset_version": "1.0.0", "entries": []}',
    '{"schema": "yakiire.security.baseline/1", "ruleset_version": "1.0.0", "entries": NaN}',
    '{"schema": "yakiire.security.baseline/1", "ruleset_version": "1.0.0", "entries": Infinity}',
    '{"schema": "yakiire.security.baseline/1", "ruleset_version": "1.0.0", "entries": -Infinity}',
    '{"schema": "yakiire.security.baseline/1", "ruleset_version": "1.0.0", "entries": [{'
    '"fingerprint": "' + FINGERPRINT + '", "fingerprint": "' + FINGERPRINT + '", "rule_id":'
    ' "SCAN-EXEC-001", "file": "a", "reason": "abc", "approved_by": "x"}]}',
    "[" * 200_000 + "]" * 200_000,
    '{"entries": ' + "[" * 100_000 + "]" * 100_000 + "}",
    '{"a": 1' + "9" * 5_000 + "}",
]


@pytest.mark.parametrize("text", BROKEN_TEXTS)
def test_text_that_is_not_one_valid_json_object_of_the_shape_is_refused(text: str) -> None:
    refusal(text)


def test_the_error_is_a_scanner_error_with_a_stable_reason_and_exit_code_2() -> None:
    error = refusal("{")
    assert isinstance(error, SecurityError)
    assert BaselineError.reason == "baseline_invalid"
    assert error.exit_code == 2


ECHO_CASES: Final = [
    json.dumps(document(entry(fingerprint=SENTINEL))),
    json.dumps(document(entry(rule_id=SENTINEL))),
    json.dumps(document(entry(file="../" + SENTINEL))),
    json.dumps(document(entry(file="/" + SENTINEL))),
    json.dumps(document(entry(reason="\x1b[31m" + SENTINEL))),
    json.dumps(document(entry(approved_by=SENTINEL + "\n"))),
    json.dumps(document(entry(), **{SENTINEL: 1})),
    json.dumps(document(entry(**{SENTINEL: 1}))),
    json.dumps(document(entry(), ruleset_version=SENTINEL + " ")),
    json.dumps(document(entry(), schema=SENTINEL)),
    json.dumps(document(entries=[SENTINEL])),
    json.dumps(document(entries=SENTINEL)),
    '{"' + SENTINEL + '": 1, "' + SENTINEL + '": 2}',
    '{"a": ' + SENTINEL + "}",
]


@pytest.mark.parametrize("text", ECHO_CASES)
def test_no_error_repeats_the_text_that_caused_it(text: str) -> None:
    assert SENTINEL not in str(refusal(text))


def test_a_withheld_value_is_reported_by_length_only() -> None:
    error = refusal(json.dumps(document(entry(fingerprint=SENTINEL))))
    assert f"{len(SENTINEL)} characters" in str(error)


# --- the file ------------------------------------------------------------------------------------


def test_load_reads_a_file_and_parses_it(tmp_path: Path) -> None:
    path = tmp_path / "scan-baseline.json"
    path.write_text(json.dumps(document(entry())), encoding="utf-8")
    assert load_baseline(path).entries[0].fingerprint == FINGERPRINT
    assert load_baseline(str(path)) == load_baseline(path)


def test_load_refuses_a_file_that_the_safe_reader_refuses(tmp_path: Path) -> None:
    real = tmp_path / "real.json"
    real.write_text(json.dumps(document(entry())), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_BASELINE_BYTES + 1))
    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe{}")
    cases = {
        link: "symlink",
        big: "too_large",
        binary: "not_text",
        tmp_path / "missing.json": "unreadable",
        tmp_path: "not_regular",
    }
    for path, reason in cases.items():
        with pytest.raises(UnsafeFile) as caught:
            load_baseline(path)
        assert caught.value.reason == reason


def test_load_gives_the_parse_error_for_a_file_that_is_not_a_baseline(tmp_path: Path) -> None:
    path = tmp_path / "scan-baseline.json"
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(path)


# --- what the module is allowed to be -------------------------------------------------------------

MODULE_PATH: Final = SRC / "yakiire" / "security" / "baseline.py"
ALLOWED_IMPORTS: Final = frozenset(
    {
        "json",
        "re",
        "unicodedata",
        "dataclasses",
        "pathlib",
        "typing",
        "yakiire.core.safeio",
        "yakiire.security.catalog",
        "yakiire.security.errors",
    }
)
FORBIDDEN_METHODS: Final = frozenset(
    {
        "open",
        "write",
        "write_text",
        "write_bytes",
        "unlink",
        "mkdir",
        "rename",
        "replace",
        "system",
        "popen",
        "run",
        "Popen",
        "connect",
    }
)
FORBIDDEN_FUNCTIONS: Final = frozenset({"open", "exec", "eval", "compile", "__import__"})


def _imports_and_calls() -> tuple[set[str], set[str], set[str]]:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported: set[str] = set()
    methods: set[str] = set()
    functions: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            imported.add(node.module)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                methods.add(node.func.attr)
            elif isinstance(node.func, ast.Name):
                functions.add(node.func.id)
    return imported, methods, functions


def test_the_module_imports_no_models_no_supplychain_no_database_and_no_process_library() -> None:
    imported, _, _ = _imports_and_calls()
    assert "yakiire.security.models" not in imported
    assert not {name for name in imported if name.startswith("yakiire.supplychain")}
    assert not imported & {"sqlite3", "subprocess", "os", "shutil", "tempfile", "socket", "urllib"}
    assert imported <= ALLOWED_IMPORTS


def test_the_module_makes_no_write_open_or_process_call() -> None:
    _, methods, functions = _imports_and_calls()
    assert not methods & FORBIDDEN_METHODS
    assert not functions & FORBIDDEN_FUNCTIONS


def test_importing_the_module_loads_no_supplychain_and_no_lint_or_yaml_library() -> None:
    probe = (
        "import sys\n"
        "import yakiire.security.baseline\n"
        "heavy = [m for m in ('yakiire.supplychain', 'yakiire.core.lint', 'ruamel', 'typer',"
        " 'pydantic') if m in sys.modules]\n"
        "print(','.join(heavy))\n"
    )
    result = subprocess.run(
        [sys.executable, "-S", "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_a_number_that_is_not_finite_is_refused_as_such(constant: str) -> None:
    text = (
        '{"schema": "yakiire.security.baseline/1", "ruleset_version": "1.0.0", "entries": '
        + constant
        + "}"
    )
    assert "not finite" in str(refusal(text))

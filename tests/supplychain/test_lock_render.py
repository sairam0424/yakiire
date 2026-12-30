"""Wave 2 / S12-C, unit 2: what the lock commands show (`render.py`) and their help text.

What is pinned:

- `plain_text` rejects every control, format, surrogate and separator character (ESC, CSI, OSC 8 and
  52, CR, LF, BEL, NUL, DEL, the bidi controls, zero-width characters, U+2028 and U+2029) and any
  text over 200 characters with `BadText`, and the error never holds the value;
- `safe`, `approval_screen`, `error_lines` and `compact_json` leave no byte below 0x20 except LF in
  anything an operator sees, for hostile text in the key, origin, URL, note, actor and finding file
  (a property test over arbitrary text mixed with the attack strings, and each attack by name);
- `compact_json` is one compact ASCII line in the key order that was built, with one final LF;
- `approval_screen` shows exactly 12 hex characters of the hash (a whole 64-hex hash never appears),
  at most five findings, says `findings: not stored in the lock` for None and ends with the exact
  prompt line;
- `lock_help.py` holds only module-level `Final` strings, the config key is named in
  `INERT_KEY_NOTE` and nowhere else, and each shared paragraph says what it must;
- R-INERT (`lock_cli_support.inert_rule_violations`) is green on both modules and does fail on a
  copy that names the key outside `INERT_KEY_NOTE`;
- importing either module loads neither typer, sqlite3 nor ruamel.
"""

import ast
import dataclasses
import json
import unicodedata
from pathlib import Path
from typing import Any, Final

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.supplychain.lock_cli_support import (
    HEAVY_MODULES,
    INERT_TOKEN,
    REASONS,
    SRC_PACKAGE,
    inert_rule_violations,
    loaded_after_import,
)
from yakiire.supplychain import lock_help
from yakiire.supplychain.lock_errors import BadText, ErrorReport, describe
from yakiire.supplychain.render import (
    FINDINGS_NOT_STORED,
    MAX_TEXT_CHARS,
    UNSAFE_CATEGORIES,
    ApprovalSubject,
    FindingRow,
    approval_screen,
    compact_json,
    error_json,
    error_lines,
    plain_text,
    safe,
)

RENDER_PATH: Final = SRC_PACKAGE / "render.py"
HELP_PATH: Final = SRC_PACKAGE / "lock_help.py"
LF: Final = "\n"
# A copy kept here on purpose: the checks must not lean on the constant they test.
UNSAFE: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
HASH: Final = "0123456789ab" + "cdef" * 13
CHALLENGE: Final = "01234567-a1b2c3"
PROMPT: Final = f"Type {CHALLENGE} to approve, anything else cancels:"
ATTACKS: Final = {
    "esc": "\x1b[2J\x1b[H",
    "csi_8bit": "\x9b2J",
    "osc8": "\x1b]8;;https://evil.example/\x07click\x1b]8;;\x07",
    "osc52": "\x1b]52;c;ZXZpbA==\x1b\\",
    "cr": "line\rforged",
    "lf": "line\nforged: row",
    "bel": "\x07",
    "backspace": "a\x08b",
    "tab": "a\tb",
    "nul": "a\x00b",
    "del": "\x7f",
    "bidi_override": "\u202eevil\u202c",
    "bidi_isolate": "\u2066x\u2069",
    "zero_width": "a\u200bb\ufeff",
    "line_separator": "a\u2028b",
    "paragraph_separator": "a\u2029b",
    "surrogate": "\ud800",
}
HELP_NAMES: Final = (
    "GROUP_HELP",
    "EXIT_CODE_PARAGRAPH",
    "TERMINAL_RULE_NOTE",
    "INERT_KEY_NOTE",
    "HOME_NOTE",
    "REVOKE_REMOVE_NOTE",
    "WRITE_ORDER_NOTE",
)
BASE: Final = ApprovalSubject(
    key="skills/demo",
    tier="external",
    origin="github.com/example/demo",
    risk_class="medium",
    recommendation="review",
    ask_reason="unscanned",
    findings=(("rule.one", "high", "SKILL.md", 3),),
    file_count=4,
    url_count=2,
    hash_hex=HASH,
)
hostile = st.lists(
    st.sampled_from(sorted(ATTACKS.values())) | st.text(max_size=12), max_size=5
).map("".join)


def subject(**changes: Any) -> ApprovalSubject:
    return dataclasses.replace(BASE, **changes)


def findings(count: int) -> tuple[FindingRow, ...]:
    return tuple((f"rule.{n}", "high", f"dir/file{n}.md", n + 1) for n in range(count))


def assert_display_safe(text: str) -> None:
    """No byte below 0x20 except LF, no DEL, and no character of an unsafe category except LF."""
    assert all(byte >= 0x20 or byte == 0x0A for byte in text.encode("utf-8")), repr(text)
    assert all(char == LF or unicodedata.category(char) not in UNSAFE for char in text), repr(text)


def constants(path: Path) -> dict[str, str]:
    """The module-level `NAME: Final = "text"` statements of a file; any other statement fails."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: dict[str, str] = {}
    for index, statement in enumerate(tree.body):
        if index == 0 and isinstance(statement, ast.Expr):
            continue  # the module docstring
        if isinstance(statement, ast.ImportFrom) and statement.module == "typing":
            assert [alias.name for alias in statement.names] == ["Final"]
            continue
        assert isinstance(statement, ast.AnnAssign), f"line {statement.lineno}: not a constant"
        assert isinstance(statement.target, ast.Name) and statement.target.id.isupper()
        assert isinstance(statement.annotation, ast.Name) and statement.annotation.id == "Final"
        assert isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str)
        found[statement.target.id] = statement.value.value
    return found


def top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.add(f"{'.' * node.level}{node.module}")
    return found


# plain_text


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_plain_text_rejects_each_attack_string(name: str) -> None:
    with pytest.raises(BadText) as caught:
        plain_text("--note", ATTACKS[name])
    assert caught.value.reason == "bad_text"
    assert caught.value.exit_code == 2
    assert str(caught.value).startswith("--note: ")
    assert ATTACKS[name] not in str(caught.value)


@pytest.mark.parametrize(
    "text", ["", "ordinary note", "café ünïcode 日本語 ✓", "a" * MAX_TEXT_CHARS]
)
def test_plain_text_returns_plain_text_unchanged(text: str) -> None:
    assert plain_text("--as", text) == text


def test_plain_text_limit_is_200_characters_and_not_a_byte_more() -> None:
    assert MAX_TEXT_CHARS == 200
    assert plain_text("--reason", "x" * 200) == "x" * 200
    with pytest.raises(BadText) as caught:
        plain_text("--reason", "x" * 201)
    assert "200 characters" in str(caught.value)
    assert "withheld, 201 characters" in str(caught.value)
    assert "x" * 20 not in str(caught.value)


def test_plain_text_limit_can_be_changed_by_the_caller() -> None:
    assert plain_text("--ref", "abcd", max_chars=4) == "abcd"
    with pytest.raises(BadText):
        plain_text("--ref", "abcde", max_chars=4)


def test_the_unsafe_categories_are_the_five_of_the_terminal_module() -> None:
    assert UNSAFE_CATEGORIES == UNSAFE


@settings(max_examples=200, deadline=None)
@given(value=hostile)
def test_plain_text_accepts_exactly_the_text_with_no_unsafe_character(value: str) -> None:
    clean = all(unicodedata.category(char) not in UNSAFE for char in value)
    if clean:
        assert plain_text("--note", value) == value
    else:
        with pytest.raises(BadText):
            plain_text("--note", value)


# safe, approval_screen, errors


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_safe_leaves_nothing_a_terminal_would_act_on(name: str) -> None:
    assert_display_safe(safe(ATTACKS[name]))


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_the_screen_is_safe_for_each_attack_in_each_field(name: str) -> None:
    attack = ATTACKS[name]
    lines = approval_screen(
        subject(
            key=attack,
            tier=attack,
            origin=attack,
            risk_class=attack,
            recommendation=attack,
            ask_reason=attack,
            findings=((attack, attack, attack, 1),),
            hash_hex=attack,
        ),
        attack,
    )
    assert_display_safe(LF.join(lines))
    assert all(LF not in line for line in lines)


@settings(max_examples=200, deadline=None)
@given(
    key=hostile,
    origin=hostile,
    url=hostile,
    note=hostile,
    actor=hostile,
    file=hostile,
    reason=hostile,
)
def test_hostile_text_never_reaches_the_screen_the_errors_or_the_json_raw(
    key: str, origin: str, url: str, note: str, actor: str, file: str, reason: str
) -> None:
    screen = approval_screen(
        subject(key=key, origin=origin, ask_reason=reason, findings=((reason, reason, file, 7),)),
        CHALLENGE,
    )
    assert_display_safe(LF.join(screen))
    assert all(LF not in line for line in screen)
    for text in (url, note, actor):
        assert_display_safe(safe(text))
    report = ErrorReport(2, "bad_text", None, safe(f"{key} {url} {note} {actor}"))
    assert_display_safe(LF.join(error_lines(report)))
    assert_display_safe(error_json(report))
    assert_display_safe(compact_json({"key": key, "url": url, "note": note, "actor": actor}))


def test_safe_shows_each_unsafe_character_as_a_visible_escape() -> None:
    assert safe("a\x1b[2Jb") == "a\\x1b[2Jb"
    assert safe("x\u202ey") == "x\\u202ey"
    assert safe("plain, café") == "plain, café"


# compact_json


def test_compact_json_golden_bytes() -> None:
    value = {"ok": True, "action": "add", "key": "k", "folder_hash": "ab" * 32, "tier": "external"}
    expected = (
        '{"ok":true,"action":"add","key":"k","folder_hash":"' + "ab" * 32 + '","tier":"external"}\n'
    )
    assert compact_json(value) == expected


def test_compact_json_keeps_the_key_order_that_was_built() -> None:
    assert (
        compact_json({"b": 1, "a": 2, "c": [1, None, False]})
        == '{"b":1,"a":2,"c":[1,null,false]}\n'
    )


def test_compact_json_is_ascii_even_for_text_that_would_act_on_a_terminal() -> None:
    text = "caf\u00e9 \u202e \x1b[2J \u2028 \U0001f600"
    out = compact_json({"n": text})
    assert out == '{"n":"caf\\u00e9 \\u202e \\u001b[2J \\u2028 \\ud83d\\ude00"}\n'
    assert out.isascii()
    assert out.count(LF) == 1 and out.endswith(LF)
    assert json.loads(out) == {"n": text}


@settings(max_examples=100, deadline=None)
@given(value=hostile)
def test_compact_json_of_any_text_is_one_ascii_line(value: str) -> None:
    out = compact_json({"v": value})
    assert out.isascii() and out.count(LF) == 1 and out.endswith(LF)


def test_error_lines_say_error_reason_and_detail_when_there_is_one() -> None:
    report = ErrorReport(2, "unsafe_home", "home_mode_open", "the yakiire home is open")
    assert error_lines(report) == (
        "error: the yakiire home is open",
        "reason: unsafe_home",
        "detail: home_mode_open",
    )
    assert error_lines(ErrorReport(2, "bad_text", None, "no")) == ("error: no", "reason: bad_text")


def test_error_json_is_the_compact_object_with_ok_false() -> None:
    plain = ErrorReport(2, "bad_text", None, "a text option is not valid")
    assert (
        error_json(plain)
        == '{"ok":false,"reason":"bad_text","error":"a text option is not valid"}\n'
    )
    home = ErrorReport(2, "unsafe_home", "home_mode_open", "open")
    assert error_json(home) == (
        '{"ok":false,"reason":"unsafe_home","error":"open","detail":"home_mode_open"}\n'
    )


def test_an_untyped_exception_reports_its_type_and_never_its_text() -> None:
    report = describe(RuntimeError("secret-token-123"))
    joined = LF.join(error_lines(report)) + error_json(report)
    assert "secret-token-123" not in joined
    assert "internal error (RuntimeError)" in joined


def test_a_typed_error_does_not_have_its_message_escaped_a_second_time() -> None:
    report = describe(BadText("--note", "the text is not valid"))
    assert error_lines(report)[0] == "error: --note: the text is not valid"


# approval_screen


def test_the_screen_shows_exactly_twelve_hex_characters_of_the_hash() -> None:
    for written in (HASH, "sha256:" + HASH):
        text = LF.join(approval_screen(subject(hash_hex=written), CHALLENGE))
        assert "hash: 0123456789ab" + LF in text + LF
        assert HASH not in text
        assert HASH[:13] not in text
        assert HASH[-12:] not in text


def test_a_short_hash_is_shown_as_it_is() -> None:
    assert "hash: abc123" in approval_screen(subject(hash_hex="abc123"), CHALLENGE)


@pytest.mark.parametrize(("count", "shown"), [(0, 0), (1, 1), (5, 5), (6, 5), (40, 5)])
def test_at_most_five_findings_are_shown(count: int, shown: int) -> None:
    lines = approval_screen(subject(findings=findings(count)), CHALLENGE)
    rows = [line for line in lines if line.startswith("  - ")]
    assert len(rows) == shown
    assert rows == [f"  - rule.{n} high dir/file{n}.md:{n + 1}" for n in range(shown)]
    if count == 0:
        assert "findings: none" in lines
    elif count > shown:
        assert f"findings: {count}, showing the first {shown}" in lines
    else:
        assert f"findings: {count}" in lines


def test_a_screen_without_a_live_scan_says_the_findings_are_not_stored() -> None:
    lines = approval_screen(subject(findings=None), CHALLENGE)
    assert FINDINGS_NOT_STORED == "findings: not stored in the lock"
    assert lines.count(FINDINGS_NOT_STORED) == 1
    assert not [line for line in lines if line.startswith("  - ")]
    assert FINDINGS_NOT_STORED not in approval_screen(subject(findings=()), CHALLENGE)


def test_the_screen_lists_what_the_person_decides_on_in_order_and_ends_with_the_prompt() -> None:
    assert approval_screen(BASE, CHALLENGE) == (
        "tier: external",
        "origin: github.com/example/demo",
        "key: skills/demo",
        "risk class: medium",
        "scan recommendation: review",
        "ask reason: unscanned",
        "findings: 1",
        "  - rule.one high SKILL.md:3",
        "files: 4",
        "external urls: 2",
        "hash: 0123456789ab",
        PROMPT,
    )


def test_the_ask_reason_line_is_left_out_when_it_is_not_known() -> None:
    lines = approval_screen(subject(ask_reason=None), CHALLENGE)
    assert not [line for line in lines if line.startswith("ask reason")]
    assert lines[-1] == PROMPT


# lock_help


def test_the_help_module_holds_only_module_level_final_strings() -> None:
    found = constants(HELP_PATH)
    assert set(HELP_NAMES) <= set(found)
    assert all(text and text == text.strip() for text in found.values())
    assert all(text.isascii() and "\n" not in text for text in found.values())
    for name, text in found.items():
        assert getattr(lock_help, name) == text


def test_the_config_key_is_named_in_the_inert_note_and_nowhere_else() -> None:
    found = constants(HELP_PATH)
    holders = [name for name, text in found.items() if INERT_TOKEN in text]
    assert holders == ["INERT_KEY_NOTE"]
    assert HELP_PATH.read_text(encoding="utf-8").count(INERT_TOKEN) == 1
    for path in (RENDER_PATH, SRC_PACKAGE / "lock_errors.py", SRC_PACKAGE / "terminal_gate.py"):
        assert INERT_TOKEN not in path.read_text(encoding="utf-8")
    assert "accepted" in found["INERT_KEY_NOTE"] and "does nothing" in found["INERT_KEY_NOTE"]


def test_the_exit_paragraph_names_every_exit_code_and_every_reason_of_the_closed_table() -> None:
    text = lock_help.EXIT_CODE_PARAGRAPH
    for code in ("0 for", "1 for", "2 for", "3 when"):
        assert code in text
    assert "security_refusal" in text
    for reason in REASONS:
        assert reason in text, reason


def test_the_terminal_note_says_it_is_accident_prevention_and_names_the_drivers_that_pass() -> None:
    text = lock_help.TERMINAL_RULE_NOTE
    assert "prevents accidents" in text and "not a security boundary" in text
    for driver in ("pseudo-terminal", "python pty", "expect", "script"):
        assert driver in text
    assert "known limit" in text and "/dev/null" in text


def test_the_other_shared_paragraphs_say_what_they_are_pinned_to_say() -> None:
    assert "unsafe_home" in lock_help.HOME_NOTE and "known limit" in lock_help.HOME_NOTE
    for caller in ("scan --record", "installer", "doctor"):
        assert caller in lock_help.HOME_NOTE
    for text in (
        "withdraw the approvals of the same name at the same folder hash, of either kind",
        "removing an installed item",
        "an approval under another name still counts",
        "lock revoke withdraws no approval",
    ):
        assert text in lock_help.REVOKE_REMOVE_NOTE
    assert "so does a withdrawal that lock remove wrote" in lock_help.WRITE_ORDER_NOTE
    for text in ("0644", "0664", "0666", "022", "002", "000", "lock_write_failed", "umask"):
        assert text in lock_help.WRITE_ORDER_NOTE
    assert "0600" in lock_help.WRITE_ORDER_NOTE and "0700" in lock_help.WRITE_ORDER_NOTE


# R-INERT and imports


@pytest.mark.parametrize("path", [RENDER_PATH, HELP_PATH], ids=lambda path: path.name)
def test_the_inert_rule_is_green_on_both_modules(path: Path) -> None:
    assert inert_rule_violations(path) == []


def test_the_inert_checker_fails_on_a_copy_that_names_the_key_outside_the_note(
    tmp_path: Path,
) -> None:
    leaky_render = tmp_path / "render.py"
    leaky_render.write_text(
        RENDER_PATH.read_text(encoding="utf-8") + '\nLEAK = "scanner.approve_without_tty"\n',
        encoding="utf-8",
    )
    assert inert_rule_violations(leaky_render)
    leaky_help = tmp_path / "lock_help.py"
    leaky_help.write_text(
        HELP_PATH.read_text(encoding="utf-8") + '\nLEAK = "scanner.approve_without_tty"\n',
        encoding="utf-8",
    )
    assert inert_rule_violations(leaky_help)
    config_in_render = tmp_path / "render_config.py"
    config_in_render.write_text('NAME = "config.yaml"\n', encoding="utf-8")
    assert inert_rule_violations(config_in_render)


def test_the_top_level_imports_are_the_standard_library_and_the_two_light_modules() -> None:
    assert top_level_imports(RENDER_PATH) == {
        "json",
        "unicodedata",
        "dataclasses",
        "typing",
        "yakiire.core.terminal",
        "yakiire.supplychain.lock_errors",
    }
    assert top_level_imports(HELP_PATH) == {"typing"}


@pytest.mark.parametrize("module", ["render", "lock_help"])
def test_importing_either_module_loads_no_heavy_library(module: str, tmp_path: Path) -> None:
    loaded = loaded_after_import(f"yakiire.supplychain.{module}", cwd=tmp_path)
    assert f"yakiire.supplychain.{module}" in loaded
    for heavy in HEAVY_MODULES:
        assert not [name for name in loaded if name == heavy or name.startswith(f"{heavy}.")], heavy

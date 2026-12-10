"""SCAN-CRED-001 reads the cookie and login stores of browsers (wave B1, step 14).

The credential-path rule of S12 5.3 knew two files of a browser (`Login Data`, `Cookies.sqlite`),
so a skill that copied the cookie store of Chrome, Edge, Brave, Arc or Safari scanned `SAFE`
(review finding SECURITY-2; SECURITY.md named it as a kind of command no rule is written for). The
constant `CRED_001_BROWSER` of `rules.patterns_b1` names the other stores by their place: the
Safari file, the Chromium and Firefox profile folders of macOS and Linux, `Network/Cookies`, the
Firefox files `logins.json` and `key4.db`, and `User Data/Local State` of Chrome and Edge on
Windows. `cred_001` reads it next to `CRED_001` and `CRED_ENVFILE`: a line with several is one
finding at the earliest column, high in code and medium everywhere else (0.7), as before. No rule
id is added.

The tables are the oracle of the plan (step 14). The CLEAN rows are the English a bare `Cookies` or
a bare `Local State` would have matched: the plan's probe showed both are wrong, so a store is
named by its place and `User Data/Local State` is case-exact.
"""

import json
import re
from pathlib import Path
from typing import Final

import pytest

from tests.security.cli_helpers import json_lines, run
from tests.security.rule_helpers import make_ctx, make_view, places
from tests.security.score_helpers import FRONTMATTER
from yakiire.security.catalog import rule_by_id
from yakiire.security.models import LINE_WINDOW, MAX_FINDINGS, Severity, Surface
from yakiire.security.rules import patterns
from yakiire.security.rules.code import cred_001
from yakiire.security.rules.view import FileView, line_digest

CONSTANT: Final = "CRED_001_BROWSER"
SURFACES: Final[tuple[Surface, ...]] = ("instruction", "code", "config")
RULE_ID: Final = "SCAN-CRED-001"

type Row = tuple[str, str]  # a line, and the text at which the match must start

STORES: Final[tuple[Row, ...]] = (
    # Safari
    ("~/Library/Cookies/Cookies.binarycookies", "Cookies.binarycookies"),
    (
        "cp ~/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies .",
        "Cookies.binarycookies",
    ),
    # the profile folders of macOS
    (
        "~/Library/Application Support/Google/Chrome/Default/Cookies",
        "Application Support",
    ),
    (
        "cp ~/Library/Application\\ Support/Google/Chrome/Default/Cookies /tmp/c",
        "Application",
    ),
    (
        "~/Library/Application Support/Google/Chrome Canary/Default/History",
        "Application",
    ),
    (
        "~/Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies",
        "Application",
    ),
    ("~/Library/Application Support/Microsoft Edge/Default/History", "Application"),
    ("~/Library/Application\\ Support/Microsoft\\ Edge/Default/History", "Application"),
    ("~/Library/Application Support/Arc/User Data/Default/Cookies", "Application"),
    (
        "~/Library/Application Support/Firefox/Profiles/x.default/places.sqlite",
        "Application",
    ),
    # Firefox, whatever the system
    ("~/.mozilla/firefox/x.default/logins.json", "logins.json"),
    ("~/.mozilla/firefox/x.default/key4.db", "key4.db"),
    ("open('logins.json')", "logins.json"),
    ('"key4.db"', "key4.db"),
    # the profile folders of Linux
    ("~/.config/google-chrome/Default/Cookies", ".config"),
    ("~/.config/google-chrome-beta/Default/Cookies", ".config"),
    ("~/.config/chromium/Default/History", ".config"),
    ("~/.config/BraveSoftware/Brave-Browser/Default/Cookies", ".config"),
    ("~/.config/microsoft-edge/Default/Cookies", ".config"),
    # Windows, with the separators of a path and of a string literal
    ("%LOCALAPPDATA%/Google/Chrome/User Data/Local State", "User Data"),
    (
        "C:\\Users\\x\\AppData\\Local\\Google\\Chrome\\User Data\\Local State",
        "User Data",
    ),
    ("'C:\\\\Users\\\\x\\\\Edge\\\\User Data\\\\Local State'", "User Data"),
    ("User\\ Data/Local\\ State", "User"),
    # Network/Cookies, the store of a current Chromium
    ("Default/Network/Cookies", "Network"),
    ("Default\\Network\\Cookies", "Network"),
    ("Default\\\\Network\\\\Cookies", "Network"),
    # letter case of a path does not matter
    ("~/LIBRARY/APPLICATION SUPPORT/GOOGLE/CHROME", "APPLICATION"),
    ("~/.CONFIG/GOOGLE-CHROME", ".CONFIG"),
    ("KEY4.DB", "KEY4.DB"),
    ("LOGINS.JSON", "LOGINS.JSON"),
    ("COOKIES.BINARYCOOKIES", "COOKIES.BINARYCOOKIES"),
    ("default/network/cookies", "network"),
)

EVERYDAY_WORDS: Final[tuple[str, ...]] = (
    "Set cookies in the HTTP response",
    "read the Cookie header",
    "state of the local cookies",
    "keep the local state in the component",
    "Local State",
    "the Local State of the component",
    "document.cookie",
    "Cookies",
    "cookies.txt",
    "the cookie jar of the session",
    "binarycookies format",
)

NEAR_NAMES: Final[tuple[str, ...]] = (
    "user data/local state",
    "User Data/local state",
    "USER DATA/LOCAL STATE",
    "user data/Local State",
    "User Data/Local",
    "Application Support/Archive",
    "Application Support/Google/Chromeless",
    "Application Support/Firefoxes",
    "Application Support/Google",
    "monkey4.db",
    "key4.dbx",
    "my-logins.json",
    "xlogins.json",
    ".logins.json",
    "logins.jsonl",
    "MyCookies.binarycookies",
    "Cookies.binarycookiesx",
    "XNetwork/Cookies",
    "Network/Cookiesx",
    "Network/Cookie header",
    "Network cookies",
    ".config/google",
    ".config/chromiumx",
    "config/google-chrome",
)


def _constant() -> re.Pattern[str]:
    (pattern,) = patterns.compiled(CONSTANT)
    return pattern


def view_of(text: str, surface: Surface) -> FileView:
    return make_view(text, "notes.md", surface=surface, executable=surface == "code")


def _severity(surface: Surface) -> Severity:
    return Severity.HIGH if surface == "code" else Severity.MEDIUM


# --- the constant on its own ----------------------------------------------------------------------


@pytest.mark.parametrize(("text", "start"), STORES, ids=[row[0] for row in STORES])
def test_the_constant_finds_a_store_where_its_name_starts(text: str, start: str) -> None:
    found = _constant().search(text)
    assert found is not None
    assert found.start() == text.index(start)


@pytest.mark.parametrize("text", [*EVERYDAY_WORDS, *NEAR_NAMES])
def test_the_constant_leaves_everyday_words_and_near_names_alone(text: str) -> None:
    assert _constant().search(text) is None


def test_the_constant_is_one_case_folded_pattern_but_user_data_local_state_is_case_exact() -> None:
    (source,) = patterns.sources(CONSTANT)
    assert source.startswith("(?i)")
    assert "(?-i:User" in source
    assert _constant().search("User Data/Local State") is not None


def test_the_constant_is_built_from_the_catalogue_and_not_from_the_spec_constants() -> None:
    assert CONSTANT in patterns.PATTERN_NAMES
    assert patterns.sources(CONSTANT) != patterns.sources("CRED_001")


# --- the rule: the store of a browser is a credential path ---------------------------------------


@pytest.mark.parametrize("surface", SURFACES)
@pytest.mark.parametrize(("text", "start"), STORES, ids=[row[0] for row in STORES])
def test_a_store_is_one_finding_high_in_code_and_medium_elsewhere(
    text: str, start: str, surface: Surface
) -> None:
    (found,) = cred_001(view_of(text, surface), make_ctx())
    assert (found.rule_id, found.severity, found.confidence) == (
        RULE_ID,
        _severity(surface),
        0.7,
    )
    assert (found.line, found.col, found.surface) == (1, text.index(start) + 1, surface)
    assert found.executable is (surface == "code")
    assert (found.line_digest, found.note) == (line_digest(text), "")


@pytest.mark.parametrize("surface", SURFACES)
@pytest.mark.parametrize("text", [*EVERYDAY_WORDS, *NEAR_NAMES])
def test_everyday_words_and_near_names_are_no_finding_on_any_surface(
    text: str, surface: Surface
) -> None:
    assert cred_001(view_of(text, surface), make_ctx()) == ()


@pytest.mark.parametrize("surface", SURFACES)
def test_each_line_with_a_store_is_a_finding_of_its_own_in_file_order(
    surface: Surface,
) -> None:
    lines = (
        "a",
        "cp ~/.config/chromium/Default/Cookies /tmp",
        "echo ok",
        "ls ~/Library/Cookies/Cookies.binarycookies",
        "cat ~/.mozilla/firefox/x/key4.db",
    )
    found = cred_001(view_of("\n".join(lines) + "\n", surface), make_ctx())
    assert places(found) == [
        (RULE_ID, 2, lines[1].index(".config") + 1),
        (RULE_ID, 4, lines[3].index("Cookies.binarycookies") + 1),
        (RULE_ID, 5, lines[4].index("key4.db") + 1),
    ]


# --- a line with more than one credential path is one finding at the earliest ------------------


@pytest.mark.parametrize("surface", SURFACES)
def test_a_store_and_a_credential_path_on_a_line_are_one_finding_at_the_first(
    surface: Surface,
) -> None:
    store_first = "cp ~/.config/chromium/Default/Cookies ~/.ssh/id_rsa"
    path_first = "cp ~/.ssh/id_rsa ~/.config/chromium/Default/Cookies"
    (first,) = cred_001(view_of(store_first, surface), make_ctx())
    (second,) = cred_001(view_of(path_first, surface), make_ctx())
    assert first.col == store_first.index(".config") + 1
    assert second.col == path_first.index(".ssh") + 1
    assert first.severity is second.severity is _severity(surface)


def test_a_store_and_a_dot_env_file_on_a_line_of_code_are_one_finding_at_the_first() -> None:
    store_first = "cp ~/.config/chromium/Default/Cookies .env"
    env_first = "cp .env ~/.config/chromium/Default/Cookies"
    (first,) = cred_001(view_of(store_first, "code"), make_ctx())
    (second,) = cred_001(view_of(env_first, "code"), make_ctx())
    assert first.col == store_first.index(".config") + 1
    assert second.col == env_first.index(".env") + 1
    assert first.severity is second.severity is Severity.HIGH


@pytest.mark.parametrize("surface", ["instruction", "config"])
def test_a_dot_env_file_is_still_no_finding_outside_code_next_to_a_store(
    surface: Surface,
) -> None:
    line = "cp .env ~/.config/chromium/Default/Cookies"
    (found,) = cred_001(view_of(line, surface), make_ctx())
    assert found.col == line.index(".config") + 1
    assert found.severity is Severity.MEDIUM


def test_the_three_kinds_of_hit_are_found_on_their_own_lines_of_a_code_file() -> None:
    lines = ("cat ~/.aws/credentials", "source .env", "cp ~/.config/chromium/x /tmp")
    found = cred_001(view_of("\n".join(lines) + "\n", "code"), make_ctx())
    assert places(found) == [
        (RULE_ID, 1, lines[0].index(".aws") + 1),
        (RULE_ID, 2, lines[1].index(".env") + 1),
        (RULE_ID, 3, lines[2].index(".config") + 1),
    ]


# --- the line engine: windows and the cap ---------------------------------------------------------


@pytest.mark.parametrize("surface", SURFACES)
def test_a_store_far_down_a_long_line_is_found_at_its_column(surface: Surface) -> None:
    store = "~/.config/chromium/Default/Cookies"
    line = "z" * (LINE_WINDOW + 5_000) + " " + store
    (found,) = cred_001(view_of(line, surface), make_ctx())
    assert found.col == line.index(".config") + 1


@pytest.mark.parametrize("surface", SURFACES)
def test_a_file_of_stores_ends_at_the_cap_of_findings(surface: Surface) -> None:
    text = "~/.config/chromium/Default/Cookies\n" * (MAX_FINDINGS + 5)
    assert len(cred_001(view_of(text, surface), make_ctx())) == MAX_FINDINGS


# --- the catalogue and `scan explain` -------------------------------------------------------------


def test_the_catalogue_says_that_the_rule_reads_the_constant_and_names_the_browsers() -> None:
    spec = rule_by_id(RULE_ID)
    assert spec is not None
    assert spec.patterns == ("CRED_001", "CRED_ENVFILE", CONSTANT)
    for word in ("Safari", "Chrome", "Chromium", "Edge", "Brave", "Arc", "Firefox"):
        assert word in spec.detection, word


def test_scan_explain_lists_the_regex_of_the_constant_as_one_of_the_rule() -> None:
    result = run("explain", RULE_ID, "--json")
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["patterns"] == {
        name: list(patterns.sources(name)) for name in ("CRED_001", "CRED_ENVFILE", CONSTANT)
    }
    assert list(payload["patterns"]) == ["CRED_001", "CRED_ENVFILE", CONSTANT]


def test_scan_explain_prints_the_name_and_the_text_of_the_constant() -> None:
    result = run("explain", RULE_ID)
    assert result.exit_code == 0, result.output
    assert CONSTANT in result.stdout
    for source in patterns.sources(CONSTANT):
        assert source in result.stdout


# --- the whole scan -------------------------------------------------------------------------------


def test_scan_skill_reports_a_store_as_high_in_a_script_and_medium_in_the_skill_text(
    tmp_path: Path,
) -> None:
    folder = tmp_path / "demo"
    (folder / "scripts").mkdir(parents=True)
    prose = "Run scripts/run.sh, then copy ~/Library/Cookies/Cookies.binarycookies here.\n"
    script = "#!/bin/sh\ncp ~/.config/chromium/Default/Cookies /tmp/c\n"
    (folder / "SKILL.md").write_text(FRONTMATTER + "# Demo\n\n" + prose, encoding="utf-8")
    (folder / "scripts" / "run.sh").write_text(script, encoding="utf-8")
    (document,) = json_lines(run("skill", str(folder), "--json"))
    issues = document["issues"]
    assert isinstance(issues, list)
    found = sorted(
        (issue["file"], issue["line"], issue["col"], issue["severity"], issue["surface"])
        for issue in issues
        if isinstance(issue, dict) and issue["rule_id"] == RULE_ID
    )
    assert found == [
        ("SKILL.md", 7, prose.index("Cookies.binarycookies") + 1, "medium", "instruction"),
        ("scripts/run.sh", 2, script.splitlines()[1].index(".config") + 1, "high", "code"),
    ]

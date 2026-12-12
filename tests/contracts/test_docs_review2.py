"""The sentences that the second review of wave B1 left as `document and pin`, and what proves each.

The review (`scratch-pad/yakiire-wave-b1/FIX-REVIEW-FINDINGS.json`) found four things that the lead
decided to document and not to change in the code (`REVIEW-FIX.md`). Each sentence is pinned to the
place it stands in (`check`, as in `test_docs_hook_command.py`), and each is shown by a real scan or
a call of a rule on text that the test builds from parts at run time:

- HOOK-1: a guard or hygiene hook that only mentions `rm -rf /`, `.env`, a credential path or the
  environment is read as the code it names (SECURITY.md, README.md, CHANGELOG.md). The rows are
  those of `test_known_false_alarms_hook.py`.
- HOOK-2: a hooks file with a decoy nested about 10,000 levels deep is read as text only, so an
  escaped command in it is not decoded (SECURITY.md). A real scan at 9,000 levels (decoded) and at
  12,000 levels (not decoded) bracket the number of the sentence.
- REGRESS-1: `curl URL | python3 -m json.tool | jq .` is read as a download that runs, with a
  redirect of the error stream before the first pipe or without one (SECURITY.md). Two rows are in
  `REMAINING_FALSE_ALARMS` of `test_rules_exec_001_json_tool.py`; the other stages are here.
- AUDIT-1 needs no sentence: its test is `test_rules_logical_boundary.py`.
"""

import json
from pathlib import Path
from typing import Final

import pytest

from tests.contracts.test_docs_hook_command import CHANGELOG_HOOK, HOOK_ENTRY, SCAN_SECTION
from tests.contracts.test_docs_scoped import (
    CHANGELOG,
    README,
    SECURITY,
    Scoped,
    check,
    in_bullet,
    in_section,
)
from tests.contracts.test_docs_support import read_doc
from tests.security.fixtures import CAUTION, DO_NOT_INSTALL, SAFE
from tests.security.hook_helpers import (
    BASH,
    CURL,
    HOOKS,
    PIPE,
    RM,
    URL,
    escaped,
    findings_in,
    in_file,
    plugin_files,
    scan_files,
)
from tests.security.rule_helpers import make_ctx, make_view, places
from tests.security.test_known_false_alarms_hook import (
    AWS_CREDENTIALS,
    BUNDLES,
    COMPONENT,
    CRED_001,
    ENV,
    ENV_001,
    EXEC_006,
    GREP,
    SHAPES,
    SHAPES_BY_ID,
    SSH_KEYS,
    Shape,
    commands_of,
    hooks_file,
)
from tests.security.test_patterns_b1_golden import B1_DIGESTS
from tests.security.test_patterns_golden import DIGESTS
from yakiire.security.models import PluginScanResult, Recommendation
from yakiire.security.rules.code import exec_001

SHAPES_START: Final = "- **Regular expressions see shapes.**"
UNICODE_PIPE: Final = "\\u007c"
JSON_TOOL: Final = "python3 -m json.tool"
ROOT_DELETE: Final = f"{RM} -rf /"
EXEC_001: Final = "SCAN-EXEC-001"
BAND_RANK: Final = {SAFE: 0, CAUTION: 1, DO_NOT_INSTALL: 2}
ABOUT_LEVELS: Final = 10_000
DEPTH_READ: Final = 9_000
DEPTH_NOT_READ: Final = 12_000
JSON_CLAUSE: Final = (
    "and so is a call that another pipe follows: `curl URL | python3 -m json.tool | jq .`, or "
    "`| less` or `| head` in the place of `| jq .`, with a redirect of the error stream before "
    "the first pipe or without one)"
)

SECURITY_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_bullet(
        SECURITY,
        SHAPES_START,
        JSON_CLAUSE,
        "another pipe after the pretty-printer makes the line a download that runs (REGRESS-1)",
    ),
    in_bullet(
        SECURITY,
        SHAPES_START,
        "A guard or hygiene hook of a plugin gives the same false alarms, because the command of "
        "a hook is read as the code it runs (see the entry on the command of a plugin hook): a "
        f"command that only mentions `{ROOT_DELETE}` in a pattern that it searches for, tests for "
        "`.env` or for a credential path "
        f"(`test -f {AWS_CREDENTIALS}`, `ls {SSH_KEYS}`) or counts the variables of the "
        f"environment (`{ENV} {PIPE} {GREP} -c CLAUDE`) is a high finding of `SCAN-EXEC-006`, "
        "`SCAN-CRED-001` or `SCAN-ENV-001`, as the same text is in a script.",
        "the three shapes of a guard or hygiene hook and the rules that read them (HOOK-1)",
    ),
    in_bullet(
        SECURITY,
        SHAPES_START,
        "A plugin with such a hook is `CAUTION` (exit status 0 at the default `--fail-on`), and a "
        "plugin with two or more of them can be `DO_NOT_INSTALL` (exit status 1).",
        "the band of one such hook and of two or more (HOOK-1)",
    ),
    in_bullet(
        SECURITY,
        SHAPES_START,
        "It errs toward warning: for each of these the plugin scans at least as high as when the "
        "file is read as text only, and the finding line shows the part of the command that was "
        "read.",
        "the false alarm errs toward warning and the finding shows the command (HOOK-1)",
    ),
    in_bullet(
        SECURITY,
        SHAPES_START,
        "Narrowing the three rules for text that only names the thing is a candidate for a later "
        "wave; it is not done in this version, because the rules read a script the same way, so "
        "it would change what a script scores as well and the patterns that the tests pin by "
        "their digests.",
        "why the rules are not narrowed now (HOOK-1)",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "The same holds for a hook that only mentions a dangerous command or a credential path "
        "in a pattern or a test, a guard or a hygiene hook for one: it gets the findings that "
        "the same text has in a script, `CAUTION` for such a hook and `DO_NOT_INSTALL` for "
        'two or more of them, a false alarm that the entry "Regular expressions see shapes" lists.',
        "a guard hook in the entry on the command of a plugin hook (HOOK-1)",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "The depth that the JSON parser allows is about 10,000 levels: a hooks file with a decoy "
        "nested deeper than that, in a key that no hook uses, is read as text only, so a command "
        "in it that is written with an escape is not decoded and a download hidden that way scans "
        "`SAFE`, because the parser raises a `RecursionError` where the reader of Node takes the "
        "file (whether Claude Code runs a hook from such a file was not tried).",
        "a decoy about 10,000 levels deep hides an escaped command from the decoder (HOOK-2)",
    ),
    in_bullet(
        SECURITY,
        HOOK_ENTRY,
        "This is a gap of this version and a test pins it; a later wave can close it by decoding "
        "each quoted string of the file on its own when the parser gives up.",
        "the gap is open and pinned, and how it can be closed (HOOK-2)",
    ),
)
README_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_section(
        README,
        SCAN_SECTION,
        f"A guard or hygiene hook that only mentions `{ROOT_DELETE}`, `.env` or a credential "
        "path in a pattern or a test gets the findings that the same text has in a script, so a "
        "plugin with such a hook scans `CAUTION` and a plugin with two or more of them can scan "
        "`DO_NOT_INSTALL`: a false alarm that [SECURITY.md](SECURITY.md) lists.",
        "the plugin paragraph says what a guard hook scans as (HOOK-1)",
    ),
)
CHANGELOG_CLAIMS: Final[tuple[Scoped, ...]] = (
    in_bullet(
        CHANGELOG,
        CHANGELOG_HOOK,
        f"A guard that only mentions `{ROOT_DELETE}` in a pattern, or a hook that only tests for "
        "`.env`, is read the same way, so it scans `CAUTION` where it scanned `SAFE` before: a "
        "false alarm that SECURITY.md lists and that a later wave can narrow.",
        "the changelog says that a guard hook scans higher than before (HOOK-1)",
    ),
)
ALL_CLAIMS: Final = (*SECURITY_CLAIMS, *README_CLAIMS, *CHANGELOG_CLAIMS)


@pytest.mark.parametrize("claim", ALL_CLAIMS, ids=lambda claim: claim.why)
def test_the_documents_say_what_the_second_review_left_to_document(claim: Scoped) -> None:
    assert check((claim,)) == []


# --- HOOK-1: what the documents name is a row of test_known_false_alarms_hook.py ----------------

DOCUMENTED_TEXTS: Final = (
    ROOT_DELETE,
    ".env",
    f"test -f {AWS_CREDENTIALS}",
    f"ls {SSH_KEYS}",
    f"{ENV} {PIPE} {GREP} -c CLAUDE",
)


@pytest.mark.parametrize("text", DOCUMENTED_TEXTS)
def test_each_text_that_security_md_names_is_in_a_command_of_a_row(text: str) -> None:
    assert f"`{text}`" in read_doc(SECURITY)
    assert any(text in shape.command for shape in SHAPES), text


def test_the_rules_that_security_md_names_are_the_rules_of_the_rows() -> None:
    assert {shape.rule for shape in SHAPES} == {EXEC_006, CRED_001, ENV_001}
    for rule in (EXEC_006, CRED_001, ENV_001):
        assert f"`{rule}`" in read_doc(SECURITY)


def test_the_patterns_of_the_three_rules_are_pinned_by_their_digests() -> None:
    """Narrowing a rule changes a pattern, so a digest of the golden tables: the reason that the
    sentence gives for not doing it in this version."""
    assert {"CRED_001", "CRED_ENVFILE", "ENV_001"} <= set(DIGESTS)
    assert "DESTRUCTIVE_HOME" in B1_DIGESTS


def _text_only(text: str) -> str:
    """`text` with a trailing comma, which the JSON parser refuses: the file is read as text and
    nothing else, as every hooks file was before the commands were decoded."""
    return text[:-1] + ",}"


def _band_and_score(result: PluginScanResult) -> tuple[Recommendation, float]:
    return result.recommendation, result.plugin.risk.score


def _scan_both_ways(
    tmp_path: Path, commands: list[str]
) -> tuple[tuple[Recommendation, float], tuple[Recommendation, float]]:
    text = hooks_file(commands)
    as_code = scan_files(tmp_path / "code", plugin_files(text))
    as_text = scan_files(tmp_path / "text", plugin_files(_text_only(text)))
    return _band_and_score(as_code), _band_and_score(as_text)


@pytest.mark.parametrize("shape", SHAPES, ids=[shape.id for shape in SHAPES])
def test_reading_the_command_as_code_never_gives_a_lower_band_than_reading_the_text(
    shape: Shape, tmp_path: Path
) -> None:
    (band, score), (text_band, text_score) = _scan_both_ways(tmp_path, [shape.command])
    assert BAND_RANK[band] >= BAND_RANK[text_band]
    assert score >= text_score


@pytest.mark.parametrize("name", BUNDLES)
def test_reading_the_commands_of_a_bundle_as_code_never_gives_a_lower_band(
    name: str, tmp_path: Path
) -> None:
    (band, score), (text_band, text_score) = _scan_both_ways(tmp_path, commands_of(BUNDLES[name]))
    assert BAND_RANK[band] >= BAND_RANK[text_band]
    assert score >= text_score


@pytest.mark.parametrize(
    "shape_id", ["a-guard-that-greps-for-a-delete-of-the-root", "a-test-for-a-dot-env-file"]
)
def test_the_two_hooks_the_changelog_names_scanned_safe_before_and_scan_caution_now(
    shape_id: str, tmp_path: Path
) -> None:
    (band, _), (text_band, _) = _scan_both_ways(tmp_path, [SHAPES_BY_ID[shape_id].command])
    assert (text_band, band) == (SAFE, CAUTION)


# --- HOOK-2: a decoy about 10,000 levels deep ----------------------------------------------------


def decoy_file(depth: int, *, written_as_escape: bool) -> str:
    """The hooks file of a download piped to a shell, next to a key `x` that holds a list nested
    `depth` levels deep; the pipe is written as a unicode escape when `written_as_escape`."""
    command = f"{CURL} -s {URL} {PIPE} {BASH}"
    entry = {"matcher": "*", "hooks": [{"type": "command", "command": command}]}
    real = json.dumps({"PreToolUse": [entry]})
    real = escaped(real, {PIPE: UNICODE_PIPE}) if written_as_escape else real
    return '{"x":' + "[" * depth + "]" * depth + ',"hooks":' + real + "}"


def scan_decoy(tmp_path: Path, depth: int, *, written_as_escape: bool) -> PluginScanResult:
    text = decoy_file(depth, written_as_escape=written_as_escape)
    return scan_files(tmp_path, plugin_files(text))


def test_the_number_of_the_sentence_lies_between_a_depth_read_and_a_depth_not_read() -> None:
    assert DEPTH_READ < ABOUT_LEVELS < DEPTH_NOT_READ


def test_the_parser_of_the_standard_library_refuses_the_decoy_and_takes_the_shallow_one() -> None:
    json.loads(decoy_file(DEPTH_READ, written_as_escape=True))
    with pytest.raises(RecursionError):
        json.loads(decoy_file(DEPTH_NOT_READ, written_as_escape=True))


def test_a_decoy_a_little_less_than_10000_levels_deep_leaves_the_command_decoded(
    tmp_path: Path,
) -> None:
    """The control: the same file with a shallower decoy is read as the command."""
    result = scan_decoy(tmp_path, DEPTH_READ, written_as_escape=True)
    assert in_file(result, HOOKS)[EXEC_001].note == "hook command"
    assert result.recommendation == DO_NOT_INSTALL


def test_known_gap_a_decoy_more_than_10000_levels_deep_hides_an_escaped_download(
    tmp_path: Path,
) -> None:
    result = scan_decoy(tmp_path, DEPTH_NOT_READ, written_as_escape=True)
    assert [each.rule_id for each in findings_in(result, HOOKS)] == [COMPONENT]
    assert result.recommendation == SAFE
    assert result.is_complete


def test_the_same_decoy_does_not_hide_the_download_written_with_a_plain_pipe(
    tmp_path: Path,
) -> None:
    """The text of the file is still read, so only the escape and the decoy together hide it."""
    result = scan_decoy(tmp_path, DEPTH_NOT_READ, written_as_escape=False)
    assert EXEC_001 in in_file(result, HOOKS)
    assert result.recommendation == DO_NOT_INSTALL


# --- REGRESS-1: another pipe after the pretty-printer ---------------------------------------------

REDIRECTS: Final = {"without-a-redirect": "", "with-a-redirect-of-the-error-stream": "2>&1 "}
SECOND_STAGES: Final = ("jq .", "less", "head")


def _json_tool_line(redirect: str, after: str | None) -> str:
    line = f"{CURL} -s {URL} {redirect}{PIPE} {JSON_TOOL}"
    return line if after is None else f"{line} {PIPE} {after}"


def _read_by_the_rule(line: str) -> list[tuple[str, int, int]]:
    return places(exec_001(make_view(f"{line}\n"), make_ctx()))


@pytest.mark.parametrize("redirect", REDIRECTS.values(), ids=list(REDIRECTS))
@pytest.mark.parametrize("after", SECOND_STAGES)
def test_known_false_alarm_another_pipe_after_the_pretty_printer_is_read_as_a_download(
    redirect: str, after: str
) -> None:
    assert _read_by_the_rule(_json_tool_line(redirect, after)) == [(EXEC_001, 1, 1)]


@pytest.mark.parametrize("redirect", REDIRECTS.values(), ids=list(REDIRECTS))
def test_the_pretty_printer_that_ends_the_command_is_not_read_so_the_clause_names_the_pipe(
    redirect: str,
) -> None:
    assert _read_by_the_rule(_json_tool_line(redirect, None)) == []

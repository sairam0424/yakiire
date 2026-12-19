"""R-2: a terminal escape in a file name, frontmatter text or a child's stderr never reaches an
`InstallError`.

`cli.main` prints `error: {error}` raw, so the text of an `InstallError` must hold no character
that drives a terminal (Unicode categories Cc, Cf, Cs, Zl, Zp): not in `str(error)`, not in
`error.message`, not in any string of `error.details` (keys, nested values and collections
included). The cases are the ones of the finding: an OSC 52 clipboard write, `ESC [ 2 K` plus CR,
a C1 control, a newline or CR that forges a second line, a bidirectional override and U+2028.

Text that already went through `printable` once must not be escaped twice, so the central scrub
leaves a backslash alone and the existing `assert_shown_escaped` tests keep their exact text.
"""

import json
import os
import signal
import stat
import unicodedata
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Final

import pytest

import yakiire.cli as cli
from tests.install.skillstore import helpers
from tests.install.skillstore.agent_helpers import catalog_plugin
from tests.install.skillstore.write_helpers import make_scope, new_jail
from tests.install.support import fixtures
from tests.install.support.env import TempWorld
from tests.install.support.runner import FakeRunner, RunResult
from tests.install.support.skills import write_tree
from yakiire.core.terminal import printable
from yakiire.install.adapters.claude import LIST_ARGV, ClaudeAdapter
from yakiire.install.errors import InstallError, install_error
from yakiire.install.roots import Roots
from yakiire.install.runner import Runner, agent_command_failed, require_success
from yakiire.install.seam import PlanOptions, ScopeRef
from yakiire.install.skillstore.hashroles import strict_manifest
from yakiire.install.skillstore.stage import _changed_error, copy_skill, verify_stage_layout
from yakiire.install.skillstore.validate import validate_skill

world = fixtures.world
write_audit = fixtures.write_audit
pytestmark = pytest.mark.usefixtures("world", "write_audit")

UNSAFE_CATEGORIES: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
LOCKED_MODE: Final = 0o000
READABLE_MODE: Final = 0o644

# (id, the name on disk or the text in a message, the same text as the error must show it)
HOSTILE: Final = [
    ("osc52", "a\x1b]52;c;aGk=\x07b", "a\\x1b]52;c;aGk=\\x07b"),
    ("erase-line", "a\x1b[2K\rb", "a\\x1b[2K\\rb"),
    ("c1-csi", "a\u009b31mb", "a\\x9b31mb"),
    ("newline", "a\ninstalled ok", "a\\ninstalled ok"),
    ("carriage-return", "a\rinstalled ok", "a\\rinstalled ok"),
    ("bidi-override", "a\u202eb", "a\\u202eb"),
    ("line-separator", "a\u2028b", "a\\u2028b"),
]
HOSTILE_IDS: Final = [case[0] for case in HOSTILE]
RAW_AND_SHOWN: Final = [(case[1], case[2]) for case in HOSTILE]


def every_string(value: object) -> Iterator[str]:
    """Each string in a nested error detail, keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield from every_string(key)
            yield from every_string(item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from every_string(item)


def unsafe_characters(text: str) -> list[str]:
    return [
        f"U+{ord(char):04X}" for char in text if unicodedata.category(char) in UNSAFE_CATEGORIES
    ]


def assert_clean(error: InstallError) -> None:
    """No unsafe character in the printed text, the message or any string of the details."""
    strings = [str(error), error.message, *every_string(error.details)]
    assert [(text, unsafe_characters(text)) for text in strings if unsafe_characters(text)] == []
    assert str(error) == f"{error.code}: {error.message}"


def assert_clean_showing(error: InstallError, shown: str) -> None:
    """Clean, and the hostile text is still visible (as its escape) in the printed error."""
    assert_clean(error)
    assert shown in str(error)


def raised(action: Callable[[], object]) -> InstallError:
    with pytest.raises(InstallError) as caught:
        action()
    return caught.value


def manifest_refusal(folder: Path) -> InstallError:
    return raised(lambda: strict_manifest(folder))


def skip_unless_modes_are_enforced(probe: Path) -> None:
    """Skip when a file at mode 000 can be read (root, or a file system that ignores modes)."""
    probe.write_text("probe\n", encoding="utf-8")
    probe.chmod(LOCKED_MODE)
    try:
        probe.read_bytes()
    except PermissionError:
        return
    finally:
        probe.chmod(READABLE_MODE)
    pytest.skip("a file at mode 000 can be read here, so a read refusal cannot be provoked")


# --- InstallError itself --------------------------------------------------------------------


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_the_message_of_an_install_error_is_made_safe_to_print(raw: str, shown: str) -> None:
    error = install_error("E_SKILL_INVALID", f"{raw} is not valid")
    assert_clean_showing(error, shown)
    assert error.message == f"{shown} is not valid"


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_every_string_of_the_details_is_made_safe_at_any_depth(raw: str, shown: str) -> None:
    details: dict[str, object] = {
        "path": raw,
        "paths": [raw, "plain"],
        "pair": (raw, 3),
        "set": {raw},
        "frozen": frozenset({raw}),
        "nested": {"inner": [{"deep": raw}]},
        raw: "keyed by a hostile name",
        "count": 7,
        "flag": True,
        "nothing": None,
    }
    error = install_error("E_SKILL_INVALID", "refused", details)
    assert_clean(error)
    kept = error.details
    assert kept["path"] == shown
    assert kept["paths"] == [shown, "plain"]
    assert kept["pair"] == (shown, 3)
    assert kept["set"] == {shown}
    assert kept["frozen"] == frozenset({shown})
    assert kept["nested"] == {"inner": [{"deep": shown}]}
    assert kept[shown] == "keyed by a hostile name"
    assert (kept["count"], kept["flag"], kept["nothing"]) == (7, True, None)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_hostile_key_of_a_nested_mapping_is_made_safe_at_any_depth(raw: str, shown: str) -> None:
    details: dict[str, object] = {"outer": {raw: {raw: 1}}, "rows": [{raw: 1}]}
    error = install_error("E_SKILL_INVALID", "refused", details)
    assert_clean(error)
    kept = error.details
    assert kept["outer"] == {shown: {shown: 1}}
    assert kept["rows"] == [{shown: 1}]


def test_the_details_given_by_the_caller_are_not_changed() -> None:
    raw = "a\x1b]52;c;aGk=\x07b"
    details: dict[str, object] = {"paths": [raw]}
    install_error("E_SKILL_INVALID", raw, details)
    assert details == {"paths": [raw]}


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_text_that_went_through_printable_once_is_not_escaped_twice(raw: str, shown: str) -> None:
    once = printable(f"a\\b {raw}")
    error = install_error("E_SKILL_INVALID", once, {"path": once, "paths": [once]})
    assert error.message == once
    assert error.details == {"path": once, "paths": [once]}
    assert shown in once


def test_text_without_an_unsafe_character_is_kept_exactly() -> None:
    text = "cafe\u0301 \u540d\u524d C:\\dir\\file \\n literal tab\\t and 'quotes'"
    error = install_error("E_SKILL_INVALID", text, {"path": text, "paths": [text]})
    assert error.message == text
    assert str(error) == f"E_SKILL_INVALID: {text}"
    assert error.details == {"path": text, "paths": [text]}


# A message that mixes text `printable` already escaped (its backslash doubled) with raw text that
# has a single backslash and a raw control character: the first backslashes stay doubled, the
# second one stays single, only the control characters become escapes.
MIXED_RAW: Final = printable("a\\b") + " C:\\dir\x1b[2K\n"
MIXED_SHOWN: Final = "a\\\\b C:\\dir\\x1b[2K\\n"

UNSAFE_BESIDES_THE_SEVEN: Final = [
    ("lone-surrogate", "a\udcffb", "a\\udcffb"),
    ("paragraph-separator", "a\u2029b", "a\\u2029b"),
    ("delete", "a\x7fb", "a\\x7fb"),
]


def test_a_backslash_survives_in_a_message_that_also_holds_a_raw_control_char() -> None:
    error = install_error("E_SKILL_INVALID", MIXED_RAW)
    assert error.message == MIXED_SHOWN
    assert str(error) == f"E_SKILL_INVALID: {MIXED_SHOWN}"
    assert_clean(error)


def test_a_backslash_survives_in_every_string_of_the_details_too() -> None:
    details: dict[str, object] = {
        "path": MIXED_RAW,
        "paths": [MIXED_RAW],
        "nested": {"inner": (MIXED_RAW,)},
        MIXED_RAW: 1,
    }
    error = install_error("E_SKILL_INVALID", "refused", details)
    assert error.details == {
        "path": MIXED_SHOWN,
        "paths": [MIXED_SHOWN],
        "nested": {"inner": (MIXED_SHOWN,)},
        MIXED_SHOWN: 1,
    }
    assert_clean(error)


def test_a_stderr_with_a_backslash_path_and_a_raw_escape_keeps_its_backslashes() -> None:
    stderr = "fatal: C:\\dir\\file\x1b[2K\n"
    error = agent_command_failed("claude-code", "plugin install", 1, stderr)
    assert error.message == "claude-code plugin install exited 1: fatal: C:\\dir\\file\\x1b[2K"
    assert error.details["stderr_tail"] == "fatal: C:\\dir\\file\\x1b[2K\\n"
    assert_clean(error)


@pytest.mark.parametrize(
    ("raw", "shown"),
    [(case[1], case[2]) for case in UNSAFE_BESIDES_THE_SEVEN],
    ids=[case[0] for case in UNSAFE_BESIDES_THE_SEVEN],
)
def test_a_surrogate_a_paragraph_separator_and_delete_are_shown_escaped(
    raw: str, shown: str
) -> None:
    error = install_error("E_SKILL_INVALID", f"{raw} bad", {"path": raw, raw: [raw]})
    assert error.message == f"{shown} bad"
    assert error.details == {"path": shown, shown: [shown]}
    assert_clean_showing(error, shown)


def test_the_error_code_and_exit_status_do_not_change() -> None:
    error = install_error("E_SECURITY_GATE", "a\x1b[2Jb")
    assert (error.code, error.exit_code) == ("E_SECURITY_GATE", 3)
    assert str(error).startswith("E_SECURITY_GATE: ")


@pytest.fixture
def keep_sigpipe() -> Iterator[None]:
    """`cli.main()` resets SIGPIPE; put the handler back so the test run is unchanged."""
    saved = signal.getsignal(signal.SIGPIPE)
    yield
    signal.signal(signal.SIGPIPE, saved)


@pytest.mark.usefixtures("keep_sigpipe")
@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_main_prints_one_error_line_without_a_control_character(
    raw: str, shown: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom() -> None:
        raise install_error("E_AGENT_CMD_FAILED", f"claude plugin install exited 1: {raw}")

    monkeypatch.setattr(cli, "app", boom)
    with pytest.raises(SystemExit) as raised_exit:
        cli.main()
    captured = capsys.readouterr()
    assert raised_exit.value.code == 1
    assert captured.err == f"error: E_AGENT_CMD_FAILED: claude plugin install exited 1: {shown}\n"
    assert unsafe_characters(captured.err.removesuffix("\n")) == []
    assert captured.out == ""


# --- skillstore/hashroles.py ----------------------------------------------------------------


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_symlink_named_with_a_terminal_escape_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    skill = helpers.build_good(tmp_path / "work", "good")
    os.symlink("SKILL.md", skill / raw)
    error = raised(lambda: strict_manifest(skill))
    assert error.code == "E_SYMLINK_IN_SKILL"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_special_file_named_with_a_terminal_escape_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    skill = helpers.build_good(tmp_path / "work", "good")
    os.mkfifo(skill / raw)
    error = raised(lambda: strict_manifest(skill))
    assert error.code == "E_SKILL_INVALID"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_skill_folder_named_with_a_terminal_escape_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    work = tmp_path / "work"
    work.mkdir()
    missing, plain_file, link = work / f"m{raw}", work / f"f{raw}", work / f"l{raw}"
    plain_file.write_text("not a folder\n")
    os.symlink(str(work), link)
    for path, code in (
        (missing, "E_SKILL_INVALID"),
        (plain_file, "E_SKILL_INVALID"),
        (link, "E_SYMLINK_IN_SKILL"),
    ):
        error = manifest_refusal(path)
        assert error.code == code
        assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_an_unreadable_member_named_with_a_terminal_escape_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    skip_unless_modes_are_enforced(tmp_path / "probe")
    skill = helpers.build_good(tmp_path / "work", "good", {raw: "data\n"})
    (skill / raw).chmod(LOCKED_MODE)
    try:
        error = raised(lambda: strict_manifest(skill))
    finally:
        (skill / raw).chmod(READABLE_MODE)
    assert_clean_showing(error, shown)


# --- skillstore/validate.py -----------------------------------------------------------------


def write_skill(work: Path, folder: str, files: Mapping[str, str]) -> Path:
    return write_tree(work / "src" / folder, files)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_skill_folder_without_skill_md_is_refused_with_its_name_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    skill = write_skill(tmp_path / "work", raw, {"notes.txt": "n\n"})
    error = raised(lambda: validate_skill(skill))
    assert error.code == "E_SKILL_INVALID"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_folder_name_inside_a_spec_error_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    skill = write_skill(tmp_path / "work", raw, {"SKILL.md": helpers.skill_md("good")})
    error = raised(lambda: validate_skill(skill))
    assert error.code == "E_SKILL_INVALID"
    assert_clean_showing(error, shown)
    assert error.details["reason"] == "spec"


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_frontmatter_text_inside_a_spec_error_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    quoted = json.dumps(f"Bad{raw}")  # a YAML double-quoted scalar: the escapes decode to raw
    text = f"---\nname: {quoted}\ndescription: d\n---\nbody\n"
    skill = write_skill(tmp_path / "work", "badfm", {"SKILL.md": text})
    error = raised(lambda: validate_skill(skill))
    assert error.code == "E_SKILL_INVALID"
    assert_clean_showing(error, f"Bad{shown}")


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_an_mcp_surface_in_a_hostile_folder_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    files = {"SKILL.md": helpers.skill_md("plug"), f"{raw}/.mcp.json": "{}"}
    skill = write_skill(tmp_path / "work", "plug", files)
    error = raised(lambda: validate_skill(skill))
    assert error.code == "E_MCP_IN_PLUGIN"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_hard_linked_file_with_a_hostile_name_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    work = tmp_path / "work"
    skill = helpers.build_good(work, "good", {raw: "data\n"})
    os.link(skill / raw, work / "elsewhere.txt")
    error = raised(lambda: validate_skill(skill))
    assert error.code == "E_SKILL_INVALID"
    assert_clean_showing(error, shown)


# --- skillstore/stage.py --------------------------------------------------------------------


def layout_refusal(stage: Path) -> InstallError:
    return raised(lambda: verify_stage_layout(stage))


def copy_refusal(
    skill: Path, dest: Path, before_open: Callable[[str], None] | None = None
) -> InstallError:
    return raised(lambda: copy_skill(skill, dest, before_open=before_open))


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_link_met_while_copying_is_shown_escaped(raw: str, shown: str, tmp_path: Path) -> None:
    skill = helpers.build_good(tmp_path / "work", "good")
    os.symlink("SKILL.md", skill / raw)
    error = copy_refusal(skill, tmp_path / "out")
    assert error.code == "E_SYMLINK_IN_SKILL"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_file_swapped_for_a_link_while_copying_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    skill = helpers.build_good(tmp_path / "work", "good", {raw: "data\n"})

    def swap(seen: str) -> None:
        if seen == raw:
            (skill / raw).unlink()
            os.symlink("SKILL.md", skill / raw)

    error = copy_refusal(skill, tmp_path / "out", swap)
    assert error.code == "E_SYMLINK_IN_SKILL"
    assert error.details["reason"] == "swapped_for_link"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_special_file_met_while_copying_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    skill = helpers.build_good(tmp_path / "work", "good")
    os.mkfifo(skill / raw)
    error = copy_refusal(skill, tmp_path / "out")
    assert error.code == "E_SKILL_INVALID"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_an_unreadable_file_met_while_copying_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    skip_unless_modes_are_enforced(tmp_path / "probe")
    skill = helpers.build_good(tmp_path / "work", "good", {raw: "data\n"})
    (skill / raw).chmod(LOCKED_MODE)
    try:
        error = copy_refusal(skill, tmp_path / "out")
    finally:
        (skill / raw).chmod(READABLE_MODE)
    assert error.details["reason"] == "unreadable_member"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_hard_link_met_while_copying_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    work = tmp_path / "work"
    skill = helpers.build_good(work, "good", {raw: "data\n"})
    os.link(skill / raw, work / "elsewhere.txt")
    error = copy_refusal(skill, tmp_path / "out")
    assert error.details["reason"] == "hardlink"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_file_over_the_size_cap_is_shown_escaped(raw: str, shown: str, tmp_path: Path) -> None:
    skill = helpers.build_good(tmp_path / "work", "good")
    helpers.sparse_file(skill / raw, helpers.MAX_FILE + 1)
    error = copy_refusal(skill, tmp_path / "out")
    assert error.code == "E_SKILL_TOO_LARGE"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_file_that_changed_while_it_was_copied_is_shown_escaped(raw: str, shown: str) -> None:
    # The change between the stat and the last read cannot be forced from outside the copy.
    error = _changed_error(raw)
    assert error.details["reason"] == "changed_during_copy"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_stage_entry_with_a_bad_mode_or_kind_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    badly_moded, odd = tmp_path / "moded", tmp_path / "odd"
    for stage in (badly_moded, odd):
        stage.mkdir()
        stage.chmod(0o755)
    (badly_moded / raw).write_text("data\n")
    (badly_moded / raw).chmod(0o600)
    os.mkfifo(odd / raw)
    for stage, reason in ((badly_moded, "bad_mode"), (odd, "not_regular_or_directory")):
        error = layout_refusal(stage)
        assert error.details["reason"] == reason
        assert_clean_showing(error, shown)
        assert stat.S_ISDIR(os.lstat(stage).st_mode)


# --- fsjail.py ------------------------------------------------------------------------------


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_folder_the_jail_may_not_create_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    jail = new_jail(make_scope(tmp_path))
    error = raised(lambda: jail.mkdirs(f"{raw}/inner"))
    assert error.code == "E_PATH_ESCAPE"
    assert error.details["reason"] == "not_allowed_dir"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_link_the_jail_will_not_follow_is_shown_escaped(
    raw: str, shown: str, tmp_path: Path
) -> None:
    scope = make_scope(tmp_path)
    os.symlink(str(tmp_path), scope / raw)
    error = raised(lambda: new_jail(scope).mkdirs(f"{raw}/inner"))
    assert error.code == "E_PATH_ESCAPE"
    assert error.details["reason"] == "symlink"
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_path_that_leaves_the_scope_root_is_refused_without_a_control_character(
    raw: str, shown: str, tmp_path: Path
) -> None:
    jail = new_jail(make_scope(tmp_path))
    error = raised(lambda: jail.path(f"../{raw}"))
    assert error.code == "E_PATH_ESCAPE"
    assert_clean_showing(error, shown)


# --- runner.py ------------------------------------------------------------------------------


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_failed_agent_command_shows_its_stderr_escaped(raw: str, shown: str) -> None:
    stderr = f"fatal: {raw}\nfatal: installed ok\n"
    error = agent_command_failed("claude-code", "plugin install", 1, stderr)
    assert error.code == "E_AGENT_CMD_FAILED"
    assert_clean_showing(error, shown)
    assert shown in str(error.details["stderr_tail"])
    assert "\n" not in str(error)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_require_success_shows_a_hostile_stderr_escaped(raw: str, shown: str) -> None:
    result = RunResult(returncode=2, stderr=f"{raw}\n")
    error = raised(lambda: require_success("claude-code", result, what="plugin list"))
    assert error.details["returncode"] == 2
    assert_clean_showing(error, shown)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_program_name_with_a_terminal_escape_is_shown_escaped(
    raw: str, shown: str, world: TempWorld
) -> None:
    runner = Runner(env=world.env, cwd=world.home)
    error = raised(lambda: runner.run([raw, "--version"]))
    assert error.code == "E_AGENT_CMD_FAILED"
    assert_clean_showing(error, shown)


# --- adapters/claude.py ---------------------------------------------------------------------


def claude_adapter(
    world: TempWorld, script: tuple[tuple[tuple[str, ...], RunResult], ...]
) -> ClaudeAdapter:
    def current(name: str) -> Path:
        return world.yakiire_home / "marketplaces" / name / "current"

    return ClaudeAdapter(FakeRunner(script), marketplace_current=current)


def install_notes(
    adapter: ClaudeAdapter, world: TempWorld
) -> tuple[bool, str | None, tuple[str, ...]]:
    project = world.root / "repo"
    project.mkdir(exist_ok=True)
    (op,) = adapter.plan_item(
        catalog_plugin(), ScopeRef("user", world.home), Roots(world.home, project), PlanOptions()
    )
    result = adapter.apply(op)
    return result.ok, result.error_code, result.notes


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_a_failing_plugin_install_gives_notes_without_a_control_character(
    raw: str, shown: str, world: TempWorld
) -> None:
    failing = RunResult(returncode=1, stderr=f"error: {raw}\nerror: installed ok\n")
    script = (
        (("claude", "plugin", "marketplace"), RunResult()),
        (("claude", "plugin", "install"), failing),
    )
    ok, code, notes = install_notes(claude_adapter(world, script), world)
    assert (ok, code) == (False, "E_AGENT_CMD_FAILED")
    assert [unsafe_characters(note) for note in notes if unsafe_characters(note)] == []
    assert any(shown in note for note in notes)


@pytest.mark.parametrize(("raw", "shown"), RAW_AND_SHOWN, ids=HOSTILE_IDS)
def test_an_install_path_from_the_plugin_list_is_shown_escaped_in_the_notes(
    raw: str, shown: str, world: TempWorld
) -> None:
    listed = json.dumps(
        [{"id": "data-analyst@acme", "scope": "user", "installPath": f"/plugins/{raw}/1.2.0"}]
    )
    script = (
        (("claude", "plugin", "marketplace"), RunResult()),
        (("claude", "plugin", "install"), RunResult()),
        (LIST_ARGV, RunResult(stdout=listed)),
    )
    ok, _code, notes = install_notes(claude_adapter(world, script), world)
    assert ok
    assert notes == (f"installPath:/plugins/{shown}/1.2.0",)

"""S12 D-8 stage 1: the one fixed builder of the SkillSpector command line, and the enable gate.

`build_argv` is the only place that spells the argument list of the optional outside scanner: a
tuple of exactly nine strings whose first is the bare program name (`core.proc` finds it on the
absolute folders of PATH) and whose two paths are placed as single elements. A path must be
absolute, so no value can start with a dash and be read as an option, and a hostile file name
(spaces, a newline, `$(...)`, a semicolon, a star, any length) stays ONE element of the list and
reaches no shell. There is no `--` marker. `is_enabled` is true only when the home settings turn
both `scanner.skillspector.enabled` and `scanner.skillspector.osv_ack` on. The module starts no
process: `run_skillspector` comes later and goes through `core.proc.run`. The code under test is
imported inside the test bodies, so that each test fails on its own while the module is absent.
"""

import ast
import itertools
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from yakiire.core.settings import Settings

MODULE = Path(__file__).resolve().parents[2] / "src" / "yakiire" / "supplychain" / "skillspector.py"
TARGET = "/t/skill"
OUTPUT = "/t/o.json"
PINNED = (
    "skillspector",
    "scan",
    "/t/skill",
    "--no-llm",
    "--format",
    "json",
    "--fail-on-incomplete",
    "--output",
    "/t/o.json",
)
HOSTILE_NAMES = (
    "/t/-rf",
    "/t/--output=/etc/x",
    "/t/a b",
    "/t/a\nb",
    "/t/a\rb",
    "/t/a\tb",
    "/t/$(touch x)",
    "/t/`touch x`",
    "/t/a;b",
    "/t/a|b",
    "/t/a&b",
    "/t/*",
    "/t/?",
    "/t/'quote\"",
    "/t/\u00e9\u4e2d\U0001f600",
    "/t/\u202eevil",
    "/t/" + "x" * 4000,
    "/--",
    "/-",
    "//double",
    "/t/../up",
)
NOT_ABSOLUTE = (
    "-rf",
    "--no-llm",
    "-",
    "--",
    "rel",
    "rel/x",
    "./x",
    "../x",
    "~/x",
    " /t/x",
    "$HOME/x",
    "-/t/x",
    "--output=/t/x",
)
POSITIONS = ("target", "output")


def _label(name: str) -> str:
    return name[:24].encode("unicode_escape").decode()


def _build(position: str, value: str) -> tuple[str, ...]:
    from yakiire.supplychain.skillspector import build_argv

    if position == "target":
        return build_argv(value, OUTPUT)
    return build_argv(TARGET, value)


def _settings(enabled: bool, osv_ack: bool) -> "Settings":
    from yakiire.core.settings import settings_from_mapping

    return settings_from_mapping(
        {"scanner": {"skillspector": {"enabled": enabled, "osv_ack": osv_ack}}}
    )


def _refusal(position: str, value: str) -> str:
    from yakiire.supplychain.skillspector import SkillSpectorArgError

    with pytest.raises(SkillSpectorArgError) as caught:
        _build(position, value)
    return caught.value.reason


# --- the pinned argument list -------------------------------------------------------------------


def test_the_argument_list_is_exactly_the_pinned_tuple() -> None:
    from yakiire.supplychain.skillspector import build_argv

    argv = build_argv(TARGET, OUTPUT)
    assert isinstance(argv, tuple)
    assert argv == PINNED
    assert all(type(each) is str for each in argv)


def test_the_program_is_the_bare_name_and_not_a_path() -> None:
    from yakiire.supplychain.skillspector import build_argv

    assert build_argv(TARGET, OUTPUT)[0] == "skillspector"
    assert build_argv("/usr/bin/skillspector", OUTPUT)[0] == "skillspector"


def test_the_flags_are_fixed_and_the_paths_do_not_move_them() -> None:
    from yakiire.supplychain.skillspector import build_argv

    for target, output in itertools.product(("/a", "/b/c d"), ("/o.json", "/p/q.json")):
        argv = build_argv(target, output)
        assert argv[:2] == ("skillspector", "scan")
        assert argv[3:8] == ("--no-llm", "--format", "json", "--fail-on-incomplete", "--output")
        assert (argv[2], argv[8]) == (target, output)
        assert len(argv) == len(PINNED)


def test_no_option_end_marker_is_in_the_list() -> None:
    from yakiire.supplychain.skillspector import build_argv

    assert "--" not in build_argv(TARGET, OUTPUT)
    for name in ("/--", "/t/--"):
        assert "--" not in build_argv(name, OUTPUT)
        assert "--" not in build_argv(TARGET, name)


def test_the_same_inputs_give_the_same_list() -> None:
    from yakiire.supplychain.skillspector import build_argv

    assert build_argv(TARGET, OUTPUT) == build_argv(TARGET, OUTPUT)
    assert build_argv(TARGET, OUTPUT) != build_argv("/t/other", OUTPUT)
    assert build_argv(TARGET, OUTPUT) != build_argv(TARGET, "/t/other.json")


# --- hostile names stay one element -------------------------------------------------------------


@pytest.mark.parametrize("name", HOSTILE_NAMES, ids=_label)
def test_a_hostile_absolute_target_is_one_element_and_nothing_else_moves(name: str) -> None:
    argv = _build("target", name)
    assert argv == (
        "skillspector",
        "scan",
        name,
        "--no-llm",
        "--format",
        "json",
        "--fail-on-incomplete",
        "--output",
        OUTPUT,
    )
    assert argv.count(name) == 1
    assert "--" not in argv


@pytest.mark.parametrize("name", HOSTILE_NAMES, ids=_label)
def test_a_hostile_absolute_output_is_one_element_and_nothing_else_moves(name: str) -> None:
    argv = _build("output", name)
    assert argv == (
        "skillspector",
        "scan",
        TARGET,
        "--no-llm",
        "--format",
        "json",
        "--fail-on-incomplete",
        "--output",
        name,
    )
    assert argv.count(name) == 1
    assert "--" not in argv


def test_a_name_is_neither_split_nor_trimmed_nor_expanded() -> None:
    from yakiire.supplychain.skillspector import build_argv

    name = "/t/ a  b \n"
    argv = build_argv(name, OUTPUT)
    assert argv[2] == name
    assert len(argv) == len(PINNED)


# --- refusals -----------------------------------------------------------------------------------


@pytest.mark.parametrize("position", POSITIONS)
@pytest.mark.parametrize("value", NOT_ABSOLUTE)
def test_a_relative_or_dash_leading_value_is_not_absolute(position: str, value: str) -> None:
    assert _refusal(position, value) == "skillspector_arg_not_absolute"


@pytest.mark.parametrize("position", POSITIONS)
def test_an_empty_value_is_arg_empty(position: str) -> None:
    assert _refusal(position, "") == "skillspector_arg_empty"


@pytest.mark.parametrize("position", POSITIONS)
@pytest.mark.parametrize("value", ["/t/a\0b", "/t/\0", "/\0", "\0", "\0rel", "-\0"])
def test_a_nul_byte_is_arg_nul_whatever_else_is_wrong(position: str, value: str) -> None:
    assert _refusal(position, value) == "skillspector_arg_nul"


def test_the_first_bad_value_is_the_one_named_and_the_error_is_a_usage_error() -> None:
    from yakiire.core.errors import YakiireError
    from yakiire.security.errors import SecurityError
    from yakiire.supplychain.errors import SupplychainError
    from yakiire.supplychain.skillspector import SkillSpectorArgError, build_argv

    with pytest.raises(SkillSpectorArgError) as caught:
        build_argv("rel", "")
    assert caught.value.reason == "skillspector_arg_not_absolute"
    assert isinstance(caught.value, SupplychainError)
    assert isinstance(caught.value, SecurityError)
    assert isinstance(caught.value, YakiireError)
    assert caught.value.exit_code == 2


def test_the_message_names_the_reason_and_never_holds_the_value() -> None:
    from yakiire.supplychain.skillspector import SkillSpectorArgError, build_argv

    hostile = "--opaque-9f3b7c21d4"
    with pytest.raises(SkillSpectorArgError) as relative:
        build_argv(hostile, OUTPUT)
    with pytest.raises(SkillSpectorArgError) as nul:
        build_argv(TARGET, "/t/" + hostile + "\0")
    for caught in (relative, nul):
        text = str(caught.value)
        assert caught.value.reason in text
        assert "9f3b7c21d4" not in text
        assert text.isprintable()


def test_every_reason_is_distinct_and_spelled_as_the_contract_says() -> None:
    reasons = {_refusal("target", "rel"), _refusal("target", ""), _refusal("target", "/a\0")}
    assert reasons == {
        "skillspector_arg_not_absolute",
        "skillspector_arg_empty",
        "skillspector_arg_nul",
    }


# --- the enable gate ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("enabled", "osv_ack", "expected"),
    [(False, False, False), (True, False, False), (False, True, False), (True, True, True)],
)
def test_it_is_enabled_only_when_enabled_and_osv_ack_are_both_true(
    enabled: bool, osv_ack: bool, expected: bool
) -> None:
    from yakiire.supplychain.skillspector import is_enabled

    assert is_enabled(_settings(enabled, osv_ack)) is expected


def test_the_default_settings_leave_it_disabled() -> None:
    from yakiire.core.settings import Settings, settings_from_mapping
    from yakiire.supplychain.skillspector import is_enabled

    assert is_enabled(Settings()) is False
    assert is_enabled(settings_from_mapping({})) is False
    assert is_enabled(settings_from_mapping({"scanner": {}})) is False
    only_enabled = settings_from_mapping({"scanner": {"skillspector": {"enabled": True}}})
    only_ack = settings_from_mapping({"scanner": {"skillspector": {"osv_ack": True}}})
    assert is_enabled(only_enabled) is False
    assert is_enabled(only_ack) is False


def test_other_scanner_switches_do_not_enable_it() -> None:
    from yakiire.core.settings import settings_from_mapping
    from yakiire.supplychain.skillspector import is_enabled

    settings = settings_from_mapping({"scanner": {"approve_without_tty": True}})
    assert is_enabled(settings) is False


# --- the module starts nothing ------------------------------------------------------------------

PROCESS_STARTERS = ("system", "popen", "startfile", "fork", "forkpty")
STARTER_PREFIXES = ("exec", "spawn", "posix_spawn")
FORBIDDEN_MODULES = frozenset({"subprocess", "pty", "multiprocessing", "ctypes", "webbrowser"})


def _tree() -> ast.Module:
    return ast.parse(MODULE.read_text(encoding="utf-8"), filename=str(MODULE))


def test_the_module_imports_no_subprocess_or_similar_module() -> None:
    found: set[str] = set()
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            found.add(node.module.split(".")[0])
    assert found & FORBIDDEN_MODULES == set()


def test_the_module_calls_no_process_starter_of_os_and_no_eval_or_exec() -> None:
    names: set[str] = set()
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.Name):
            names.add(node.id)
    starters = {
        name
        for name in names
        if name in PROCESS_STARTERS or name.startswith(STARTER_PREFIXES) or name in {"eval", "exec"}
    }
    assert starters == set()

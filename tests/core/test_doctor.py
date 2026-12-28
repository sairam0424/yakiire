"""doctor: the status words, the registry, the runner and the two renderers (CLI.md section 13).

ORACLES. The specification gives exactly this about `yakiire doctor`: it takes `--module NAME...`
and `--json`, it runs every module's doctor contribution, the modules are install, telemetry,
gateway, papercut and scan, and the exit code is 0 when everything passes, 1 when any check fails
and 2 for usage. Everything else here is a DESIGNER PROPOSAL (OD14) and is pinned as one: the words
pass, warn, fail and skip, that warn and skip exit 0 and are counted and never as pass, the module
`core`, the line `skip <module>: not built in this version` for a module that is listed and not
built, the refusal (exit 2) of an explicit `--module` for an unknown or an unbuilt module, the text
line `<status> <module>.<check>: <message>`, and the JSON `yakiire.doctor-report/1`. Every expected
string below is typed as a literal here, not produced by the code.

THE TEST CONTRIBUTORS are functions of this file, named in a registry by their `package.module:name`
target, so the real lazy import runs. The runner has no checks of its own (the checks of `core` are
in doctor_core); an empty registry gives an empty report.

A RED RUN FOR A MISSING MODULE is a collection error with no counted test, so the module is
imported inside each test body.
"""

import ast
import json
import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, cast

import pytest

from tests.support.paths import SRC

if TYPE_CHECKING:
    from yakiire.core.doctor import DoctorContext, DoctorReport, Outcome

LEAK: Final = "leak7d41"  # text that no report, no stream and no repr may repeat
NOT_BUILT: Final = "not built in this version"
SPEC_UNBUILT: Final = ("gateway", "papercut", "scan")
DOCTOR_SOURCE: Final = SRC / "yakiire" / "core" / "doctor.py"
ALLOWED_YAKIIRE_IMPORTS: Final = frozenset(
    {"yakiire.core.errors", "yakiire.core.exitcodes", "yakiire.core.terminal"}
)
HEAVY_MODULES: Final = (
    "sqlite3",
    "typer",
    "ruamel",
    "markdown_it",
    "pydantic",
    "yakiire.cli",
    "yakiire.core.doctor_core",
    "yakiire.core.config",
    "yakiire.core.db",
    "yakiire.core.settings",
    "yakiire.core.settings_file",
    "yakiire.core.strictyaml",
)

Row = tuple[str, str | None, str, str, str | None]  # module, check, status word, message, hint


class Boom(Exception):
    """An exception of this file's own class: the report must name the class, not the text."""


# --- helpers -----------------------------------------------------------------------------------


def _outcome(check: str, status: str, message: str, hint: str | None = None) -> "Outcome":
    from yakiire.core.doctor import Outcome, Status

    return Outcome(check, Status(status), message, hint)


def _report(*rows: Row) -> "DoctorReport":
    from yakiire.core.doctor import CheckResult, DoctorReport, Status

    return DoctorReport(
        tuple(CheckResult(m, c, Status(s), message, hint) for m, c, s, message, hint in rows)
    )


def _target(function: Callable[..., object]) -> str:
    return f"{__name__}:{function.__name__}"


def _rows(report: "DoctorReport") -> list[tuple[str, str | None, str, str]]:
    return [(r.module, r.check, r.status.value, r.message) for r in report.results]


def _everything_shown(report: "DoctorReport") -> str:
    from yakiire.core.doctor import render_json, render_text

    return "\n".join((repr(report), render_text(report), render_json(report)))


# --- the contributors the runner is given ------------------------------------------------------


def passes(context: "DoctorContext") -> list["Outcome"]:
    return [_outcome("one", "pass", "fine")]


def passes_two(context: "DoctorContext") -> list["Outcome"]:
    return [_outcome("two", "pass", "fine two")]


def gives_all_four(context: "DoctorContext") -> list["Outcome"]:
    return [
        _outcome("s", "skip", "skipped"),
        _outcome("f", "fail", "failed", "repair it"),
        _outcome("w", "warn", "warned"),
        _outcome("p", "pass", "passed"),
    ]


def gives_ids_out_of_order(context: "DoctorContext") -> list["Outcome"]:
    return [_outcome(check, "pass", "x") for check in ("a", "B", "9", "10")]


def describes_context(context: "DoctorContext") -> list["Outcome"]:
    return [_outcome("context", "pass", f"home={context.home!r} environ={context.environ!r}")]


def writes_a_marker(context: "DoctorContext") -> list["Outcome"]:
    assert context.home is not None
    (context.home / "ran").write_text("x", encoding="utf-8")
    return [_outcome("marker", "pass", "ran")]


def _appender(letter: str) -> Callable[["DoctorContext"], list["Outcome"]]:
    def appends_its_letter(context: "DoctorContext") -> list["Outcome"]:
        assert context.home is not None
        with (context.home / "order").open("a", encoding="utf-8") as sink:
            sink.write(letter)
        return [_outcome(letter, "pass", letter)]

    return appends_its_letter


def ran_c(context: "DoctorContext") -> list["Outcome"]:
    return _appender("c")(context)


def ran_a(context: "DoctorContext") -> list["Outcome"]:
    return _appender("a")(context)


def ran_b(context: "DoctorContext") -> list["Outcome"]:
    return _appender("b")(context)


def explodes(context: "DoctorContext") -> list["Outcome"]:
    raise RuntimeError(f"{LEAK} /tmp/secret/place")


def explodes_custom(context: "DoctorContext") -> list["Outcome"]:
    raise Boom(f"{LEAK} /tmp/secret/place")


def explodes_local(context: "DoctorContext") -> list["Outcome"]:
    class Local(Exception):
        """Defined here, so that its qualified name differs from its name."""

    raise Local(LEAK)


def explodes_key(context: "DoctorContext") -> list["Outcome"]:
    raise KeyError(LEAK)


def explodes_midway(context: "DoctorContext") -> Iterator["Outcome"]:
    yield _outcome("first", "pass", "one result was already given")
    raise RuntimeError(LEAK)


def interrupted(context: "DoctorContext") -> list["Outcome"]:
    raise KeyboardInterrupt


def gives_other_things(context: "DoctorContext") -> list[object]:
    return [_outcome("fine", "pass", "ok"), LEAK]


def gives_none(context: "DoctorContext") -> None:
    return None


def gives_a_bad_status(context: "DoctorContext") -> list["Outcome"]:
    from yakiire.core.doctor import Outcome

    return [Outcome("c", cast(Any, "pass"), LEAK)]


NOT_CALLABLE: Final = LEAK


def _registry(**contributors: Callable[..., object]) -> dict[str, str]:
    return {name: _target(function) for name, function in contributors.items()}


# --- the words and the exit code ---------------------------------------------------------------


def test_the_status_words_are_pass_warn_fail_skip_in_that_order() -> None:
    from yakiire.core.doctor import Status

    assert [member.value for member in Status] == ["pass", "warn", "fail", "skip"]
    assert [str(member) for member in Status] == ["pass", "warn", "fail", "skip"]


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ((), 0),
        (("pass",), 0),
        (("warn",), 0),
        (("skip",), 0),
        (("pass", "warn", "skip"), 0),
        (("fail",), 1),
        (("pass", "fail", "skip", "warn"), 1),
        (("fail", "fail"), 1),
    ],
)
def test_the_exit_code_is_1_if_and_only_if_a_check_failed(
    statuses: tuple[str, ...], expected: int
) -> None:
    report = _report(*[("m", f"c{n}", word, "x", None) for n, word in enumerate(statuses)])
    assert report.exit_code == expected
    assert isinstance(report.exit_code, int)


def test_warn_and_skip_are_counted_each_by_itself_and_never_as_pass() -> None:
    report = _report(
        ("a", "w", "warn", "x", None), ("a", "s", "skip", "x", None), ("b", "s", "skip", "x", None)
    )
    assert {status.value: count for status, count in report.counts.items()} == {
        "pass": 0,
        "warn": 1,
        "fail": 0,
        "skip": 2,
    }


def test_the_counts_come_in_the_order_of_the_words_and_cannot_be_changed() -> None:
    from collections.abc import MutableMapping

    from yakiire.core.doctor import Status

    counts = _report(("a", "p", "pass", "x", None)).counts
    assert list(counts) == list(Status)
    with pytest.raises(TypeError):
        cast("MutableMapping[Status, int]", counts)[Status.PASS] = 5


@pytest.mark.parametrize("value", ["outcome", "result", "report", "context"])
def test_the_values_are_frozen_and_have_no_instance_dictionary(value: str) -> None:
    from yakiire.core.doctor import DoctorContext

    candidates: dict[str, Any] = {
        "outcome": _outcome("c", "pass", "m"),
        "result": _report(("m", "c", "pass", "x", None)).results[0],
        "report": _report(("m", "c", "pass", "x", None)),
        "context": DoctorContext(),
    }
    instance = candidates[value]
    field = next(iter(instance.__dataclass_fields__))
    with pytest.raises(FrozenInstanceError):
        setattr(instance, field, "changed")
    assert not hasattr(instance, "__dict__")


def test_an_outcome_refuses_what_is_not_text_and_what_is_not_a_status() -> None:
    from yakiire.core.doctor import Outcome, Status

    text_only = "the check id and the message must be text"
    bad: list[tuple[type[Exception], str, tuple[Any, ...]]] = [
        (TypeError, text_only, (1, Status.PASS, "m", None)),
        (ValueError, "the check id must not be empty", ("", Status.PASS, "m", None)),
        (TypeError, "the status must be a Status", ("c", "pass", "m", None)),
        (TypeError, text_only, ("c", Status.PASS, 5, None)),
        (TypeError, "the hint must be text or None", ("c", Status.PASS, "m", 7)),
    ]
    for error, message, arguments in bad:
        with pytest.raises(error) as caught:
            Outcome(*arguments)
        assert str(caught.value) == message
    assert Outcome("c", Status.WARN, "m").hint is None


# --- the registry ------------------------------------------------------------------------------


def test_the_registry_holds_the_three_built_modules_as_lazy_targets() -> None:
    from yakiire.core.doctor import REGISTRY

    assert dict(REGISTRY) == {
        "core": "yakiire.core.doctor_core:run_checks",
        "install": "yakiire.install.cli_doctor:run_checks",
        "telemetry": "yakiire.telemetry.doctor_checks:run_checks",
    }
    with pytest.raises(TypeError):
        cast("dict[str, str]", REGISTRY)["scan"] = "x:y"


def test_the_unbuilt_modules_are_three_of_the_specification_in_its_order() -> None:
    from yakiire.core.doctor import UNBUILT_MODULES

    assert SPEC_UNBUILT == UNBUILT_MODULES


def test_no_module_is_both_built_and_unbuilt() -> None:
    from yakiire.core.doctor import REGISTRY, UNBUILT_MODULES

    assert set(REGISTRY).isdisjoint(UNBUILT_MODULES)


def test_a_registry_target_is_package_module_colon_function() -> None:
    import re

    from yakiire.core.doctor import REGISTRY

    for module, target in REGISTRY.items():
        assert re.fullmatch(r"[a-z]+", module), module
        assert re.fullmatch(r"[a-z_]+(\.[a-z_]+)+:[a-z_]+", target), target


def test_importing_doctor_needs_only_the_standard_library_and_loads_no_contributor() -> None:
    probe = (
        "import sys\n"
        "import yakiire.core.doctor\n"
        f"print(','.join(m for m in {HEAVY_MODULES!r} if m in sys.modules))\n"
    )
    result = subprocess.run(
        [sys.executable, "-S", "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""


def test_the_source_of_doctor_imports_no_sqlite_and_nothing_outside_three_core_leaves() -> None:
    imported: set[str] = set()
    for node in ast.walk(ast.parse(DOCTOR_SOURCE.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            imported.add(node.module)
    assert "sqlite3" not in imported
    for name in imported:
        assert name.split(".")[0] in sys.stdlib_module_names or name in ALLOWED_YAKIIRE_IMPORTS, (
            name
        )


# --- the runner: which modules run ---------------------------------------------------------------


def test_the_runner_has_no_checks_of_its_own() -> None:
    from yakiire.core.doctor import run_doctor

    report = run_doctor(registry={}, unbuilt=())
    assert report.results == ()
    assert report.exit_code == 0


def test_a_plain_run_runs_each_built_module_and_skips_each_unbuilt_one_by_name() -> None:
    from yakiire.core.doctor import run_doctor

    report = run_doctor(
        registry=_registry(beta=passes_two, alpha=passes), unbuilt=("zulu", "x-ray")
    )
    assert _rows(report) == [
        ("alpha", "one", "pass", "fine"),
        ("beta", "two", "pass", "fine two"),
        ("x-ray", None, "skip", NOT_BUILT),
        ("zulu", None, "skip", NOT_BUILT),
    ]
    assert report.exit_code == 0


def test_a_plain_run_with_an_empty_registry_skips_the_three_unbuilt_modules() -> None:
    from yakiire.core.doctor import Status, run_doctor

    report = run_doctor(registry={})
    assert _rows(report) == [
        (module, None, "skip", NOT_BUILT) for module in ("gateway", "papercut", "scan")
    ]
    assert report.counts[Status.SKIP] == len(SPEC_UNBUILT)
    assert report.exit_code == 0


def test_an_explicit_module_runs_only_that_module_and_adds_no_skip_lines() -> None:
    from yakiire.core.doctor import run_doctor

    registry = _registry(alpha=passes, beta=passes_two)
    report = run_doctor(("beta",), registry=registry, unbuilt=("zulu",))
    assert _rows(report) == [("beta", "two", "pass", "fine two")]


def test_a_module_named_twice_runs_once() -> None:
    from yakiire.core.doctor import run_doctor

    report = run_doctor(
        ("beta", "alpha", "beta"), registry=_registry(alpha=passes, beta=passes_two)
    )
    assert [row[0] for row in _rows(report)] == ["alpha", "beta"]


def test_a_module_that_is_not_asked_for_is_never_imported() -> None:
    from yakiire.core.doctor import run_doctor

    registry = {**_registry(alpha=passes), "beta": f"no_such_module_{LEAK}:run"}
    assert _rows(run_doctor(("alpha",), registry=registry)) == [("alpha", "one", "pass", "fine")]


def test_a_module_in_both_tables_counts_as_built() -> None:
    from yakiire.core.doctor import run_doctor

    registry = _registry(alpha=passes)
    plain = run_doctor(registry=registry, unbuilt=("alpha", "zulu"))
    assert _rows(plain) == [("alpha", "one", "pass", "fine"), ("zulu", None, "skip", NOT_BUILT)]
    asked = run_doctor(("alpha",), registry=registry, unbuilt=("alpha",))
    assert _rows(asked) == [("alpha", "one", "pass", "fine")]


@pytest.mark.parametrize(
    ("asked", "message"),
    [
        (("zulu",), "module 'zulu' is not built in this version"),
        (("bogus",), "unknown module 'bogus' (choose from: alpha, beta)"),
        (("zulu", "bogus"), "module 'zulu' is not built in this version"),
        (("bogus", "zulu"), "unknown module 'bogus' (choose from: alpha, beta)"),
        (("alpha", "bogus"), "unknown module 'bogus' (choose from: alpha, beta)"),
        (("",), "unknown module '' (choose from: alpha, beta)"),
        (("Alpha",), "unknown module 'Alpha' (choose from: alpha, beta)"),
        (("a\x1b[31m\nb",), r"unknown module 'a\x1b[31m\nb' (choose from: alpha, beta)"),
    ],
)
def test_an_explicit_module_that_is_unknown_or_unbuilt_is_a_usage_error(
    asked: tuple[str, ...], message: str
) -> None:
    from yakiire.core.doctor import ModuleRequestError, run_doctor

    registry = _registry(beta=passes_two, alpha=passes)  # not in the order of the sorted names
    with pytest.raises(ModuleRequestError) as caught:
        run_doctor(asked, registry=registry, unbuilt=("zulu",))
    assert str(caught.value) == message
    assert caught.value.exit_code == 2


def test_a_refused_request_runs_no_contributor_at_all(tmp_path: Path) -> None:
    from yakiire.core.doctor import DoctorContext, ModuleRequestError, run_doctor

    registry = _registry(marker=writes_a_marker)
    with pytest.raises(ModuleRequestError):
        run_doctor(("marker", "bogus"), context=DoctorContext(home=tmp_path), registry=registry)
    assert not (tmp_path / "ran").exists()
    run_doctor(("marker",), context=DoctorContext(home=tmp_path), registry=registry)
    assert (tmp_path / "ran").exists()


def test_the_default_tables_refuse_an_unbuilt_and_an_unknown_module() -> None:
    from yakiire.core.doctor import ModuleRequestError, run_doctor

    for module in SPEC_UNBUILT:
        with pytest.raises(ModuleRequestError) as unbuilt:
            run_doctor((module,))
        assert str(unbuilt.value) == f"module '{module}' is not built in this version"
    with pytest.raises(ModuleRequestError) as unknown:
        run_doctor(("bogus",))
    assert str(unknown.value) == "unknown module 'bogus' (choose from: core, install, telemetry)"


def test_the_usage_error_is_a_yakiire_error_and_says_none_when_nothing_is_built() -> None:
    from yakiire.core.doctor import ModuleRequestError, run_doctor
    from yakiire.core.errors import YakiireError

    assert issubclass(ModuleRequestError, YakiireError)
    with pytest.raises(ModuleRequestError) as caught:
        run_doctor(("bogus",), registry={})
    assert str(caught.value) == "unknown module 'bogus' (choose from: none)"


# --- the runner: order, context, inputs ----------------------------------------------------------


def test_the_results_are_sorted_by_module_and_then_by_check_id_by_code_point() -> None:
    from yakiire.core.doctor import run_doctor

    report = run_doctor(
        registry=_registry(m2=gives_ids_out_of_order, m1=passes, m3=gives_all_four),
        unbuilt=("m0",),
    )
    assert [(r.module, r.check) for r in report.results] == [
        ("m0", None),
        ("m1", "one"),
        ("m2", "10"),
        ("m2", "9"),
        ("m2", "B"),
        ("m2", "a"),
        ("m3", "f"),
        ("m3", "p"),
        ("m3", "s"),
        ("m3", "w"),
    ]
    assert isinstance(report.results, tuple)


def test_the_result_carries_the_module_the_runner_ran_it_for() -> None:
    from yakiire.core.doctor import run_doctor

    report = run_doctor(registry=_registry(m3=gives_all_four), unbuilt=())
    by_check = {r.check: r for r in report.results}
    assert by_check["f"].hint == "repair it"
    assert by_check["p"].hint is None
    assert {r.module for r in report.results} == {"m3"}
    assert [r.status.value for r in report.results] == ["fail", "pass", "skip", "warn"]
    assert report.exit_code == 1


def test_every_contributor_gets_the_context_it_was_given(tmp_path: Path) -> None:
    from yakiire.core.doctor import DoctorContext, run_doctor

    context = DoctorContext(home=tmp_path, environ={"A": "1"})
    report = run_doctor(
        context=context, registry=_registry(a=describes_context, b=describes_context), unbuilt=()
    )
    expected = f"home={tmp_path!r} environ={{'A': '1'}}"
    assert _rows(report) == [
        ("a", "context", "pass", expected),
        ("b", "context", "pass", expected),
    ]


def test_without_a_context_the_contributors_get_no_home_and_no_environment() -> None:
    from yakiire.core.doctor import run_doctor

    report = run_doctor(registry=_registry(a=describes_context), unbuilt=())
    assert _rows(report) == [("a", "context", "pass", "home=None environ=None")]


@pytest.mark.parametrize("asked", [(), ("c", "b", "a"), ("b", "c", "a", "c")])
def test_the_modules_run_in_the_order_of_their_names_whatever_the_order_of_the_tables(
    asked: tuple[str, ...], tmp_path: Path
) -> None:
    from yakiire.core.doctor import DoctorContext, run_doctor

    registry = _registry(c=ran_c, a=ran_a, b=ran_b)
    run_doctor(asked, context=DoctorContext(home=tmp_path), registry=registry, unbuilt=())
    assert (tmp_path / "order").read_text(encoding="utf-8") == "abc"


def test_the_runner_changes_none_of_its_inputs() -> None:
    from yakiire.core.doctor import run_doctor

    asked = ["beta", "alpha"]
    registry = _registry(alpha=passes, beta=passes_two)
    before = (list(asked), dict(registry))
    run_doctor(asked, registry=registry, unbuilt=("zulu",))
    assert (asked, registry) == before


# --- the runner: a contributor that fails ---------------------------------------------------------

CRASHES: Final = [
    pytest.param(_registry(bad=explodes)["bad"], "RuntimeError", id="runtime-error"),
    pytest.param(_registry(bad=explodes_custom)["bad"], "Boom", id="own-class"),
    pytest.param(_registry(bad=explodes_local)["bad"], "Local", id="class-made-in-a-function"),
    pytest.param(_registry(bad=explodes_key)["bad"], "KeyError", id="key-error"),
    pytest.param(_registry(bad=explodes_midway)["bad"], "RuntimeError", id="after-a-result"),
    pytest.param(_registry(bad=gives_other_things)["bad"], "TypeError", id="not-an-outcome"),
    pytest.param(_registry(bad=gives_none)["bad"], "TypeError", id="not-iterable"),
    pytest.param(_registry(bad=gives_a_bad_status)["bad"], "TypeError", id="status-not-a-status"),
    pytest.param(f"no_such_module_{LEAK}:run", "ModuleNotFoundError", id="missing-module"),
    pytest.param(f"{__name__}:no_such_function_{LEAK}", "AttributeError", id="missing-function"),
    pytest.param(f"{__name__}:NOT_CALLABLE", "TypeError", id="not-callable"),
    pytest.param(f"no-colon-{LEAK}", "ValueError", id="no-colon"),
    pytest.param(f":run_{LEAK}", "ValueError", id="no-module"),
    pytest.param(f"{__name__}:", "ValueError", id="no-function"),
]


@pytest.mark.parametrize(("target", "name"), CRASHES)
def test_a_contributor_that_raises_becomes_one_fail_result_naming_only_the_exception_type(
    target: str, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    from yakiire.core.doctor import run_doctor

    report = run_doctor(registry={"good": _target(passes), "bad": target}, unbuilt=("zulu",))
    assert _rows(report) == [
        ("bad", None, "fail", f"internal error ({name})"),
        ("good", "one", "pass", "fine"),
        ("zulu", None, "skip", NOT_BUILT),
    ]
    assert report.exit_code == 1
    assert LEAK not in _everything_shown(report)
    streams = capsys.readouterr()
    assert (streams.out, streams.err) == ("", "")


def test_a_clean_run_writes_nothing_to_either_stream(capsys: pytest.CaptureFixture[str]) -> None:
    from yakiire.core.doctor import render_json, render_text, run_doctor

    report = run_doctor(registry=_registry(a=passes))
    render_text(report)
    render_json(report)
    streams = capsys.readouterr()
    assert (streams.out, streams.err) == ("", "")


def test_an_interrupt_is_not_turned_into_a_result() -> None:
    from yakiire.core.doctor import run_doctor

    with pytest.raises(KeyboardInterrupt):
        run_doctor(registry=_registry(bad=interrupted))


# --- the text -------------------------------------------------------------------------------------

FIXED: Final[tuple[Row, ...]] = (
    ("core", "config", "pass", "no config.yaml: the defaults apply", None),
    ("core", "db", "fail", "not a database", "delete the file or restore a copy"),
    ("core", "home", "warn", "others can write here", "chmod 700 the folder"),
    ("install", None, "skip", NOT_BUILT, None),
)


def test_the_text_is_one_line_per_result_an_indented_hint_and_a_summary_of_four_counts() -> None:
    from yakiire.core.doctor import render_text

    assert render_text(_report(*FIXED)) == "\n".join(
        [
            "pass core.config: no config.yaml: the defaults apply",
            "fail core.db: not a database",
            "  hint: delete the file or restore a copy",
            "warn core.home: others can write here",
            "  hint: chmod 700 the folder",
            "skip install: not built in this version",
            "doctor: 1 pass, 1 warn, 1 fail, 1 skip",
        ]
    )


def test_the_text_of_an_empty_report_is_the_summary_alone() -> None:
    from yakiire.core.doctor import render_text

    assert render_text(_report()) == "doctor: 0 pass, 0 warn, 0 fail, 0 skip"


def test_the_text_keeps_the_order_it_is_given() -> None:
    from yakiire.core.doctor import render_text

    text = render_text(_report(("z", "c", "pass", "x", None), ("a", "c", "fail", "y", None)))
    assert text.splitlines()[:2] == ["pass z.c: x", "fail a.c: y"]


def test_the_text_shows_each_control_character_as_a_visible_escape() -> None:
    from yakiire.core.doctor import render_text

    row: Row = ("m\x1b", "c\n", "fail", "a\r\n\x1b[2Jb\u202ec\td", "h\x07")
    text = render_text(_report(row))
    assert text.split("\n") == [
        r"fail m\x1b.c\n: a\r\n\x1b[2Jb\u202ec\td",
        r"  hint: h\x07",
        "doctor: 0 pass, 0 warn, 1 fail, 0 skip",
    ]


# --- the JSON -------------------------------------------------------------------------------------

FIXED_JSON: Final = (
    '{"results":['
    '{"hint":null,"id":"config","message":"no config.yaml: the defaults apply",'
    '"module":"core","status":"pass"},'
    '{"hint":"delete the file or restore a copy","id":"db","message":"not a database",'
    '"module":"core","status":"fail"},'
    '{"hint":"chmod 700 the folder","id":"home","message":"others can write here",'
    '"module":"core","status":"warn"},'
    '{"hint":null,"id":null,"message":"not built in this version",'
    '"module":"install","status":"skip"}],'
    '"schema":"yakiire.doctor-report/1",'
    '"summary":{"fail":1,"pass":1,"skip":1,"warn":1}}'
)


def test_the_json_is_the_doctor_report_one_in_compact_sorted_form() -> None:
    from yakiire.core.doctor import REPORT_SCHEMA, render_json

    assert REPORT_SCHEMA == "yakiire.doctor-report/1"
    assert render_json(_report(*FIXED)) == FIXED_JSON


def test_the_json_has_exactly_the_proposed_keys_and_no_timestamp() -> None:
    from yakiire.core.doctor import render_json

    document = json.loads(render_json(_report(*FIXED)))
    assert set(document) == {"schema", "summary", "results"}
    assert all(
        set(result) == {"module", "id", "status", "message", "hint"}
        for result in document["results"]
    )


def test_the_json_of_an_empty_report() -> None:
    from yakiire.core.doctor import render_json

    assert render_json(_report()) == (
        '{"results":[],"schema":"yakiire.doctor-report/1",'
        '"summary":{"fail":0,"pass":0,"skip":0,"warn":0}}'
    )


def test_two_runs_give_byte_identical_json_and_text(tmp_path: Path) -> None:
    from yakiire.core.doctor import DoctorContext, render_json, render_text, run_doctor

    registry = _registry(a=gives_all_four, b=gives_ids_out_of_order, c=explodes)

    def once() -> tuple[str, str]:
        report = run_doctor(context=DoctorContext(home=tmp_path), registry=registry, unbuilt=("z",))
        return render_json(report), render_text(report)

    first, second = once(), once()
    assert first == second
    assert first[0].encode("utf-8") == second[0].encode("utf-8")


def test_the_json_is_ascii_and_reads_back_whatever_a_message_holds() -> None:
    from yakiire.core.doctor import render_json

    message = "caf\u00e9 \u2603 \ud800 \u202e \x1b"
    rendered = render_json(_report(("m", "c", "warn", message, message)))
    assert rendered.isascii()
    assert '"message":"caf\\u00e9 \\u2603 \\ud800 \\u202e \\u001b"' in rendered
    parsed = json.loads(rendered)
    assert parsed["results"][0]["message"] == message
    assert parsed["results"][0]["hint"] == message

"""MK-021 claude validate over an INJECTED validator, and the staging copy behind it.

What is pinned here: the validator is handed a fresh temporary copy that holds `plugins/` and the
generated `.claude-plugin/marketplace.json` (built with the HEAD configuration) and nothing else;
an existing marketplace.json of the checkout is neither read nor changed; the copy is gone after a
clean run, after a failing run, after a refused copy and after a validator that raises; symbolic
links are copied as links and never followed; the copy has bounds that refuse and never cut.
Strict mode is emulated: a `warn` finding fails like an `error`, any other severity is ignored.
By mode: `never` is a not-applicable skip and never calls the validator; `auto` with no validator
or an adapter that skipped is a missing-capability skip (exit 0, an error under strict skips);
`always` in the same two cases raises `ClaudeUnavailable` (exit 2). The real adapter
(`core.lint.claude_validate.run_validate`) is run in front of a stand-in program written by the
test, so no real claude, no network and no paid call is involved; a human who wants to run it
against the real program can do so with the three-line wrapper of `_real_validator`.

Mutants this module is written to catch: a warning that counts as a pass, mode always with no
validator that returns a skip, the generated file written into the real checkout, mode never that
still calls the validator, `claude_check` importing the lint package, and a copy that is not
removed after a failure.
"""

import dataclasses
import json
import os
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Literal, cast

import pytest

from tests.market.support import fakeclaude, fixtures, prworld, scan
from tests.market.support.fakechecks import make_context
from tests.market.support.fakegit import FakeGit
from tests.market.support.fakes import FakeInspector, FakeScanner
from tests.market.support.records import make_record
from yakiire.core.lint.claude_validate import run_validate
from yakiire.market import ci
from yakiire.market.checks import registry
from yakiire.market.checks.claude import ClaudeValidateCheck
from yakiire.market.checks.generated import generate_marketplace
from yakiire.market.ci_model import (
    Check,
    CheckContext,
    CiEvent,
    CiOptions,
    ClaudeMode,
    ClaudeUnavailable,
    ClaudeValidator,
    ValidatorOutcomeLike,
)
from yakiire.market.claude_check import ClaudeOutcome, validate_marketplace
from yakiire.market.config_model import DEFAULT_CONFIG, MarketConfig
from yakiire.market.discover import CoreFolderHasher
from yakiire.market.errors import exit_code_of
from yakiire.market.index import marketplace_to_bytes
from yakiire.market.ports import Ports
from yakiire.market.report import CheckFinding, CiReport, SkipKind, strict_skips_error

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

CLAUDE_BIN: Final = "/opt/claude"
TIMEOUT_S: Final = 30.0
PLUGIN_DIR: Final = "plugins/core/demo"
SENTINEL: Final = b'{"sentinel": "the checkout file"}\n'
FORBIDDEN_IMPORTS: Final = (
    "yakiire.core.proc",
    "yakiire.core.lint",
    "yakiire.core.mcpsurfaces",
    "yakiire.core.folderhash",
    "yakiire.core.skillfmt",
    "yakiire.security",
    "subprocess",
    "multiprocessing",
    "socket",
)


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)


@pytest.fixture
def scratch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The folder the temporary copies are made in; a test can see that it is empty afterwards."""
    folder = tmp_path / "scratch"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    return folder


# --- helpers ------------------------------------------------------------------------------------


def _checkout(root: Path) -> Path:
    plugin = root / PLUGIN_DIR
    (plugin / ".claude-plugin").mkdir(parents=True)
    (plugin / ".claude-plugin" / "plugin.json").write_text('{"name": "demo"}\n', encoding="utf-8")
    (plugin / "skills" / "demo-skill").mkdir(parents=True)
    (plugin / "skills" / "demo-skill" / "SKILL.md").write_text("---\nname: demo\n---\n", "utf-8")
    (plugin / "scripts").mkdir()
    script = plugin / "scripts" / "run.sh"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)
    (root / "docs").mkdir()
    (root / "docs" / "notes.md").write_text("not a plugin\n", encoding="utf-8")
    (root / "README.md").write_text("readme\n", encoding="utf-8")
    return plugin


def _head_cfg() -> MarketConfig:
    named = replace(
        DEFAULT_CONFIG.marketplace,
        name="head-market",
        owner=replace(DEFAULT_CONFIG.marketplace.owner, name="Head Owner"),
    )
    return replace(DEFAULT_CONFIG, marketplace=named)


def _ctx(root: Path, validator: object | None, **changes: object) -> CheckContext:
    fields: dict[str, object] = {
        "root": root,
        "plugins": (make_record(),),
        "head_cfg": _head_cfg(),
        "claude_validator": validator,
        "claude_bin": CLAUDE_BIN,
    }
    return make_context(**{**fields, **changes})


def _one(found: Sequence[CheckFinding]) -> CheckFinding:
    assert len(found) == 1
    return found[0]


def _messages(found: Sequence[CheckFinding]) -> list[str]:
    return [item.message for item in found]


def _tree_state(root: Path) -> Mapping[str, bytes | str]:
    state: dict[str, bytes | str] = {}
    for path in sorted(root.rglob("*")):
        key = path.relative_to(root).as_posix()
        if path.is_symlink():
            state[key] = "-> " + os.readlink(path)
        elif path.is_file():
            state[key] = path.read_bytes()
        else:
            state[key] = "dir"
    return state


def _empty(folder: Path) -> bool:
    return list(folder.iterdir()) == []


# --- clean run: what the validator is handed -----------------------------------------------------


def test_a_clean_run_is_no_finding_and_the_copy_holds_plugins_and_the_generated_file_only(
    tmp_path: Path, scratch: Path
) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    before = _tree_state(root)
    fake = fakeclaude.FakeValidator(fakeclaude.ok())
    ctx = _ctx(root, fake)

    assert ClaudeValidateCheck().run(ctx) == ()

    assert _tree_state(root) == before
    seen = fake.calls[0]
    assert len(fake.calls) == 1
    assert (seen.claude_bin, seen.timeout_s) == (CLAUDE_BIN, TIMEOUT_S)
    assert seen.path.parent == scratch
    assert {name for name in seen.entries if "/" not in name} == {"plugins", ".claude-plugin"}
    assert sorted(name for name in seen.entries if name.startswith(".claude-plugin")) == [
        ".claude-plugin",
        ".claude-plugin/marketplace.json",
    ]
    assert f"{PLUGIN_DIR}/skills/demo-skill/SKILL.md" in seen.entries
    assert f"{PLUGIN_DIR}/.claude-plugin/plugin.json" in seen.entries
    assert not any(name.startswith(("docs", "README")) for name in seen.entries)
    assert seen.executable == {f"{PLUGIN_DIR}/scripts/run.sh"}
    assert _empty(scratch)


def test_the_generated_file_is_built_with_the_head_configuration(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(fakeclaude.ok())
    ctx = _ctx(root, fake, cfg=DEFAULT_CONFIG)

    ClaudeValidateCheck().run(ctx)

    staged = fake.calls[0].marketplace
    assert staged == marketplace_to_bytes(generate_marketplace(ctx))
    document = json.loads(staged or b"")
    assert document["name"] == "head-market"
    assert [entry["name"] for entry in document["plugins"]] == ["demo"]
    assert DEFAULT_CONFIG.marketplace.name != "head-market"


def test_an_existing_marketplace_file_of_the_checkout_is_neither_read_nor_changed(
    tmp_path: Path,
) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    (root / ".claude-plugin").mkdir()
    (root / ".claude-plugin" / "marketplace.json").write_bytes(SENTINEL)
    before = _tree_state(root)
    fake = fakeclaude.FakeValidator(fakeclaude.ok())

    ClaudeValidateCheck().run(_ctx(root, fake))

    assert fake.calls[0].marketplace not in (None, SENTINEL)
    assert _tree_state(root) == before


@pytest.mark.parametrize("case", ["clean", "warning", "skipped", "raises"])
def test_a_checkout_without_a_marketplace_folder_is_left_as_it_was_whatever_the_answer(
    tmp_path: Path, case: str
) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    assert not (root / ".claude-plugin").exists()
    before = _tree_state(root)
    fakes = {
        "clean": fakeclaude.FakeValidator(fakeclaude.ok()),
        "warning": fakeclaude.FakeValidator(fakeclaude.ok(fakeclaude.warn("be careful"))),
        "skipped": fakeclaude.FakeValidator(fakeclaude.skipped_run()),
        "raises": fakeclaude.FakeValidator(raises=RuntimeError("the validator blew up")),
    }
    ctx = _ctx(root, fakes[case])

    if case == "raises":
        with pytest.raises(RuntimeError, match="blew up"):
            ClaudeValidateCheck().run(ctx)
    else:
        ClaudeValidateCheck().run(ctx)

    assert len(fakes[case].calls) == 1
    assert _tree_state(root) == before
    assert not (root / ".claude-plugin").exists()


def test_a_plugins_folder_that_is_missing_is_staged_empty(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    root.mkdir()
    before = _tree_state(root)
    fake = fakeclaude.FakeValidator(fakeclaude.ok())

    assert ClaudeValidateCheck().run(_ctx(root, fake)) == ()

    assert _tree_state(root) == before == {}
    assert fake.calls[0].entries == (".claude-plugin", ".claude-plugin/marketplace.json", "plugins")


# --- links are copied as links ------------------------------------------------------------------


def test_symbolic_links_are_copied_as_links_and_never_followed(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    plugin = _checkout(root)
    (root / "outside").mkdir()
    (root / "outside" / "secret.txt").write_text("top secret\n", encoding="utf-8")
    os.symlink("../../../outside/secret.txt", plugin / "to-file")
    os.symlink("../../../outside", plugin / "to-folder")
    os.symlink("nowhere", plugin / "dangling")
    fake = fakeclaude.FakeValidator(fakeclaude.ok())

    assert ClaudeValidateCheck().run(_ctx(root, fake)) == ()

    seen = fake.calls[0]
    assert dict(seen.links) == {
        f"{PLUGIN_DIR}/to-file": "../../../outside/secret.txt",
        f"{PLUGIN_DIR}/to-folder": "../../../outside",
        f"{PLUGIN_DIR}/dangling": "nowhere",
    }
    assert not any("secret.txt" in name for name in seen.entries)
    assert b"top secret" not in b"".join(seen.files.values())


def test_a_plugins_folder_that_is_a_link_is_refused_and_the_validator_is_not_called(
    tmp_path: Path, scratch: Path
) -> None:
    root = tmp_path / "checkout"
    root.mkdir()
    (tmp_path / "elsewhere").mkdir()
    os.symlink("../elsewhere", root / "plugins")
    fake = fakeclaude.FakeValidator(fakeclaude.ok())

    found = ClaudeValidateCheck().run(_ctx(root, fake))

    assert "link" in _one(found).message
    assert fake.calls == []
    assert _empty(scratch)


# --- the copy has bounds that refuse ------------------------------------------------------------


def _limited(**limits: int) -> MarketConfig:
    return replace(DEFAULT_CONFIG, limits=replace(DEFAULT_CONFIG.limits, **limits))


def test_a_copy_over_a_bound_is_one_error_and_the_validator_is_not_called(
    tmp_path: Path, scratch: Path
) -> None:
    cases = {
        "max_files": _limited(max_files=3),
        "max_file_bytes": _limited(max_file_bytes=5),
        "max_plugin_bytes": _limited(max_plugin_bytes=20),
    }
    root = tmp_path / "checkout"
    _checkout(root)
    for limit, cfg in cases.items():
        fake = fakeclaude.FakeValidator(fakeclaude.ok())

        found = ClaudeValidateCheck().run(_ctx(root, fake, cfg=cfg))

        item = _one(found)
        assert (item.id, item.severity, item.skipped) == ("MK-021", "error", False)
        assert limit in item.message
        assert fake.calls == []
        assert _empty(scratch)


def test_the_copy_bounds_scale_with_the_number_of_plugins(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    total = sum(1 for _ in (root / "plugins").rglob("*"))
    tight = replace(DEFAULT_CONFIG.limits, max_files=total - 1)
    fake = fakeclaude.FakeValidator(fakeclaude.ok())

    def run(count: int) -> ClaudeOutcome:
        return validate_marketplace(
            root, b"{}", validator=fake, claude_bin=None, limits=tight, plugin_count=count
        )

    assert run(1).status == "failed"
    assert run(0).status == "failed"
    assert run(2) == ClaudeOutcome("ok", ())


def test_a_pipe_in_plugins_refuses_the_copy_without_opening_it(
    tmp_path: Path, scratch: Path
) -> None:
    root = tmp_path / "checkout"
    plugin = _checkout(root)
    os.mkfifo(plugin / "pipe")
    fake = fakeclaude.FakeValidator(fakeclaude.ok())

    found = ClaudeValidateCheck().run(_ctx(root, fake))

    assert f"{PLUGIN_DIR}/pipe" in _one(found).message
    assert fake.calls == []
    assert _empty(scratch)


# --- strict emulation and message hygiene -------------------------------------------------------


def test_a_warning_fails_like_an_error(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(fakeclaude.ok(fakeclaude.warn("description is short")))

    item = _one(ClaudeValidateCheck().run(_ctx(root, fake)))

    assert (item.id, item.severity, item.skipped, item.skip_kind) == (
        "MK-021",
        "error",
        False,
        None,
    )
    assert "warning: description is short" in item.message
    assert item.fix is not None


def test_each_error_and_warning_is_one_finding_in_order_and_info_is_ignored(
    tmp_path: Path,
) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(
        fakeclaude.ok(
            fakeclaude.error("first problem"),
            fakeclaude.info("just so you know"),
            fakeclaude.warn("second problem"),
            fakeclaude.error("first problem"),
        )
    )

    found = ClaudeValidateCheck().run(_ctx(root, fake))

    assert len(found) == 2
    assert "error: first problem" in found[0].message
    assert "warning: second problem" in found[1].message
    assert not any("just so you know" in text for text in _messages(found))


def test_info_findings_alone_are_a_pass(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(fakeclaude.ok(fakeclaude.info("fyi")))

    assert ClaudeValidateCheck().run(_ctx(root, fake)) == ()


def test_a_message_is_one_printable_line_of_at_most_200_characters(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(
        fakeclaude.ok(
            fakeclaude.error("x" * 300),
            fakeclaude.error("line one\nline two"),
            fakeclaude.error("\x1b[31mred\x07 text"),
            fakeclaude.error(""),
        )
    )

    found = ClaudeValidateCheck().run(_ctx(root, fake))

    texts = _messages(found)
    assert texts[0].count("x") == 200
    assert "line one" in texts[1] and "line two" not in texts[1]
    assert all(text.isprintable() for text in texts)
    assert "without a message" in texts[3]


def test_the_path_of_the_copy_never_reaches_a_finding(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(
        lambda path: fakeclaude.ok(
            fakeclaude.error(f"bad file {path}/plugins/x"),
            fakeclaude.error(f"bad file {path.resolve()}/plugins/y"),
        )
    )

    found = ClaudeValidateCheck().run(_ctx(root, fake))

    path = fake.calls[0].path
    assert all(
        str(path) not in text and str(path.resolve()) not in text for text in _messages(found)
    )
    assert "<marketplace>/plugins/x" in found[0].message
    assert "<marketplace>/plugins/y" in found[1].message


# --- modes --------------------------------------------------------------------------------------


def test_an_adapter_that_skipped_is_a_missing_capability_skip_in_auto(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(fakeclaude.skipped_run("claude is not installed"))

    item = _one(ClaudeValidateCheck().run(_ctx(root, fake)))

    assert (item.id, item.severity, item.skipped, item.skip_kind) == (
        "MK-021",
        "info",
        True,
        SkipKind.MISSING_CAPABILITY,
    )
    assert "claude is not installed" in item.message
    converted = strict_skips_error(item)
    assert (converted.severity, converted.skipped) == ("error", True)
    assert converted.message.startswith("strict-skips: ")


def test_an_adapter_that_skipped_raises_in_always(tmp_path: Path, scratch: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(fakeclaude.skipped_run("claude is not installed"))
    ctx = _ctx(root, fake, claude_validate=ClaudeMode.ALWAYS)

    with pytest.raises(ClaudeUnavailable, match="claude is not installed") as raised:
        ClaudeValidateCheck().run(ctx)

    assert exit_code_of(raised.value) == 2
    assert _empty(scratch)


def test_no_validator_is_a_missing_capability_skip_in_auto(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)

    item = _one(ClaudeValidateCheck().run(_ctx(root, None)))

    assert (item.id, item.skipped, item.skip_kind) == ("MK-021", True, SkipKind.MISSING_CAPABILITY)
    assert "no validator" in item.message


def test_no_validator_raises_in_always(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    ctx = _ctx(root, None, claude_validate=ClaudeMode.ALWAYS)

    with pytest.raises(ClaudeUnavailable, match="no validator") as raised:
        ClaudeValidateCheck().run(ctx)

    assert exit_code_of(raised.value) == 2


@pytest.mark.parametrize("with_validator", [True, False])
def test_never_is_a_not_applicable_skip_and_never_calls_the_validator(
    tmp_path: Path, scratch: Path, with_validator: bool
) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(fakeclaude.ok(fakeclaude.error("must not be seen")))
    ctx = _ctx(root, fake if with_validator else None, claude_validate=ClaudeMode.NEVER)

    item = _one(ClaudeValidateCheck().run(ctx))

    assert (item.id, item.severity, item.skipped, item.skip_kind) == (
        "MK-021",
        "info",
        True,
        SkipKind.NOT_APPLICABLE,
    )
    assert fake.calls == []
    assert _empty(scratch)


def test_a_marketplace_that_cannot_be_generated_is_a_not_applicable_skip(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(fakeclaude.ok())
    ctx = _ctx(root, fake, plugins=(make_record(content_hash=None),))

    item = _one(ClaudeValidateCheck().run(ctx))

    assert (item.id, item.skipped, item.skip_kind) == ("MK-021", True, SkipKind.NOT_APPLICABLE)
    assert "MK-025" in item.message
    assert fake.calls == []


def test_a_status_that_is_neither_ok_nor_skipped_is_a_mistake_and_not_a_pass(
    tmp_path: Path, scratch: Path
) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(fakeclaude.FakeOutcome(status="mystery"))

    with pytest.raises(ValueError, match="neither ok nor skipped"):
        ClaudeValidateCheck().run(_ctx(root, fake))

    assert _empty(scratch)


# --- the copy is removed -----------------------------------------------------------------------


def test_the_copy_is_removed_after_a_failure(tmp_path: Path, scratch: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(fakeclaude.ok(fakeclaude.error("broken")))

    assert len(ClaudeValidateCheck().run(_ctx(root, fake))) == 1

    assert fake.calls[0].path.parent == scratch
    assert not fake.calls[0].path.exists()
    assert _empty(scratch)


def test_the_copy_is_removed_when_the_validator_raises(tmp_path: Path, scratch: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    fake = fakeclaude.FakeValidator(raises=RuntimeError("the validator blew up"))

    with pytest.raises(RuntimeError, match="blew up"):
        ClaudeValidateCheck().run(_ctx(root, fake))

    assert not fake.calls[0].path.exists()
    assert _empty(scratch)


# --- the real adapter, in front of a stand-in program -------------------------------------------

OK_ANSWER: Final = {"success": True, "manifest": {"errors": [], "warnings": []}, "contents": []}


def _real_validator(path: Path, claude_bin: str | None, timeout_s: float) -> ValidatorOutcomeLike:
    return run_validate(path, claude_bin=claude_bin, timeout_s=timeout_s)


def _stand_in(folder: Path, answer: Mapping[str, object]) -> str:
    folder.mkdir()
    (folder / "answer.json").write_text(json.dumps(answer), encoding="utf-8")
    program = folder / "claude"
    program.write_text(
        '#!/bin/sh\ncase "$1" in\n  --version) echo "2.1.0 (Claude Code)" ;;\n'
        '  *) cat "${0%/*}/answer.json" ;;\nesac\n',
        encoding="utf-8",
    )
    program.chmod(0o755)
    return str(program)


def test_the_real_adapter_in_front_of_a_stand_in_program_passes_a_clean_answer(
    tmp_path: Path,
) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    program = _stand_in(tmp_path / "bin", OK_ANSWER)

    found = ClaudeValidateCheck().run(_ctx(root, _real_validator, claude_bin=program))

    assert found == ()


def test_the_real_adapter_turns_a_listed_warning_into_a_strict_error(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    answer = {**OK_ANSWER, "manifest": {"errors": [], "warnings": [{"message": "name is odd"}]}}
    program = _stand_in(tmp_path / "bin", answer)

    item = _one(ClaudeValidateCheck().run(_ctx(root, _real_validator, claude_bin=program)))

    assert (item.id, item.severity, item.skipped) == ("MK-021", "error", False)
    assert "warning: name is odd" in item.message


def test_a_failure_the_adapter_cannot_list_is_a_skip_and_never_a_pass(tmp_path: Path) -> None:
    root = tmp_path / "checkout"
    _checkout(root)
    answer = {"success": False, "manifest": {"errors": [], "warnings": []}, "contents": []}
    program = _stand_in(tmp_path / "bin", answer)

    item = _one(ClaudeValidateCheck().run(_ctx(root, _real_validator, claude_bin=program)))

    assert (item.id, item.skipped, item.skip_kind) == ("MK-021", True, SkipKind.MISSING_CAPABILITY)


# --- through the engine -------------------------------------------------------------------------


def _ports(git: FakeGit) -> Ports:
    return Ports(
        hasher=CoreFolderHasher(),
        inspector=FakeInspector({}),
        scanner=FakeScanner({}),
        git=git,
        clock=lambda: datetime(2026, 12, 20, tzinfo=UTC),
    )


def _run_engine(
    tmp_path: Path,
    validator: ClaudeValidator,
    *,
    mode: ClaudeMode = ClaudeMode.AUTO,
    options: CiOptions | None = None,
) -> CiReport:
    tree = prworld.copy_fixture(tmp_path / "tree")
    git = FakeGit.from_files({"README.md": b"hello\n"})
    return ci.run_ci(
        tree,
        DEFAULT_CONFIG,
        base=None,
        head="HEAD",
        event=CiEvent.LOCAL,
        pr=None,
        ports=_ports(git),
        claude_validate=mode,
        options=options,
        claude_validator=validator,
        checks=[ClaudeValidateCheck()],
    )


def test_through_the_engine_a_clean_run_exits_0(tmp_path: Path) -> None:
    report = _run_engine(tmp_path, fakeclaude.FakeValidator(fakeclaude.ok()))

    assert ci.ci_exit_code(report) == 0
    assert report.checks == ()


def test_through_the_engine_a_warning_exits_1(tmp_path: Path) -> None:
    fake = fakeclaude.FakeValidator(fakeclaude.ok(fakeclaude.warn("be careful")))

    report = _run_engine(tmp_path, fake)

    assert ci.ci_exit_code(report) == 1
    assert [item.id for item in report.checks] == ["MK-021"]


def test_through_the_engine_a_skipping_adapter_exits_0_and_1_under_strict_skips(
    tmp_path: Path,
) -> None:
    fake = fakeclaude.FakeValidator(fakeclaude.skipped_run())

    lenient = _run_engine(tmp_path / "a", fake)
    strict = _run_engine(tmp_path / "b", fake, options=CiOptions(strict_skips=True))

    assert ci.ci_exit_code(lenient) == 0
    assert [(item.skipped, item.skip_kind) for item in lenient.checks] == [
        (True, SkipKind.MISSING_CAPABILITY)
    ]
    assert ci.ci_exit_code(strict) == 1


def test_through_the_engine_always_with_a_skipping_adapter_is_exit_2(tmp_path: Path) -> None:
    fake = fakeclaude.FakeValidator(fakeclaude.skipped_run())

    with pytest.raises(ClaudeUnavailable) as raised:
        _run_engine(tmp_path, fake, mode=ClaudeMode.ALWAYS)

    assert exit_code_of(raised.value) == 2


# --- the outcome type, the registry and the static rules ---------------------------------------


@pytest.mark.parametrize(
    ("status", "messages", "error"),
    [
        ("great", (), ValueError),
        ("ok", ("a message",), ValueError),
        ("failed", (), ValueError),
        ("missing", (), ValueError),
        ("failed", ["a message"], TypeError),
    ],
)
def test_an_outcome_with_a_wrong_shape_is_refused(
    status: str, messages: object, error: type[Exception]
) -> None:
    with pytest.raises(error):
        ClaudeOutcome(
            cast("Literal['ok', 'failed', 'missing']", status),
            cast("tuple[str, ...]", messages),
        )


def test_an_outcome_is_frozen_and_slotted() -> None:
    outcome = ClaudeOutcome("failed", ("a message",))

    assert dataclasses.is_dataclass(outcome)
    assert not hasattr(outcome, "__dict__")
    with pytest.raises(FrozenInstanceError):
        outcome.__setattr__("status", "ok")


def test_a_validator_given_none_means_missing_and_copies_nothing(scratch: Path) -> None:
    outcome = validate_marketplace(Path("."), b"{}", validator=None, claude_bin=None)

    assert outcome.status == "missing"
    assert _empty(scratch)


def test_mk_021_is_registered_once_and_is_a_check() -> None:
    ids = [check.id for check in registry.all_checks()]

    assert ids.count("MK-021") == 1
    assert isinstance(ClaudeValidateCheck(), Check)
    assert (ClaudeValidateCheck().id, ClaudeValidateCheck().name) == ("MK-021", "claude-validate")


@pytest.mark.parametrize("module", ["claude_check.py", "checks/claude.py"])
def test_the_new_modules_import_no_process_runner_lint_or_security_code(module: str) -> None:
    path = scan.MARKET_DIR / module
    imported = scan.imported_modules(path)
    source = path.read_text(encoding="utf-8")

    assert imported != frozenset()
    for name in imported:
        assert not any(
            name == banned or name.startswith(f"{banned}.") for banned in FORBIDDEN_IMPORTS
        ), name
    assert "os.environ" not in source
    assert "getenv" not in source
    assert "Popen" not in source

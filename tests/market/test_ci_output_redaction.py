"""`market ci` never quotes a token-shaped value of a checked file.

A checkout holds one token-shaped text at a time, and the run writes its findings to standard
output, the JSON report and the Markdown summary. No eight characters of the token may show in any
of them or on standard error, also where the report or the validator check cuts a long text.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import pytest
import typer
from typer.testing import CliRunner

from tests.market.support import fixtures, injections, prworld
from yakiire.core.errors import ConfigError
from yakiire.core.lint import claude_validate
from yakiire.core.lint.models import Finding
from yakiire.core.redact import redact_text
from yakiire.market import report
from yakiire.marketcli import common
from yakiire.marketcli.app import market_app

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = [pytest.mark.usefixtures("no_network"), pytest.mark.git]

CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_CONFIG_GLOBAL",
)
# assembled at run time, so that the source holds no token-shaped literal
TOKEN: Final = "gh" + "p_" + "".join(("q7Zk2L", "m9Xc4V", "b8Nn1R", "t6Yw3H", "j5Pd0F", "g2Ks7Q"))
FRAGMENT: Final = 8
DATA_PLUGIN: Final = "plugins/domain/data/data-analyst"
MANIFEST: Final = f"{DATA_PLUGIN}/.claude-plugin/plugin.json"
CONFIG: Final = "yakiire.market.yaml"


@pytest.fixture(autouse=True)
def _clean_ambient(monkeypatch: pytest.MonkeyPatch) -> None:
    prworld.clean_ambient(monkeypatch)
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)


def _manifest(**changes: Any) -> dict[str, bytes]:
    data = json.loads((injections.CLEAN_ROOT / MANIFEST).read_text(encoding="utf-8"))
    return {MANIFEST: json.dumps({**data, **changes}).encode("utf-8")}


def _after(filler: str, count: int) -> str:
    """The token after `count` characters and a space, so that a cut can fall inside it."""
    return f"{filler * count} {TOKEN}"


def _skill_folder() -> dict[str, bytes]:
    return {f"{DATA_PLUGIN}/skills/{TOKEN}/SKILL.md": injections.skill_text(TOKEN)}


def _split(token: str) -> str:
    """The token with a zero-width space in it."""
    return f"{token[:20]}\u200b{token[20:]}"


def _split_skill_folder() -> dict[str, bytes]:
    name = _split(TOKEN)
    return {f"{DATA_PLUGIN}/skills/{name}/SKILL.md": injections.skill_text(name)}


def _config_key(key: str) -> dict[str, bytes]:
    text = (injections.CLEAN_ROOT / CONFIG).read_text(encoding="utf-8")
    return {CONFIG: f"{text}\n{json.dumps(key)}: 1\n".encode()}


CASES: Final[dict[str, Callable[[], dict[str, bytes]]]] = {
    "name": lambda: _manifest(name=TOKEN),
    "name-with-a-zero-width-space": lambda: _manifest(name=_split(TOKEN)),
    "skill-name-with-a-zero-width-space": _split_skill_folder,
    "name-cut-in-the-plugin-label": lambda: _manifest(name=_after("x", 180)),
    "name-cut-in-a-message": lambda: _manifest(name=_after("y", 340)),
    "version": lambda: _manifest(version=TOKEN),
    "top-level-key": lambda: _manifest(**{TOKEN: 1}),
    "dependency": lambda: _manifest(dependencies=[TOKEN]),
    "skill-folder": _skill_folder,
    "config-key": lambda: _config_key(TOKEN),
}


def _fragments(text: str) -> list[str]:
    """The eight-character parts of the token in `text`; Markdown backslashes are dropped."""
    plain = text.replace("\\", "")
    parts = (TOKEN[start : start + FRAGMENT] for start in range(len(TOKEN) - FRAGMENT + 1))
    return [part for part in parts if part in plain]


def _run_ci(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ops: dict[str, bytes],
    *extra: str,
    branch: str = "",
    codes: tuple[int, ...] = (1, 2),
) -> dict[str, str]:
    """Every text a run of `market ci` on the changed checkout gives, by where it goes."""
    world = injections.clean_world(tmp_path, ops)
    monkeypatch.setenv("HOME", world.repo.env["HOME"])
    (world.root / ".git").mkdir()
    for source in world.repo.git_dir.rglob("*"):
        target = world.root / ".git" / source.relative_to(world.repo.git_dir)
        if source.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
    (world.root / ".git" / "HEAD").write_text("ref: refs/heads/head\n", encoding="ascii")
    if branch:
        ref = world.root / ".git" / "refs" / "heads" / branch
        ref.parent.mkdir(parents=True, exist_ok=True)
        ref.write_text(f"{world.head}\n", encoding="ascii")
    report, summary = tmp_path / "report.json", tmp_path / "summary.md"
    words = ["ci", "--root", str(world.root), "--all", "--event", "local"]
    words += ["--report", str(report), "--summary-md", str(summary), *extra]
    result = CliRunner().invoke(market_app, words)
    texts = {"stdout": result.stdout, "stderr": result.stderr}
    for path in (report, summary):
        texts[path.name] = path.read_text(encoding="utf-8") if path.exists() else ""
    assert result.exit_code in codes, result.output
    return texts


@pytest.mark.parametrize("case", CASES)
def test_no_part_of_a_token_of_a_checked_file_shows(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    texts = _run_ci(tmp_path, monkeypatch, CASES[case](), "--claude-validate", "never")

    assert {where: _fragments(text) for where, text in texts.items() if _fragments(text)} == {}
    if case.startswith("name-cut-in"):
        assert ' ..."' in texts["report.json"]  # the report cut a text, and its last word went
    else:
        assert "redacted" in "".join(texts.values())


@pytest.mark.parametrize("filler", [0, 180], ids=["whole", "cut"])
def test_no_part_of_a_token_the_validator_quotes_shows(
    filler: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    said = Finding(
        rule_id="SK-EXT-001",
        severity="error",
        message=_after("x", filler),
        file=".claude-plugin/marketplace.json",
        line=1,
        col=1,
        data={},
    )

    def quote(
        plugin_root: Path, *, claude_bin: str | None, timeout_s: float
    ) -> claude_validate.ValidateOutcome:
        return claude_validate.ValidateOutcome("ok", (said,))

    monkeypatch.setattr(claude_validate, "run_validate", quote)

    texts = _run_ci(tmp_path, monkeypatch, {}, "--claude-validate", "always")

    assert {where: _fragments(text) for where, text in texts.items() if _fragments(text)} == {}
    assert "redacted" in texts["report.json"]


def test_a_token_in_a_ref_of_the_command_line_is_not_quoted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    texts = _run_ci(
        tmp_path,
        monkeypatch,
        {},
        "--claude-validate",
        "never",
        "--head",
        TOKEN,
        branch=TOKEN,
        codes=(0,),
    )

    assert {where: _fragments(text) for where, text in texts.items() if _fragments(text)} == {}
    assert "redacted" in texts["report.json"]


@pytest.mark.parametrize("gap", ["\u200b", "\u2060", "\ufeff"])
def test_a_token_that_holds_a_zero_width_character_is_redacted_whole(gap: str) -> None:
    broken = TOKEN[:20] + gap + TOKEN[20:]

    found = report.finding(
        "MK-101",
        "warn",
        f"named {broken}",
        plugin=broken,
        path=f"plugins/{broken}/SKILL.md",
        fix=f"rename {broken}",
    )

    assert redact_text(found.message) == "named <redacted>"
    assert redact_text(f"{found.plugin} {found.fix}") == "<redacted> rename <redacted>"
    assert found.path == f"plugins/{TOKEN}/SKILL.md"


def test_an_error_message_of_a_market_command_is_redacted(
    capsys: pytest.CaptureFixture[str],
) -> None:
    @common.guard
    def command() -> None:
        raise ConfigError(f"no plugin named {TOKEN}")

    with pytest.raises(typer.Exit):
        command()

    shown = capsys.readouterr().err
    assert "no plugin named <redacted>" in shown
    assert TOKEN not in shown

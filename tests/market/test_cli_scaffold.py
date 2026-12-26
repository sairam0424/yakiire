"""`market init`, `new-area` and `new-plugin`, and the helpers every market command shares.

The group is not mounted on the root yet, so the commands are run on `market_app`. What is pinned:

- each command hands its options to the scaffolding library and prints one `wrote <path>` line per
  file it created or regenerated; `--root` defaults to the working folder;
- a library refusal is `error: <message>` on standard error, exit code 2 and no traceback, and
  the tree is unchanged;
- `new-plugin` asks for exactly one of `--area` and `--tier`, before the configuration is read;
- `guard` maps a `YakiireError` to the exit code of the error and leaves everything else alone;
  `Unavailable` is exit code 2 with a fixed message;
- importing the command group loads no module of `yakiire.market`.

Mutation check: a `guard` that re-raises, `not (area and tier)` in place of the exactly-one rule,
an `Unavailable` with exit code 0 and a module-level import of the scaffold each turn a test red.
"""

import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest
import typer
from typer.testing import CliRunner, Result

from tests.market.support import fixtures
from tests.support.paths import SRC
from yakiire.core.errors import ConfigError, YakiireError
from yakiire.market.area import parse_area
from yakiire.market.config_load import load_config
from yakiire.marketcli import common
from yakiire.marketcli.app import MARKET_HELP, market_app

# conftest.py is a judge file the guards refuse, so the guard is bound here, not collected.
no_network = fixtures.no_network
pytestmark = pytest.mark.usefixtures("no_network")

runner = CliRunner()

SPEC_TEXT: Final = "git+https://example.com/acme/yakiire.git@" + "c" * 40
CI_VARIABLES: Final = (
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_REPOSITORY",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
)
INIT_FILES: Final = (
    "yakiire.market.yaml",
    ".gitignore",
    ".gitattributes",
    ".github/workflows/yakiire-ci.yml",
    ".github/workflows/yakiire-release.yml",
    ".github/CODEOWNERS",
    "retired.yaml",
)
ONE_OF: Final = "error: give exactly one of --area and --tier\n"


@pytest.fixture(autouse=True)
def _no_ci_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in CI_VARIABLES:
        monkeypatch.delenv(name, raising=False)


def _run(*args: str) -> Result:
    return runner.invoke(market_app, list(args))


def _init_args(root: Path | None, *, spec: str = SPEC_TEXT) -> list[str]:
    where = [] if root is None else ["--root", str(root)]
    return [
        "init",
        *where,
        "--name",
        "acme-skills",
        "--owner-name",
        "Acme",
        "--platform",
        "@acme/platform",
        "--yakiire-spec",
        spec,
    ]


def _tree(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _wrote(result: Result) -> list[str]:
    assert result.exit_code == 0, result.output + result.stderr
    lines = result.stdout.splitlines()
    assert all(line.startswith("wrote ") for line in lines), lines
    return [line.removeprefix("wrote ") for line in lines]


def _refused(result: Result) -> str:
    """The error text of a refusal: exit code 2, one `error:` line and no traceback."""
    assert result.exit_code == 2, result.output
    assert isinstance(result.exception, SystemExit), repr(result.exception)
    assert result.stdout == ""
    assert result.stderr.startswith("error: "), result.stderr
    assert result.stderr.count("\n") == 1, result.stderr
    assert "Traceback" not in result.stderr
    return result.stderr


@pytest.fixture
def market(tmp_path: Path) -> Path:
    """A freshly initialised marketplace folder."""
    root = tmp_path / "market"
    root.mkdir()
    assert _run(*_init_args(root)).exit_code == 0
    return root


def _with_area(root: Path) -> Path:
    result = _run("new-area", "data", "--reviewer", "@acme/data", "--root", str(root))
    assert result.exit_code == 0, result.stderr
    return root


# --- the group --------------------------------------------------------------------------------


def test_the_group_states_its_help_and_lists_the_scaffold_commands() -> None:
    assert MARKET_HELP == (
        "Manage a skills marketplace repository: scaffold, check, graduate and release plugins."
    )
    assert market_app.info.help == MARKET_HELP
    assert market_app.info.no_args_is_help is True
    names = list(typer.main.get_group(market_app).commands)
    assert {"init", "new-area", "new-plugin"} <= set(names)


# --- init -------------------------------------------------------------------------------------


def test_init_writes_the_files_and_names_each(tmp_path: Path) -> None:
    result = _run(*_init_args(tmp_path))

    assert _wrote(result) == list(INIT_FILES)
    assert sorted(_tree(tmp_path)) == sorted(INIT_FILES)
    cfg = load_config(tmp_path)
    assert cfg.marketplace.name == "acme-skills"
    assert cfg.marketplace.owner.name == "Acme"
    assert cfg.marketplace.default_branch == "main"
    assert cfg.github.owner_type == "org"
    assert cfg.github.platform_owners == ("@acme/platform",)


def test_init_works_in_the_working_folder_and_takes_every_option(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    result = _run(
        *_init_args(None),
        "--platform",
        "@acme/security",
        "--owner-type",
        "user",
        "--default-branch",
        "trunk",
    )

    assert _wrote(result) == list(INIT_FILES)
    cfg = load_config(tmp_path)
    assert cfg.github.owner_type == "user"
    assert cfg.github.platform_owners == ("@acme/platform", "@acme/security")
    assert cfg.marketplace.default_branch == "trunk"


def test_init_refuses_a_version_shaped_spec_and_writes_nothing(tmp_path: Path) -> None:
    result = _run(*_init_args(tmp_path, spec="yakiire==1.2.3"))

    assert "1.2.3" not in _refused(result)
    assert list(tmp_path.iterdir()) == []


def test_init_without_a_platform_owner_is_refused_by_the_library(tmp_path: Path) -> None:
    result = _run(
        "init",
        "--root",
        str(tmp_path),
        "--name",
        "acme-skills",
        "--owner-name",
        "Acme",
        "--yakiire-spec",
        SPEC_TEXT,
    )

    _refused(result)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("option", ["--name", "--owner-name", "--yakiire-spec"])
def test_init_needs_its_required_options(tmp_path: Path, option: str) -> None:
    args = _init_args(tmp_path)
    at = args.index(option)

    result = _run(*args[:at], *args[at + 2 :])

    assert result.exit_code == 2
    assert list(tmp_path.iterdir()) == []


def test_a_second_init_is_refused_without_a_traceback(market: Path) -> None:
    before = _tree(market)

    result = _run(*_init_args(market))

    assert "yakiire.market.yaml" in _refused(result)
    assert _tree(market) == before


# --- new-area ---------------------------------------------------------------------------------


def test_new_area_writes_the_area_and_regenerates_codeowners(market: Path) -> None:
    result = _run(
        "new-area",
        "data",
        "--reviewer",
        "@alice",
        "--reviewer",
        "@bob",
        "--title",
        "Data work",
        "--root",
        str(market),
    )

    assert _wrote(result) == ["plugins/domain/data/AREA.yaml", ".github/CODEOWNERS"]
    text = (market / "plugins/domain/data/AREA.yaml").read_text(encoding="utf-8")
    area = parse_area(text, directory_name="data")
    assert (area.title, area.reviewers) == ("Data work", ("@alice", "@bob"))
    owners = (market / ".github/CODEOWNERS").read_text(encoding="utf-8")
    assert "plugins/domain/data/" in owners


def test_new_area_needs_a_reviewer(market: Path) -> None:
    before = _tree(market)

    result = _run("new-area", "data", "--root", str(market))

    assert result.exit_code == 2
    assert _tree(market) == before


def test_new_area_reports_a_library_refusal(market: Path) -> None:
    before = _tree(market)

    result = _run("new-area", "Not_Kebab", "--reviewer", "@alice", "--root", str(market))

    assert "kebab-case" in _refused(result)
    assert _tree(market) == before


def test_new_area_without_a_configuration_is_refused(tmp_path: Path) -> None:
    result = _run("new-area", "data", "--reviewer", "@alice", "--root", str(tmp_path))

    assert _refused(result) == "error: no yakiire.market.yaml\n"
    assert list(tmp_path.iterdir()) == []


# --- new-plugin -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("extra", "skill"), [((), "report-maker"), (("--skill", "make-report"), "make-report")]
)
def test_new_plugin_in_an_area(market: Path, extra: tuple[str, ...], skill: str) -> None:
    root = _with_area(market)

    result = _run("new-plugin", "report-maker", "--area", "data", *extra, "--root", str(root))

    folder = "plugins/domain/data/report-maker"
    assert _wrote(result) == [
        f"{folder}/.claude-plugin/plugin.json",
        f"{folder}/README.md",
        f"{folder}/skills/{skill}/SKILL.md",
    ]
    assert (root / folder / "skills" / skill / "SKILL.md").is_file()


def test_new_plugin_in_a_tier_asks_the_allowlist_of_that_tier(market: Path) -> None:
    config = market / "yakiire.market.yaml"
    text = config.read_text(encoding="utf-8")
    listed = text.replace("direct_add_allowlist: []", 'direct_add_allowlist: ["tool-core"]', 1)
    assert listed != text
    config.write_text(listed, encoding="utf-8")
    before = _tree(market)

    other = _run("new-plugin", "tool-core", "--tier", "always-on", "--root", str(market))

    assert "tiers.always-on.direct_add_allowlist" in _refused(other)
    assert _tree(market) == before

    result = _run("new-plugin", "tool-core", "--tier", "core", "--root", str(market))

    assert _wrote(result)[0] == "plugins/core/tool-core/.claude-plugin/plugin.json"


@pytest.mark.parametrize("flags", [(), ("--area", "data", "--tier", "core")])
def test_new_plugin_wants_exactly_one_of_area_and_tier(
    market: Path, flags: tuple[str, ...]
) -> None:
    root = _with_area(market)
    before = _tree(root)

    result = _run("new-plugin", "report-maker", *flags, "--root", str(root))

    assert _refused(result) == ONE_OF
    assert _tree(root) == before


@pytest.mark.parametrize("flags", [(), ("--area", "data", "--tier", "core")])
def test_the_area_and_tier_rule_is_checked_before_the_configuration_is_read(
    tmp_path: Path, flags: tuple[str, ...]
) -> None:
    result = _run("new-plugin", "report-maker", *flags, "--root", str(tmp_path))

    assert _refused(result) == ONE_OF


def test_new_plugin_has_no_domain_tier_flag(market: Path) -> None:
    before = _tree(market)

    result = _run("new-plugin", "report-maker", "--tier", "domain", "--root", str(market))

    assert result.exit_code == 2
    assert _tree(market) == before


def test_new_plugin_reports_a_missing_area(market: Path) -> None:
    before = _tree(market)

    result = _run("new-plugin", "report-maker", "--area", "absent", "--root", str(market))

    assert "area absent" in _refused(result)
    assert _tree(market) == before


# --- the shared helpers -----------------------------------------------------------------------


def _guarded_exit(error: Exception, capsys: pytest.CaptureFixture[str]) -> tuple[int, str]:
    def fail() -> None:
        raise error

    with pytest.raises(typer.Exit) as stop:
        common.guard(fail)()
    return stop.value.exit_code, capsys.readouterr().err


def test_an_unavailable_capability_is_exit_two(capsys: pytest.CaptureFixture[str]) -> None:
    error = common.Unavailable("a gh runner")

    assert isinstance(error, YakiireError)
    assert _guarded_exit(error, capsys) == (2, "error: not available in this build: a gh runner\n")


@pytest.mark.parametrize(("error", "code"), [(YakiireError("boom"), 1), (ConfigError("boom"), 2)])
def test_guard_takes_the_exit_code_of_the_error(
    error: YakiireError, code: int, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _guarded_exit(error, capsys) == (code, "error: boom\n")


def test_guard_passes_values_through_and_leaves_other_errors_alone() -> None:
    def add(left: int, right: int = 1) -> int:
        """Adds."""
        return left + right

    def broken() -> None:
        raise KeyError("not ours")

    guarded = common.guard(add)
    assert guarded(2, right=3) == 5
    assert (guarded.__name__, guarded.__doc__) == ("add", "Adds.")
    with pytest.raises(KeyError):
        common.guard(broken)()


def test_usage_is_exit_two_with_the_message(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(typer.Exit) as stop:
        common.usage("say what you mean")

    assert stop.value.exit_code == 2
    assert capsys.readouterr().err == "error: say what you mean\n"


# --- import weight ----------------------------------------------------------------------------


def test_importing_the_command_group_loads_no_market_module() -> None:
    probe = (
        "import sys\n"
        "import yakiire.marketcli.app\n"
        "loaded = sorted(m for m in sys.modules\n"
        "                if m == 'yakiire.market' or m.startswith('yakiire.market.'))\n"
        "print(','.join(loaded))\n"
    )

    result = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == ""

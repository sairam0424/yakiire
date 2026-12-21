"""S12-B, W1-N6b (OD-W2-17): `prepare` step 4, the gate of the outside scanner SkillSpector.

`--skillspector` starts the scanner only when the yakiire HOME `config.yaml` has both
`scanner.skillspector.enabled` and `scanner.skillspector.osv_ack` true; otherwise the call is
`SkillSpectorDisabled` (exit 2) and nothing is started. A `config.yaml` anywhere else (the working
folder, the scanned folder) never counts, a spelling that is not a boolean never enables it, and
without the flag the scanner never runs, whatever the config says. A REAL stand-in executable named
`skillspector` is put on a test PATH (the helpers of the run tests), so "never started" is read
from the record the stand-in writes. The code under test is imported inside the test bodies, so
that each test fails on its own while it is absent.
"""

from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from tests.supplychain.test_skillspector_run_s12p2 import Fake, good_report, install, make_target

if TYPE_CHECKING:
    from yakiire.security.extension import Prepared
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

RULESET = "1.0.0"
ENABLING = "scanner:\n  skillspector:\n    enabled: true\n    osv_ack: true\n"


def _config(enabled: object | None, osv_ack: object | None) -> str:
    lines = ["scanner:", "  skillspector:"]
    for name, value in (("enabled", enabled), ("osv_ack", osv_ack)):
        if value is not None:
            lines.append(f"    {name}: {value}")
    return "\n".join(lines) + "\n"


def _yakiire_home(tmp_path: Path, config: str | None = None) -> Path:
    home = tmp_path / "yakiire-home"
    home.mkdir()
    home.chmod(0o700)
    if config is not None:
        (home / "config.yaml").write_text(config)
    return home


def _extension(fake: Fake) -> "SupplychainScanExtension":
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

    return SupplychainScanExtension(fake.environ)


def _prepare(fake: Fake, **fields: Any) -> "Prepared":
    from yakiire.security.extension import ScanExtras

    extras = ScanExtras(**fields)
    return _extension(fake).prepare(extras, ruleset_version=RULESET)


def _fake(tmp_path: Path, **fields: Any) -> Fake:
    return install(tmp_path, report=fields.pop("report", good_report()), **fields)


# --- the gate ------------------------------------------------------------------------------------


def test_enabled_and_acknowledged_in_the_home_config_gives_a_runner_that_starts_the_scanner_once(
    tmp_path: Path,
) -> None:
    fake = _fake(tmp_path)
    home = _yakiire_home(tmp_path, ENABLING)

    prepared = _prepare(fake, skillspector=True, home=home)

    assert prepared.external is not None
    assert prepared.exit_floor == 0
    assert prepared.notes == ()
    assert not fake.ran
    verdict = prepared.external(make_target(tmp_path))
    assert fake.ran
    assert verdict.status == "ok"
    assert verdict.recommendation == "SAFE"
    assert fake.seen()["argv"][1] == "scan"
    assert "--no-llm" in fake.seen()["argv"]


@pytest.mark.parametrize(
    ("enabled", "osv_ack"),
    [("true", "false"), ("false", "true"), ("false", "false"), ("true", None), (None, "true")],
)
def test_one_switch_without_the_other_is_skillspector_disabled_and_starts_nothing(
    tmp_path: Path, enabled: str | None, osv_ack: str | None
) -> None:
    from yakiire.supplychain.cli_scan_ext import SkillSpectorDisabled

    fake = _fake(tmp_path)
    home = _yakiire_home(tmp_path, _config(enabled, osv_ack))

    with pytest.raises(SkillSpectorDisabled) as error:
        _prepare(fake, skillspector=True, home=home)

    assert error.value.reason == "skillspector_disabled"
    assert error.value.exit_code == 2
    assert "scanner.skillspector.enabled" in str(error.value)
    assert "scanner.skillspector.osv_ack" in str(error.value)
    assert not fake.ran


def test_a_home_without_a_config_file_is_disabled(tmp_path: Path) -> None:
    from yakiire.supplychain.cli_scan_ext import SkillSpectorDisabled

    fake = _fake(tmp_path)
    home = _yakiire_home(tmp_path)

    with pytest.raises(SkillSpectorDisabled):
        _prepare(fake, skillspector=True, home=home)

    assert not fake.ran


def test_a_config_in_the_working_folder_or_the_scanned_folder_never_enables_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from yakiire.supplychain.cli_scan_ext import SkillSpectorDisabled

    fake = _fake(tmp_path)
    home = _yakiire_home(tmp_path, _config("false", "false"))
    working = tmp_path / "project"
    working.mkdir()
    (working / "config.yaml").write_text(ENABLING)
    (working / ".yakiire").mkdir()
    (working / ".yakiire" / "config.yaml").write_text(ENABLING)
    scanned = make_target(tmp_path)
    (scanned / "config.yaml").write_text(ENABLING)
    monkeypatch.chdir(working)

    with pytest.raises(SkillSpectorDisabled):
        _prepare(fake, skillspector=True, home=home)

    assert not fake.ran


@pytest.mark.parametrize("spelling", ["yes", "on", '"true"', "1", "True1"])
def test_a_value_that_is_not_a_boolean_never_enables_it(tmp_path: Path, spelling: str) -> None:
    from yakiire.core.errors import ConfigError
    from yakiire.supplychain.cli_scan_ext import SkillSpectorDisabled

    fake = _fake(tmp_path)
    home = _yakiire_home(tmp_path, _config(spelling, "true"))

    with pytest.raises((ConfigError, SkillSpectorDisabled)):
        _prepare(fake, skillspector=True, home=home)

    assert not fake.ran


def test_an_unusable_home_config_is_a_refusal_not_a_default(tmp_path: Path) -> None:
    from yakiire.core.errors import ConfigError

    fake = _fake(tmp_path)
    home = _yakiire_home(tmp_path, "scanner:\n  skillspector:\n    enabled: true\n    mystery: 1\n")

    with pytest.raises(ConfigError) as error:
        _prepare(fake, skillspector=True, home=home)

    assert error.value.exit_code == 2
    assert not fake.ran


def test_the_flag_needs_a_safe_home_before_the_config_is_read(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe

    fake = _fake(tmp_path)
    home = _yakiire_home(tmp_path, ENABLING)
    home.chmod(0o755)

    with pytest.raises(HomeUnsafe) as error:
        _prepare(fake, skillspector=True, home=home)

    assert error.value.reason == "home_mode_open"
    assert not fake.ran


# --- without the flag ----------------------------------------------------------------------------


@pytest.mark.parametrize("extra", [{}, {"tier": "domain"}, {"record": True}])
def test_without_the_flag_the_scanner_is_not_given_even_when_the_config_enables_it(
    tmp_path: Path, extra: dict[str, Any]
) -> None:
    fake = _fake(tmp_path)
    home = _yakiire_home(tmp_path, ENABLING)

    prepared = _prepare(fake, home=home, **extra)

    assert prepared.external is None
    assert not fake.ran


def test_the_flag_with_a_baseline_keeps_the_baseline_steps_and_adds_the_runner(
    tmp_path: Path,
) -> None:
    from yakiire.supplychain.cli_scan_ext import BaselineRefused

    fake = _fake(tmp_path)
    home = _yakiire_home(tmp_path, ENABLING)

    with pytest.raises(BaselineRefused) as error:
        _prepare(fake, skillspector=True, baseline=tmp_path / "b.json", home=home)

    assert error.value.reason == "baseline_needs_tier"
    assert not fake.ran


def test_an_ignored_baseline_still_gets_the_runner(tmp_path: Path) -> None:
    fake = _fake(tmp_path)
    home = _yakiire_home(tmp_path, ENABLING)

    prepared = _prepare(
        fake, skillspector=True, baseline=tmp_path / "unread.json", tier="core", home=home
    )

    assert prepared.notes == ("reason: baseline_ignored_for_tier",)
    assert prepared.external is not None


# --- the failures that reach the notes -----------------------------------------------------------


def test_failed_runs_give_one_reason_line_per_token_and_lift_the_exit_to_three(
    tmp_path: Path,
) -> None:
    from yakiire.security.external import with_external
    from yakiire.security.scanner import scan_skill
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

    fake = _fake(tmp_path, exit_code=7)
    home = _yakiire_home(tmp_path, ENABLING)
    first, second = make_target(tmp_path), tmp_path / "second"
    second.mkdir()
    (second / "SKILL.md").write_text("# second\n")
    from yakiire.security.extension import ScanExtras

    extras = ScanExtras(skillspector=True, home=home)
    extension = SupplychainScanExtension(fake.environ)
    prepared = extension.prepare(extras, ruleset_version=RULESET)
    assert prepared.external is not None
    results = tuple(
        with_external(scan_skill(folder), prepared.external(folder)) for folder in (first, second)
    )

    finished = extension.finish(
        extras,
        prepared,
        results,
        folders=(first, second),
        rendered="r\n",
        exit_code=0,
        target_kind="skill",
    )

    assert finished.notes == ("reason: skillspector_exit_7",)
    assert finished.exit_code == 3

"""S12-B, W1-N6a: `prepare` of the scan extension, steps 1 and 2 (the output check and the home).

`prepare` checks `--output` before anything else, then the yakiire home when `--record`,
`--baseline` or `--skillspector` asks for one: a read needs a home that passes the home check, a
recorded run also accepts a home that does not exist yet, and nothing is ever created by a read.
Every refusal is a typed exit-2 error with a message that holds no raw control character. The code
under test is imported inside the test bodies, so that each test fails on its own while the module
is absent. The baseline step has its own file.
"""

import os
import unicodedata
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from yakiire.security.extension import Prepared
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

RULESET = "1.0.0"
NEVER_READ = {"YAKIIRE_HOME": "relative/never/read"}
BASELINE_NAME = "baseline.json"
# `--skillspector` needs a home whose config enables the scanner (step 4, W1-N6b)
ENABLING_CONFIG = "scanner:\n  skillspector:\n    enabled: true\n    osv_ack: true\n"


def _home(tmp_path: Path, name: str = "home", mode: int = 0o700) -> Path:
    folder = tmp_path / name
    folder.mkdir()
    folder.chmod(mode)
    return folder


def _listing(folder: Path) -> list[str]:
    return sorted(str(each.relative_to(folder)) for each in folder.rglob("*"))


def _extension(
    environ: dict[str, str] | None = None, *, euid: int | None = None
) -> "SupplychainScanExtension":
    from yakiire.supplychain.cli_scan_ext import SupplychainScanExtension

    return SupplychainScanExtension({} if environ is None else environ, euid=euid)


def _prepare(extension: "SupplychainScanExtension", **fields: Any) -> "Prepared":
    from yakiire.security.extension import ScanExtras

    return extension.prepare(ScanExtras(**fields), ruleset_version=RULESET)


def _options(option: str, tmp_path: Path) -> dict[str, Any]:
    """The extras that ask for a home through `option` (the baseline file need not exist)."""
    if option == "record":
        return {"record": True}
    if option == "baseline":
        return {"baseline": tmp_path / BASELINE_NAME, "tier": "domain"}
    return {"skillspector": True}


def _is_plain(text: str) -> bool:
    return all(unicodedata.category(char) not in ("Cc", "Cf", "Cs", "Zl", "Zp") for char in text)


# --- nothing asked, nothing read ----------------------------------------------------------------


def test_nothing_set_prepares_nothing_and_reads_no_home() -> None:
    prepared = _prepare(_extension(NEVER_READ))

    assert prepared.tier is None
    assert prepared.baseline is None
    assert prepared.baseline_sha256 is None
    assert prepared.external is None
    assert prepared.notes == ()
    assert prepared.exit_floor == 0
    assert prepared.home is None


def test_a_tier_alone_is_passed_through_and_reads_no_home() -> None:
    prepared = _prepare(_extension(NEVER_READ), tier="core")

    assert prepared.tier == "core"
    assert prepared.notes == ()
    assert prepared.exit_floor == 0
    assert prepared.home is None


def test_a_home_alone_asks_for_nothing_and_is_not_checked() -> None:
    prepared = _prepare(_extension(NEVER_READ), home=Path("relative/home"))

    assert prepared.home is None
    assert prepared.notes == ()


def test_a_tier_that_is_not_one_of_the_four_is_refused() -> None:
    with pytest.raises(ValueError, match="tier must be one of"):
        _prepare(_extension(NEVER_READ), tier="nope")


# --- step 1: the output destination --------------------------------------------------------------


def test_an_output_through_a_symlink_fails_in_prepare_and_writes_nothing(tmp_path: Path) -> None:
    from yakiire.supplychain.output import OutputRefused

    real = tmp_path / "real.txt"
    real.write_text("kept")
    link = tmp_path / "report.txt"
    link.symlink_to(real)

    with pytest.raises(OutputRefused) as error:
        _prepare(_extension(NEVER_READ), output=link)

    assert error.value.reason == "output_symlink"
    assert error.value.exit_code == 2
    assert real.read_text() == "kept"


def test_an_output_that_is_a_folder_fails_in_prepare(tmp_path: Path) -> None:
    from yakiire.supplychain.output import OutputRefused

    folder = tmp_path / "report.txt"
    folder.mkdir()

    with pytest.raises(OutputRefused) as error:
        _prepare(_extension(NEVER_READ), output=folder)

    assert error.value.reason == "output_not_regular"
    assert error.value.exit_code == 2


def test_the_output_is_checked_before_the_home_is_looked_at(tmp_path: Path) -> None:
    from yakiire.supplychain.output import OutputRefused

    link = tmp_path / "report.txt"
    link.symlink_to(tmp_path / "nowhere")

    with pytest.raises(OutputRefused):
        _prepare(_extension(NEVER_READ), output=link, record=True)


def test_a_new_or_regular_output_is_accepted_and_nothing_is_created(tmp_path: Path) -> None:
    existing = tmp_path / "old.txt"
    existing.write_text("old")
    before = _listing(tmp_path)

    for target in (tmp_path / "new.txt", existing, tmp_path / "no" / "such" / "folder.txt"):
        prepared = _prepare(_extension(NEVER_READ), output=target)
        assert prepared.home is None

    assert _listing(tmp_path) == before
    assert existing.read_text() == "old"


# --- step 2: a recorded run accepts a home that is missing --------------------------------------


@pytest.mark.parametrize("depth", [1, 2])
def test_record_with_a_missing_home_is_allowed_and_creates_nothing(
    tmp_path: Path, depth: int
) -> None:
    home = tmp_path.joinpath(*(["missing"] * depth))

    prepared = _prepare(_extension(), record=True, home=home)

    assert prepared.home == home
    assert not (tmp_path / "missing").exists()


def test_record_with_a_safe_home_keeps_it_and_changes_nothing(tmp_path: Path) -> None:
    home = _home(tmp_path)
    before = _listing(tmp_path)

    prepared = _prepare(_extension(), record=True, home=home)

    assert prepared.home == home
    assert _listing(tmp_path) == before
    assert (home.stat().st_mode & 0o777) == 0o700


def _open_home(tmp_path: Path) -> tuple[Path, int | None]:
    return _home(tmp_path, mode=0o755), None


def _linked_home(tmp_path: Path) -> tuple[Path, int | None]:
    real = _home(tmp_path, "real")
    link = tmp_path / "home"
    link.symlink_to(real)
    return link, None


def _file_home(tmp_path: Path) -> tuple[Path, int | None]:
    path = tmp_path / "home"
    path.write_text("not a folder")
    return path, None


def _foreign_home(tmp_path: Path) -> tuple[Path, int | None]:
    return _home(tmp_path), os.geteuid() + 1


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (_open_home, "home_mode_open"),
        (_linked_home, "home_is_symlink"),
        (_file_home, "home_not_directory"),
        (_foreign_home, "home_not_owned"),
    ],
)
def test_record_with_an_unsafe_home_is_refused_with_exit_2(
    tmp_path: Path, make: Any, reason: str
) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe

    home, euid = make(tmp_path)

    with pytest.raises(HomeUnsafe) as error:
        _prepare(_extension(euid=euid), record=True, home=home)

    assert error.value.reason == reason
    assert error.value.exit_code == 2


# --- step 2: a baseline or the outside scanner needs a home that exists and is safe ------------


@pytest.mark.parametrize("option", ["baseline", "skillspector"])
def test_a_read_with_a_missing_home_is_home_missing_and_creates_nothing(
    tmp_path: Path, option: str
) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe

    home = tmp_path / "missing"

    with pytest.raises(HomeUnsafe) as error:
        _prepare(_extension(), home=home, **_options(option, tmp_path))

    assert error.value.reason == "home_missing"
    assert not home.exists()


def test_record_together_with_a_read_still_needs_the_home_to_exist(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe

    with pytest.raises(HomeUnsafe) as error:
        _prepare(_extension(), record=True, skillspector=True, home=tmp_path / "missing")

    assert error.value.reason == "home_missing"


@pytest.mark.parametrize("option", ["record", "baseline", "skillspector"])
def test_a_relative_home_is_home_relative(tmp_path: Path, option: str) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe

    with pytest.raises(HomeUnsafe) as error:
        _prepare(_extension(), home=Path("relative/home"), **_options(option, tmp_path))

    assert error.value.reason == "home_relative"
    assert error.value.exit_code == 2


@pytest.mark.parametrize("option", ["baseline", "skillspector"])
def test_a_read_with_an_open_home_is_refused(tmp_path: Path, option: str) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe

    home = _home(tmp_path, mode=0o755)

    with pytest.raises(HomeUnsafe) as error:
        _prepare(_extension(), home=home, **_options(option, tmp_path))

    assert error.value.reason == "home_mode_open"


def test_a_read_with_a_safe_home_changes_nothing(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "config.yaml").write_text(ENABLING_CONFIG)
    before = _listing(tmp_path)

    prepared = _prepare(_extension(), skillspector=True, home=home)

    assert prepared.home == home
    assert _listing(tmp_path) == before
    assert (home.stat().st_mode & 0o777) == 0o700


# --- step 2: which home -------------------------------------------------------------------------


@pytest.mark.parametrize("option", ["record", "baseline", "skillspector"])
def test_a_relative_yakiire_home_is_a_config_error_with_exit_2(tmp_path: Path, option: str) -> None:
    from yakiire.core.errors import ConfigError

    with pytest.raises(ConfigError) as error:
        _prepare(_extension(NEVER_READ), **_options(option, tmp_path))

    assert error.value.exit_code == 2
    assert "YAKIIRE_HOME" in str(error.value)


def test_the_home_option_beats_yakiire_home(tmp_path: Path) -> None:
    chosen = _home(tmp_path, "chosen")
    other = _home(tmp_path, "other")

    relative = _prepare(_extension(NEVER_READ), record=True, home=chosen)
    absolute = _prepare(_extension({"YAKIIRE_HOME": str(other)}), record=True, home=chosen)

    assert relative.home == chosen
    assert absolute.home == chosen


def test_yakiire_home_is_the_home_when_the_option_is_not_given(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "config.yaml").write_text(ENABLING_CONFIG)
    missing = tmp_path / "missing"

    found = _prepare(_extension({"YAKIIRE_HOME": str(home)}), skillspector=True)
    allowed = _prepare(_extension({"YAKIIRE_HOME": str(missing)}), record=True)

    assert found.home == home
    assert allowed.home == missing
    assert not missing.exists()


def test_make_extension_hands_its_environment_to_the_home_lookup(tmp_path: Path) -> None:
    from yakiire.security.extension import EXTENSION_KEY, ScanExtras, extension_from
    from yakiire.supplychain.cli_scan_ext import make_extension

    home = _home(tmp_path)
    extension = make_extension({"YAKIIRE_HOME": str(home)})

    assert extension_from({EXTENSION_KEY: extension}) is extension
    prepared = extension.prepare(ScanExtras(record=True), ruleset_version=RULESET)
    assert prepared.home == home


# --- the messages --------------------------------------------------------------------------------


def test_a_message_never_holds_a_raw_control_character(tmp_path: Path) -> None:
    from yakiire.supplychain.homecheck import HomeUnsafe
    from yakiire.supplychain.output import OutputRefused

    weird = "a\nb\x1b[31mc\x07"
    home = _home(tmp_path, weird, mode=0o755)
    link = tmp_path / ("report" + weird)
    link.symlink_to(tmp_path / "nowhere")

    with pytest.raises(HomeUnsafe) as home_error:
        _prepare(_extension(), record=True, home=home)
    with pytest.raises(OutputRefused) as output_error:
        _prepare(_extension(NEVER_READ), output=link)

    for error in (home_error.value, output_error.value):
        assert str(error)
        assert _is_plain(str(error))
        assert "\x1b" not in str(error)


# --- finish is a pass-through until the next unit ------------------------------------------------


@pytest.mark.parametrize("code", [0, 1, 2, 3])
def test_finish_returns_the_exit_code_it_was_given_and_no_notes(code: int) -> None:
    from yakiire.security.extension import Finished, ScanExtras

    extension = _extension(NEVER_READ)
    extras = ScanExtras()
    prepared = extension.prepare(extras, ruleset_version=RULESET)

    finished = extension.finish(
        extras,
        prepared,
        (),
        folders=(),
        rendered="",
        exit_code=code,
        target_kind="skill",
    )

    assert finished == Finished((), code)

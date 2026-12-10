"""`PluginScanner` and `ScanSummary`: the names S02 uses for the plugin scan (S12 4.4, D-S12-3).

S02 declares `PluginScanner.scan(d) -> ScanSummary`; S12 has one type with two names
(`ScanSummary = PluginScanResult`) and one function behind the method (`scan_plugin`). The scanner
holds the options of the scan and nothing else, so one scanner can scan any number of plugins.
Importing `yakiire.security` never loads the scanner: asking it for `scan_plugin` or `PluginScanner`
does.
"""

import dataclasses
import inspect
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

import yakiire.security as package
from tests.security.plugin_fixtures import CLEAN_MANIFEST, MANIFEST, named_skill
from tests.security.scan_helpers import ExpiringClock
from tests.support.paths import SRC
from tests.support.trees import write_tree
from yakiire.security import scanner
from yakiire.security.models import PluginScanResult, ScanOptions, ScanSummary
from yakiire.security.scanner import DEFAULT_OPTIONS, PluginScanner, scan_plugin


def make(tmp_path: Path) -> Path:
    files = {MANIFEST: CLEAN_MANIFEST, "skills/one/SKILL.md": named_skill("one")}
    return write_tree(tmp_path / "plugin", files)


# --- the names ------------------------------------------------------------------------------------


def test_a_scan_summary_is_a_plugin_scan_result() -> None:
    assert ScanSummary is PluginScanResult


def test_a_scan_of_a_plugin_is_a_scan_summary(tmp_path: Path) -> None:
    assert isinstance(scan_plugin(make(tmp_path)), ScanSummary)


def test_the_scan_function_takes_the_path_and_the_options_with_the_default_ones() -> None:
    parameters = inspect.signature(scan_plugin).parameters
    assert list(parameters) == ["root", "opts"]
    assert parameters["opts"].default is DEFAULT_OPTIONS


# --- the scanner ----------------------------------------------------------------------------------


def test_a_scanner_scans_like_the_function(tmp_path: Path) -> None:
    root = make(tmp_path)
    assert PluginScanner().scan(root) == scan_plugin(root)


def test_a_scanner_takes_a_path_or_a_string(tmp_path: Path) -> None:
    root = make(tmp_path)
    assert PluginScanner().scan(root) == PluginScanner().scan(str(root))


def test_a_scanner_has_the_default_options_unless_it_is_given_others() -> None:
    assert PluginScanner().opts == ScanOptions()
    assert PluginScanner().opts is DEFAULT_OPTIONS
    options = replace(DEFAULT_OPTIONS, max_file_bytes=64)
    assert PluginScanner(options).opts is options


def test_a_scanner_scans_with_its_options(tmp_path: Path) -> None:
    root = make(tmp_path)
    spent = PluginScanner(replace(DEFAULT_OPTIONS, clock=ExpiringClock(1)))
    result = spent.scan(root)
    assert not result.is_complete
    assert result.plugin.completeness.reasons == ("time_budget",)
    assert PluginScanner().scan(root).is_complete


def test_one_scanner_scans_two_plugins_one_after_the_other(tmp_path: Path) -> None:
    first = make(tmp_path / "a")
    second = make(tmp_path / "b")
    scanner_ = PluginScanner()
    assert scanner_.scan(first).skills[0].target.name == "one"
    assert scanner_.scan(second).skills[0].target.name == "one"
    assert scanner_.scan(first) != scanner_.scan(second)


def test_a_scanner_cannot_be_changed() -> None:
    held = PluginScanner()
    attribute = "opts"
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(held, attribute, ScanOptions())


def test_a_scanner_has_the_one_method_the_protocol_of_s02_names() -> None:
    parameters = inspect.signature(PluginScanner.scan).parameters
    assert list(parameters) == ["self", "d"]


# --- the package ----------------------------------------------------------------------------------


def test_the_package_lists_the_plugin_names_once() -> None:
    for name in ("scan_plugin", "PluginScanner", "ScanSummary", "PluginScanResult"):
        assert package.__all__.count(name) == 1


def test_the_names_of_the_package_are_those_of_the_scanner_module() -> None:
    assert package.scan_plugin is scanner.scan_plugin
    assert package.PluginScanner is scanner.PluginScanner
    assert package.ScanSummary is ScanSummary


def test_importing_the_package_does_not_load_the_scanner_but_asking_for_the_plugin_names_does() -> (
    None
):
    probe = (
        "import sys\n"
        "import yakiire.security as package\n"
        "print('yakiire.security.scanner' in sys.modules)\n"
        "print('yakiire.security.plugin' in sys.modules)\n"
        "scan_plugin = package.scan_plugin\n"
        "print('yakiire.security.scanner' in sys.modules)\n"
        "print(package.PluginScanner.__name__, 'scan_plugin' in dir(package), "
        "'PluginScanner' in dir(package))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, cwd=SRC, check=False
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.split("\n")[:4] == ["False", "False", "True", "PluginScanner True True"]

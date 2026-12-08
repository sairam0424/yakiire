"""`dir(yakiire.security)` lists what the package holds and the names it loads on first use.

The scan functions are not imported until they are asked for (PEP 562), so they are not among the
globals of the package; `dir` has to name them anyway, or a tool that completes names would not
offer them. The listing is sorted and has every name of `__all__`.
"""

import yakiire.security as package

LAZY = {"PluginScanner", "scan_plugin", "scan_skill", "scan_text"}


def test_dir_names_the_lazy_scan_functions_and_every_listed_name() -> None:
    names = dir(package)
    assert set(names) >= LAZY
    assert set(package.__all__) <= set(names)


def test_dir_is_sorted_and_has_the_module_globals_too() -> None:
    names = dir(package)
    assert names == sorted(names)
    assert {"__name__", "__all__", "__getattr__"} <= set(names)
    assert "Finding" in names and "RULESET_VERSION" in names

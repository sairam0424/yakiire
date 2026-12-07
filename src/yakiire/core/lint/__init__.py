"""The skill linter (S01): the engine, the rules and the values they exchange.

This package is a lazy export module (PEP 562): importing it loads no submodule, and a name below
imports its own module the first time it is used, so that `import yakiire.cli` never pays for the
engine. The engine core (`models`, `catalog`, `gate`, `registry`, `suppress`, `runner`, `engine`)
imports neither the YAML library nor the Markdown parser at import time.

    lint_paths, lint_skill                    engine     run the rules over folders or one skill
    list_rules, register_rule                 registry   the catalog and the in-process rules
    LintContext, LintReport, SkillResult,
    Finding, RuleSpec, Rule, PluginRule       models     the values a run takes and gives

Code inside the package imports from the submodules directly; this surface is for callers
outside.
"""

from importlib import import_module
from types import MappingProxyType
from typing import Any, Final

_PACKAGE: Final = __name__

# Exported name -> the submodule that defines it.
_HOLDERS: Final = MappingProxyType(
    {
        "lint_paths": "engine",
        "lint_skill": "engine",
        "list_rules": "registry",
        "register_rule": "registry",
        "LintContext": "models",
        "LintReport": "models",
        "SkillResult": "models",
        "Finding": "models",
        "RuleSpec": "models",
        "Rule": "models",
        "PluginRule": "models",
    }
)

__all__ = [
    "Finding",
    "LintContext",
    "LintReport",
    "PluginRule",
    "Rule",
    "RuleSpec",
    "SkillResult",
    "lint_paths",
    "lint_skill",
    "list_rules",
    "register_rule",
]


def __getattr__(name: str) -> Any:
    submodule = _HOLDERS.get(name)
    if submodule is None:
        raise AttributeError(f"module {_PACKAGE!r} has no attribute {name!r}")
    return getattr(import_module(f"{_PACKAGE}.{submodule}"), name)


def __dir__() -> list[str]:
    return sorted({*globals(), *_HOLDERS})

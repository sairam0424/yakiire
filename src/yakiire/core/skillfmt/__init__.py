"""The skill file format: parser, stages and discovery, with the pieces `lint` and `scan` share.

Three small modules here import nothing but the standard library and are used by both commands,
so the two cannot read a SKILL.md differently: `split` (where the frontmatter ends and the body
starts, with line numbers), `allowed_tools` (a tokenizer that does not break on a space inside
parentheses) and `ignore_grammar` (the one spelling of a suppression comment). The parser needs a
YAML library, so this package is a lazy export module (PEP 562): importing it loads no submodule,
and a name below imports its own module the first time it is used. That keeps `import yakiire.cli`
and the stdlib-only leaves from paying for ruamel.yaml or markdown-it.

    parse_skill, parse_text, read_stage1, read_stage2, spec_errors   parser
    discover_skills                                                  discovery
    list_stage3, stage_report                                        stages
    estimate_tokens                                                  tokens
    split_frontmatter                                                split

Code inside the package imports from the submodules directly; this surface is for callers outside.
"""

from importlib import import_module
from types import MappingProxyType
from typing import Any, Final

_PACKAGE: Final = __name__

# Exported name -> the submodule that defines it.
_HOLDERS: Final = MappingProxyType(
    {
        "parse_skill": "parser",
        "parse_text": "parser",
        "read_stage1": "parser",
        "read_stage2": "parser",
        "list_stage3": "stages",
        "stage_report": "stages",
        "estimate_tokens": "tokens",
        "discover_skills": "discovery",
        "spec_errors": "parser",
        "split_frontmatter": "split",
    }
)

__all__ = [
    "discover_skills",
    "estimate_tokens",
    "list_stage3",
    "parse_skill",
    "parse_text",
    "read_stage1",
    "read_stage2",
    "spec_errors",
    "split_frontmatter",
    "stage_report",
]


def __getattr__(name: str) -> Any:
    submodule = _HOLDERS.get(name)
    if submodule is None:
        raise AttributeError(f"module {_PACKAGE!r} has no attribute {name!r}")
    return getattr(import_module(f"{_PACKAGE}.{submodule}"), name)


def __dir__() -> list[str]:
    return sorted({*globals(), *_HOLDERS})

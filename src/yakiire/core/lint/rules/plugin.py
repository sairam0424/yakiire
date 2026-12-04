"""SK-PLG-001 and SK-EXT-001: the rules of a plugin root (S01 5.4, D-S01-14, D-S01-18).

PLG-001 reads `experimental.evals` of the manifest (`.claude-plugin/plugin.json`): a folder name, or
a list whose first entry is one, with or without a leading `./`. The folder must exist below the
plugin root. A value that is not a folder name (a number, a mapping, an empty list, a blank text)
is `bad_value`; a path that leaves the plugin, by its text or through a link, is
`outside_plugin_root` and is never looked up; one that leads nowhere, or to a file, is
`eval_dir_missing`. An `experimental` that is not a mapping, or has no `evals`, declares nothing.
The finding is an error at every tier, anchored at the manifest (a parsed manifest has no
positions). A manifest that could not be read gives the rule no verdict: the engine already told
why.

EXT-001 is the opt-in rule that maps what `claude plugin validate --json` says into findings. The
program that runs `claude` lives in its own module, `lint.claude_validate`, which this rule loads
only when the run asks for it, so that importing the rules never loads the code that starts a
process. The adapter returns its findings ready made; when it could not run (no `claude`, a timeout,
output that is not the expected JSON) the rule is skipped with the adapter's reason and the run is
neither failed nor made partial.
"""

from collections.abc import Iterable, Mapping, Sequence
from importlib import import_module
from pathlib import Path
from typing import Final, Protocol

from yakiire.core.lint.models import (
    Finding,
    LintContext,
    NotApplicable,
    PluginFacts,
    PluginRule,
    RuleSkipped,
)
from yakiire.core.lint.rules.bounded import capped
from yakiire.core.lint.rules.common import finding, plugin_rule
from yakiire.core.lint.rules.fields import found_text, shown
from yakiire.core.lint.rules.paths import locate_directory, resolve

MANIFEST_FILE: Final = ".claude-plugin/plugin.json"  # the same path as `engine.MANIFEST_PATH`
_EXPERIMENTAL: Final = "experimental"
_EVALS: Final = "evals"
_ADAPTER_MODULE: Final = "yakiire.core.lint.claude_validate"
_OK: Final = "ok"


class _Outcome(Protocol):
    """What the adapter returns: `ok` with findings, or `skipped` with the reason."""

    @property
    def status(self) -> str: ...

    @property
    def findings(self) -> Sequence[Finding]: ...

    @property
    def reason(self) -> str | None: ...


class _Adapter(Protocol):
    def __call__(self, plugin_root: Path, *, claude_bin: str | None = None) -> _Outcome: ...


# --- SK-PLG-001: the evals folder exists -------------------------------------------------------


def plg_001(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-PLG-001: when `experimental.evals` is declared, that folder exists in the plugin."""
    manifest = facts.manifest
    if manifest is None:
        # the manifest could not be read
        raise RuleSkipped
    experimental = manifest.get(_EXPERIMENTAL)
    if not isinstance(experimental, Mapping) or _EVALS not in experimental:
        return ()
    value = experimental[_EVALS]
    folder = _folder(value)
    if folder is None:
        return (_bad_value(value),)
    verdict = locate_directory(facts.root, resolve(folder))
    if verdict == "present":
        return ()
    return (_outside(folder) if verdict == "outside" else _missing(folder),)


def _folder(value: object) -> str | None:
    """The folder `value` names: the text, or the first entry of a list; None when it names none."""
    entry = value[0] if isinstance(value, list | tuple) and value else value
    return entry if isinstance(entry, str) and entry.strip() else None


def _found(value: object) -> str:
    if isinstance(value, list | tuple):
        return found_text(value[0]) if value else "an empty list"
    return found_text(value)


def _at_manifest(message: str, hint: str, data: dict[str, object]) -> Finding:
    return finding("SK-PLG-001", "error", message, file=MANIFEST_FILE, hint=hint, data=data)


def _bad_value(value: object) -> Finding:
    found = _found(value)
    return _at_manifest(
        f"experimental.evals must name a folder, found {found}",
        'write the folder as a path, like "evals" or ["evals"]',
        {"reason": "bad_value", "found": found},
    )


def _outside(folder: str) -> Finding:
    return _at_manifest(
        f"experimental.evals names {shown(folder)}, which is outside the plugin folder",
        "keep the evals folder inside the plugin",
        {"reason": "outside_plugin_root", "path": shown(folder)},
    )


def _missing(folder: str) -> Finding:
    return _at_manifest(
        f"experimental.evals names {shown(folder)}, which is not a folder in the plugin",
        "create the folder, or remove experimental.evals from the manifest",
        {"reason": "eval_dir_missing", "path": shown(folder)},
    )


# --- SK-EXT-001: what claude plugin validate says ----------------------------------------------


def ext_001(facts: PluginFacts, ctx: LintContext) -> Iterable[Finding]:
    """SK-EXT-001: `claude plugin validate` reports nothing; its findings, when the run asks."""
    if not ctx.claude_validate:
        # the rule is opt-in
        raise NotApplicable
    run: _Adapter = import_module(_ADAPTER_MODULE).run_validate
    outcome = run(facts.root, claude_bin=ctx.claude_bin)
    if outcome.status != _OK:
        raise RuleSkipped(outcome.reason)
    return capped(outcome.findings)


RULES: Final[tuple[PluginRule, ...]] = (plugin_rule("SK-PLG-001", plg_001),)

# SK-EXT-001 is built and tested but not yet in `RULES`, so not in `ALL_RULES`: the registry leaves
# an opt-in rule out of a default selection, and `test_rules_registry_isolation` (batch 1, never
# edited) holds that every rule of `ALL_RULES` is in one. Registering it is one more name in the
# assembly and one changed line of that test, which is the owner's to approve.
EXT_RULE: Final = plugin_rule("SK-EXT-001", ext_001)

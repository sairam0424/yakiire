"""MK-004 manifest (S02 section 4.2 and 5.1): what a plugin's `plugin.json` must say.

The rule is a superset of the only key Claude Code requires (`name`). For every selected plugin:

- the keys required by the marketplace: `name` (lowercase kebab-case, 1 to 64 characters, equal to
  the folder name, not reserved), `version` (strict `X.Y.Z`: each part is 0 or has no leading zero
  and at most 9 digits, no suffix and no build text), `description` (1 to 280 characters),
  `author.name` (1 to 80 characters; without it `claude plugin validate --strict` warns) and
  `license` (an SPDX-shaped expression or `LicenseRef-*`);
- the optional keys, when present: `keywords` (at most 20 texts of 1 to 40 characters),
  `dependencies` (shape only: an item that is an object keeps `marketplace` and `version` as text;
  ranges are MK-013), `metadata` (an object whose `maintainers` are owner tokens) and
  `experimental` (an object with the keys `themes`, `monitors` and `evals`, where `evals` is text);
- every other top-level key is an error, so that `claude plugin validate --strict` stays clean. The
  accepted keys are `ALLOWED_TOP_LEVEL_KEYS`.

What discovery (M1) already reports as `manifest-*` or `name-too-long` issues is reported through
`checks.issues` and is not derived a second time: a key of the wrong type (a name that is a number,
a license that is a list) is skipped here, because the issue says so already, and a manifest that
cannot be read at all gives the discovery issue only. A manifest that discovery could read but the
strict reader refuses (a number that overflows to infinity) is reported here.

PROPOSAL where the spec is silent: the license pattern accepts any identifier of letters, digits,
dots, hyphens and a trailing plus, joined by `AND`, `OR` and `WITH`, with no parentheses. There is
no SPDX id list offline, so a made-up id such as `Proprietary` passes; this is a documented
limitation, not a claim that the id is real. The folder-equals-name rule is reported here and by
MK-001, as the unit text asks.

This module is pure: it reads only `.claude-plugin/plugin.json`, through `manifest_file`.
"""

import re
from collections.abc import Mapping, Sequence
from typing import Final

from yakiire.core.redact import redact_text
from yakiire.market.area import is_owner_token
from yakiire.market.checks.issues import issue_findings, plugin_label, unique_findings
from yakiire.market.ci_model import CheckContext
from yakiire.market.manifest_file import MANIFEST_DIR, MANIFEST_FILE, read_plugin_manifest
from yakiire.market.models import PluginRecord
from yakiire.market.report import CheckFinding, Severity, finding

__all__ = [
    "ALLOWED_EXPERIMENTAL_KEYS",
    "ALLOWED_TOP_LEVEL_KEYS",
    "RESERVED_NAMES",
    "RESERVED_PREFIXES",
    "ManifestCheck",
]

CHECK_ID: Final = "MK-004"

RESERVED_NAMES: Final = frozenset(
    {"claude", "anthropic", "anthropics", "claude-code", "claude-mods"}
)
RESERVED_PREFIXES: Final = ("claude-", "anthropic-", "anthropics-", "cc-plugin-")

# Platform fact claude-skills-plugins-marketplace-13; its own verifier says the list may be
# incomplete, so a key a real release adds is an error until it is added here.
ALLOWED_TOP_LEVEL_KEYS: Final = frozenset(
    {
        "$schema",
        "name",
        "displayName",
        "version",
        "description",
        "author",
        "homepage",
        "repository",
        "license",
        "keywords",
        "metadata",
        "defaultEnabled",
        "engines",
        "dependencies",
        "network",
        "userConfig",
        "channels",
        "skills",
        "commands",
        "agents",
        "hooks",
        "mcpServers",
        "lspServers",
        "outputStyles",
        "workflows",
        "experimental",
    }
)
ALLOWED_EXPERIMENTAL_KEYS: Final = frozenset({"themes", "monitors", "evals"})

MAX_NAME_CHARS: Final = 64
MAX_DESCRIPTION_CHARS: Final = 280
MAX_AUTHOR_NAME_CHARS: Final = 80
MAX_KEYWORDS: Final = 20
MAX_KEYWORD_CHARS: Final = 40
MAX_LICENSE_CHARS: Final = 256
MAX_SHOWN_CHARS: Final = 40

_MK_KEBAB: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_MK_NUMBER: Final = r"(?:0|[1-9][0-9]{0,8})"
_MK_SEMVER: Final = re.compile(rf"{_MK_NUMBER}\.{_MK_NUMBER}\.{_MK_NUMBER}")
_MK_LICENSE_ID: Final = r"[A-Za-z0-9][A-Za-z0-9.-]{0,63}\+?"
_MK_LICENSE_TERM: Final = rf"{_MK_LICENSE_ID}(?: WITH {_MK_LICENSE_ID})?"
_MK_LICENSE: Final = re.compile(rf"{_MK_LICENSE_TERM}(?: (?:AND|OR) {_MK_LICENSE_TERM}){{0,7}}")

_Problem = tuple[str, str]
_OWNER_TOKEN_HELP: Final = "@user, @org/team or an e-mail address"


def _shown(text: str) -> str:
    """Text from a manifest as it is quoted in a message: cut short, never trusted for layout."""
    safe = redact_text(text)
    cut = safe[:MAX_SHOWN_CHARS]
    return f"'{cut}...'" if len(safe) > MAX_SHOWN_CHARS else f"'{cut}'"


def _missing(key: str) -> _Problem:
    return (f"plugin.json has no {key}", f"Add {key} to plugin.json.")


def _bad(message: str, fix: str) -> _Problem:
    return (message, fix)


def _unknown_key_problems(data: Mapping[str, object]) -> tuple[_Problem, ...]:
    return tuple(
        _bad(
            f"plugin.json has the unknown top-level key {_shown(key)}",
            "Remove the key, or move it under metadata if it is yours.",
        )
        for key in sorted(data)
        if key not in ALLOWED_TOP_LEVEL_KEYS
    )


def _name_problems(data: Mapping[str, object], dir_name: str) -> tuple[_Problem, ...]:
    if "name" not in data:
        return (_missing("name"),)
    name = data["name"]
    if not isinstance(name, str):
        return ()
    if not name:
        return (_bad("name must not be empty", "Set name to the plugin folder name."),)
    found: list[_Problem] = []
    if len(name) > MAX_NAME_CHARS:
        found.append(_bad(f"name is longer than {MAX_NAME_CHARS} characters", "Shorten the name."))
    if _MK_KEBAB.fullmatch(name) is None:
        found.append(
            _bad(
                f"name {_shown(name)} is not lowercase kebab-case",
                "Use lowercase letters, digits and single hyphens.",
            )
        )
    found.extend(_reserved_problems(name))
    if name != dir_name:
        found.append(
            _bad(
                f"name {_shown(name)} differs from the folder name {_shown(dir_name)}",
                "Rename the folder or the name so that the two are equal.",
            )
        )
    return tuple(found)


def _reserved_problems(name: str) -> tuple[_Problem, ...]:
    folded = name.casefold()
    if folded in RESERVED_NAMES:
        return (_bad(f"name {_shown(name)} is a reserved name", "Choose another name."),)
    for prefix in RESERVED_PREFIXES:
        if folded.startswith(prefix):
            return (
                _bad(
                    f"name {_shown(name)} starts with the reserved prefix {prefix}",
                    "Choose a name that does not start with a reserved prefix.",
                ),
            )
    return ()


def _version_problems(data: Mapping[str, object]) -> tuple[_Problem, ...]:
    if "version" not in data:
        return (_missing("version"),)
    version = data["version"]
    if not isinstance(version, str) or _MK_SEMVER.fullmatch(version) is not None:
        return ()
    return (
        _bad(
            "version must be X.Y.Z: whole numbers without leading zeros and no suffix",
            "Write the version as 1.2.3; a pre-release or build suffix is not accepted.",
        ),
    )


def _description_problems(data: Mapping[str, object]) -> tuple[_Problem, ...]:
    if "description" not in data:
        return (_missing("description"),)
    description = data["description"]
    if not isinstance(description, str):
        return ()
    if description.strip() and len(description) <= MAX_DESCRIPTION_CHARS:
        return ()
    return (
        _bad(
            f"description must have 1 to {MAX_DESCRIPTION_CHARS} characters",
            "Write a short description of what the plugin is for.",
        ),
    )


def _author_problems(data: Mapping[str, object]) -> tuple[_Problem, ...]:
    if "author" not in data:
        return (_missing("author.name"),)
    author = data["author"]
    fix = "Set author to an object with a name."
    if not isinstance(author, Mapping):
        return (_bad("author must be an object with a name", fix),)
    name = author.get("name")
    if isinstance(name, str) and name.strip() and len(name) <= MAX_AUTHOR_NAME_CHARS:
        return ()
    return (_bad(f"author.name must have 1 to {MAX_AUTHOR_NAME_CHARS} characters", fix),)


def _license_problems(data: Mapping[str, object]) -> tuple[_Problem, ...]:
    if "license" not in data:
        return (_missing("license"),)
    value = data["license"]
    if not isinstance(value, str):
        return ()
    if len(value) <= MAX_LICENSE_CHARS and _MK_LICENSE.fullmatch(value) is not None:
        return ()
    return (
        _bad(
            "license is not an SPDX expression or a LicenseRef-* id",
            "Use an SPDX id such as Apache-2.0, an expression such as MIT OR Apache-2.0, "
            "or LicenseRef-<name>.",
        ),
    )


def _keywords_problems(data: Mapping[str, object]) -> tuple[_Problem, ...]:
    if "keywords" not in data:
        return ()
    value = data["keywords"]
    valid = (
        isinstance(value, list)
        and len(value) <= MAX_KEYWORDS
        and all(isinstance(item, str) and 1 <= len(item) <= MAX_KEYWORD_CHARS for item in value)
    )
    if valid:
        return ()
    return (
        _bad(
            f"keywords must be a list of at most {MAX_KEYWORDS} texts of 1 to "
            f"{MAX_KEYWORD_CHARS} characters",
            "Shorten or remove keywords.",
        ),
    )


def _dependency_problems(data: Mapping[str, object]) -> tuple[_Problem, ...]:
    value = data.get("dependencies")
    if not isinstance(value, list):
        return ()
    return tuple(
        _bad(
            f"dependencies[{index}].{key} must be text",
            "Write the marketplace and the version of a dependency as text.",
        )
        for index, item in enumerate(value)
        if isinstance(item, Mapping)
        for key in ("marketplace", "version")
        if key in item and not isinstance(item[key], str)
    )


def _metadata_problems(data: Mapping[str, object]) -> tuple[_Problem, ...]:
    if "metadata" not in data:
        return ()
    metadata = data["metadata"]
    if not isinstance(metadata, Mapping):
        return (_bad("metadata must be an object", "Write metadata as a JSON object."),)
    maintainers = metadata.get("maintainers")
    if not isinstance(maintainers, list) or not all(isinstance(item, str) for item in maintainers):
        return ()
    return tuple(
        _bad(
            f"metadata.maintainers[{index}] is not an owner token",
            f"Use {_OWNER_TOKEN_HELP}.",
        )
        for index, token in enumerate(maintainers)
        if not is_owner_token(token)
    )


def _experimental_problems(data: Mapping[str, object]) -> tuple[_Problem, ...]:
    if "experimental" not in data:
        return ()
    value = data["experimental"]
    if not isinstance(value, Mapping):
        return (_bad("experimental must be an object", "Write experimental as a JSON object."),)
    found = [
        _bad(
            f"experimental has the unknown key {_shown(key)}",
            "Use only themes, monitors and evals under experimental.",
        )
        for key in sorted(value)
        if key not in ALLOWED_EXPERIMENTAL_KEYS
    ]
    if "evals" in value and not isinstance(value["evals"], str):
        found.append(_bad("experimental.evals must be text", "Write evals as a file path text."))
    return tuple(found)


def _problems(data: Mapping[str, object], record: PluginRecord) -> tuple[_Problem, ...]:
    return (
        *_unknown_key_problems(data),
        *_name_problems(data, record.dir_name),
        *_version_problems(data),
        *_description_problems(data),
        *_author_problems(data),
        *_license_problems(data),
        *_keywords_problems(data),
        *_dependency_problems(data),
        *_metadata_problems(data),
        *_experimental_problems(data),
    )


def _record_findings(ctx: CheckContext, record: PluginRecord) -> tuple[CheckFinding, ...]:
    known = issue_findings(record, CHECK_ID)
    plugin_dir = ctx.root.joinpath(*record.path.split("/"))
    read = read_plugin_manifest(plugin_dir, max_bytes=ctx.cfg.limits.max_config_bytes)
    path = f"{record.path}/{MANIFEST_DIR}/{MANIFEST_FILE}"
    label = plugin_label(record)
    if read.data is None:
        if known or read.error is None:
            return known
        message, fix = read.error, "Make plugin.json a regular JSON object file within the limit."
        return (finding(CHECK_ID, Severity.ERROR, message, plugin=label, path=path, fix=fix),)
    return (
        *known,
        *(
            finding(CHECK_ID, Severity.ERROR, message, plugin=label, path=path, fix=fix)
            for message, fix in _problems(read.data, record)
        ),
    )


class ManifestCheck:
    """MK-004: the required and optional keys of `plugin.json`, reserved names, unknown keys."""

    id = CHECK_ID
    name = "manifest"

    def run(self, ctx: CheckContext) -> Sequence[CheckFinding]:
        found: list[CheckFinding] = []
        for record in ctx.selected:
            found.extend(_record_findings(ctx, record))
        return unique_findings(found)

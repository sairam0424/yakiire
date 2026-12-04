"""The built-in rules: each one a catalog row (`catalog.py`) with its check.

`ALL_RULES` is the assembly the registry starts from, in id order. Each family of checks is a module
that builds its rules from the catalog (`RULES`), so that a check never restates what a rule is, and
this package gathers them: layout, frontmatter and its value types, hooks, names, descriptions, the
body, the references, portability, security, configuration and plugin rules now, the workflow family
in a later step. What holds at every step is that a rule carries the catalog's own `RuleSpec`, that
no id appears twice and that a rule has the class its scope names. The helpers the families share
are in `rules.common` and `rules.fields`; the ones of the file rules are `rules.paths`,
`rules.links`, `rules.spans` and `rules.bounded`. No module here imports the YAML or the Markdown
library when it is imported.
"""

from typing import Final

from yakiire.core.lint.models import AnyRule
from yakiire.core.lint.rules import (
    body,
    config_rule,
    description,
    fm_types,
    frontmatter,
    hooks,
    layout,
    name,
    plugin,
    portability,
    refs,
    security,
)

ALL_RULES: Final[tuple[AnyRule, ...]] = tuple(
    sorted(
        (
            *layout.RULES,
            *frontmatter.RULES,
            *fm_types.RULES,
            *hooks.RULES,
            *name.RULES,
            *description.RULES,
            *body.RULES,
            *refs.RULES,
            *portability.RULES,
            *security.RULES,
            *config_rule.RULES,
            *plugin.RULES,
            plugin.EXT_RULE,
        ),
        key=lambda item: item.spec.id,
    )
)

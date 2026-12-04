"""The built-in rules: each one a catalog row (`catalog.py`) with its check.

`ALL_RULES` is the assembly the registry starts from. The families of checks arrive in later
steps (the frontmatter and layout rules, the body and reference rules, the workflow rules, the
security rules) and each adds itself here; what holds at every step is that a rule carries the
catalog's own `RuleSpec`, that no id appears twice and that a rule has the class its scope names.
The helpers the families share are in `rules.common`.
"""

from typing import Final

from yakiire.core.lint.models import AnyRule

ALL_RULES: Final[tuple[AnyRule, ...]] = ()

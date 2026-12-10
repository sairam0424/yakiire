"""Which rules a run uses: the built-in rules, the ones registered in-process, `--select` and
`--ignore` (S01 5.4, 5.6).

A token of `--select` that starts with `@` is a tag; any other token is a rule id or a prefix that
ends at a hyphen (`SK-FM` selects `SK-FM-001`, `SK-F` selects nothing). The tokens are a union;
none at all means every rule, except the opt-in `SK-EXT-001`, which a run takes only with
`--claude-validate`. A token that names nothing known is a usage error that lists the valid tags.
The catalog supplies the known ids, prefixes and tags, so a token is valid before the check of its
rule is built. `--ignore` takes exact ids, only of rules whose default is warn or info, and only at
tier domain: an ignored rule shows as `n/a`.

`register_rule` is the in-process extension point: it adds a rule to the registry for the rest of
the process. The registry is replaced, never changed, so a tuple that was handed out stays valid.
"""

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from yakiire.core.lint.catalog import BY_ID, CATALOG
from yakiire.core.lint.models import AnyRule, ResultScope, RuleSpec
from yakiire.core.lint.rules import ALL_RULES
from yakiire.core.skillfmt.constants import Tier
from yakiire.core.skillfmt.errors import UsageError
from yakiire.core.terminal import printable

OPT_IN_RULES: Final = frozenset({"SK-EXT-001"})
TAG_MARK: Final = "@"
ID_SEPARATOR: Final = "-"
IGNORE_TIER: Final[Tier] = "domain"

_registered: tuple[AnyRule, ...] = ()


@dataclass(frozen=True, slots=True, eq=False)
class Selection:
    """The rules of a run in id order (`rules`) and the ids that take part (`active`); a rule that
    does not take part is deselected and shows as `n/a`."""

    rules: tuple[AnyRule, ...]
    active: frozenset[str]

    def for_scope(self, scope: ResultScope) -> tuple[AnyRule, ...]:
        """The rules that run on a skill (`skill`) or on a plugin root (`plugin`); a rule of scope
        `both` is in both."""
        return tuple(item for item in self.rules if item.spec.scope in (scope, "both"))


def rules() -> tuple[AnyRule, ...]:
    """The built-in rules and the registered ones."""
    return (*ALL_RULES, *_registered)


def register_rule(rule: AnyRule) -> None:
    """Add `rule` to the registry. Its id must be neither in the catalog (those belong to the
    built-in rules) nor registered already."""
    global _registered
    _require_new(rule, _registered)
    _registered = (*_registered, rule)


def list_rules() -> tuple[RuleSpec, ...]:
    """The specs of the catalog and of the registered rules, in id order."""
    registered = (item.spec for item in _registered)
    return tuple(sorted((*CATALOG, *registered), key=lambda spec: spec.id))


def _require_new(rule: AnyRule, existing: Iterable[AnyRule]) -> None:
    identifier = rule.spec.id
    if identifier in BY_ID:
        raise ValueError(f"rule id {identifier} belongs to the catalog")
    if any(item.spec.id == identifier for item in existing):
        raise ValueError(f"rule id {identifier} is registered twice")


def resolve_selection(
    select: Sequence[str],
    ignore: Sequence[str],
    tier: Tier,
    extra: Sequence[AnyRule] = (),
    *,
    claude_validate: bool = False,
) -> Selection:
    """The rules of a run: the registry plus `extra`, minus the opt-in rules unless
    `claude_validate`, with the ones `select` names taking part and `ignore` taken out again.

    Raises UsageError for a token that names nothing or an `--ignore` that is not allowed, and
    ValueError for a rule id that two rules share or that an extra rule takes from the catalog.
    """
    pool = _pool(extra)
    specs = {item.spec.id: item.spec for item in pool} | dict(BY_ID)
    known = _known(specs.values())
    ignored = _check_ignore(ignore, tier, specs)
    candidates = tuple(item for item in pool if claude_validate or item.spec.id not in OPT_IN_RULES)
    chosen = _chosen(select, known, candidates)
    return Selection(candidates, frozenset(chosen - ignored))


def _pool(extra: Sequence[AnyRule]) -> tuple[AnyRule, ...]:
    for item in extra:
        if item.spec.id in BY_ID:
            raise ValueError(f"rule id {item.spec.id} belongs to the catalog")
    pool = (*rules(), *extra)
    for identifier, count in Counter(item.spec.id for item in pool).items():
        if count > 1:
            raise ValueError(f"rule id {identifier} is used twice in one run")
    return tuple(sorted(pool, key=lambda item: item.spec.id))


@dataclass(frozen=True, slots=True)
class _Known:
    ids: frozenset[str]
    prefixes: frozenset[str]
    tags: frozenset[str]


def _known(specs: Iterable[RuleSpec]) -> _Known:
    listed = tuple(specs)
    return _Known(
        ids=frozenset(spec.id for spec in listed),
        prefixes=frozenset(prefix for spec in listed for prefix in _prefixes(spec.id)),
        tags=frozenset(tag for spec in listed for tag in spec.tags),
    )


def _prefixes(identifier: str) -> list[str]:
    parts = identifier.split(ID_SEPARATOR)
    return [ID_SEPARATOR.join(parts[:count]) for count in range(1, len(parts))]


def _check_ignore(ignore: Sequence[str], tier: Tier, specs: dict[str, RuleSpec]) -> frozenset[str]:
    if ignore and tier != IGNORE_TIER:
        raise UsageError(f"--ignore is allowed only at tier {IGNORE_TIER}, not at {tier}")
    for token in ignore:
        spec = specs.get(token)
        if spec is None:
            raise UsageError(f"unknown rule id for --ignore: {printable(token)!r}")
        if spec.severity == "error":
            raise UsageError(f"{token} is an error rule and cannot be ignored")
    return frozenset(ignore)


def _chosen(select: Sequence[str], known: _Known, candidates: Sequence[AnyRule]) -> frozenset[str]:
    if not select:
        return frozenset(item.spec.id for item in candidates)
    for token in select:
        _require_known(token, known)
    return frozenset(
        item.spec.id for item in candidates if any(_matches(token, item.spec) for token in select)
    )


def _require_known(token: str, known: _Known) -> None:
    if token.startswith(TAG_MARK):
        if token not in known.tags:
            valid = ", ".join(sorted(known.tags))
            raise UsageError(f"unknown tag {printable(token)!r}; the valid tags are {valid}")
        return
    if token not in known.ids and token not in known.prefixes:
        raise UsageError(
            f"unknown rule id or prefix {printable(token)!r}; a prefix ends at a hyphen, like SK-FM"
        )


def _matches(token: str, spec: RuleSpec) -> bool:
    if token.startswith(TAG_MARK):
        return token in spec.tags
    return spec.id == token or spec.id.startswith(token + ID_SEPARATOR)

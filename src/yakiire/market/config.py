"""Reading `yakiire.market.yaml` into a `MarketConfig` (S02 4.2): strict, key by key, no echo.

`parse_config(text)` reads the text with the strict YAML reader of core, so a tag, an anchor, an
alias, a merge key, a duplicate key and a deeply nested flow collection are refused before
anything is built. A text longer than 1 MiB (counted in bytes) is refused before the reader sees
it. The mapping that comes back is then checked against the shape of `config_model`: a key that a
section does not know is an error at any depth, a value has to have the right type (a bool is not
a number) and be in range, and a key that is left out takes the value of `DEFAULT_CONFIG`.

Every refusal is a `ConfigError` whose text names the file and the dotted key path, for example
`gates.core.eval.min_runs is out of range (0 up)`, and never the value that was found. Two
refusals name something else: an unknown key is named by its own text (printable, 40 characters
at most), and a refusal of the YAML reader itself names a line and a column, because the reader
knows no key path.

Where a section of the always-on tier overrides a core section (`eval`, `adoption`, `retention`,
`error`) and leaves one of its keys out, that key is taken from the core section of the same
file, so the override changes only what it names. The other always-on keys that have a default
(`min_hash_stable_days`, `maintainers_min`, `ablation_*`) keep the default when they are left
out: an always-on tier that must follow a changed core value names the key.

PROPOSALS where the spec is silent, all recorded in the unit notes:
- `schema` is required, as in `AREA.yaml` and `retired.yaml`; every other key is optional;
- a key that is present with the value null is a wrong type, except `github.ci_integration_id`;
- an int is accepted for a ratio or a weight (0 and 1 are real values), never a bool;
- `owner_type` is `org` or `user`; `limits` are whole numbers from 1 up to the default;
- a model id is lowercase `[a-z0-9._:-]`, 3 to 128 characters, with at least one digit, so a bare
  alias such as `sonnet` is refused; `supported_models` and `ablation_allowed` are lists with at
  least one entry and no repeated entry;
- the weights of the quality score are each 0 to 1 and add up to 1 within 1e-6.
"""

import dataclasses
import math
import re
from collections.abc import Callable, Mapping
from typing import Final

from yakiire.core.redact import redact_text
from yakiire.core.strictyaml import load_mapping
from yakiire.market.area import is_owner_token
from yakiire.market.config_model import (
    ALL_MODELS,
    DEFAULT_CONFIG,
    AdoptionGates,
    AlwaysOnGates,
    AlwaysOnQuality,
    AlwaysOnTier,
    CoreGates,
    CoreQuality,
    CoreTier,
    DemotionGates,
    DomainTier,
    ErrorGates,
    EvalGates,
    GatesSection,
    GithubSection,
    LimitsSection,
    MarketConfig,
    MarketplaceOwner,
    MarketplaceSection,
    ModelsHelping,
    QualityAblationValues,
    QualityMinN,
    QualitySection,
    QualityTierBudgets,
    QualityWeights,
    ReachGates,
    RetentionGates,
    TiersSection,
)
from yakiire.market.errors import ConfigError
from yakiire.market.models import AblationVerdict

__all__ = ["parse_config"]

SOURCE: Final = "yakiire.market.yaml"
MAX_TEXT_BYTES: Final = DEFAULT_CONFIG.limits.max_config_bytes
MAX_SHOWN_KEY_CHARS: Final = 40
MAX_APPROVALS: Final = 10
MAX_MARKETPLACE_NAME_CHARS: Final = 64
MAX_OWNER_NAME_CHARS: Final = 100
MAX_DESCRIPTION_CHARS: Final = 280
MAX_CI_CONTEXT_CHARS: Final = 200
MAX_BRANCH_CHARS: Final = 255
MAX_PLUGIN_NAME_CHARS: Final = 64
WEIGHT_SUM_TOLERANCE: Final = 1e-6
OWNER_TYPES: Final = ("org", "user")
VERDICTS_BY_NAME: Final = {verdict.value: verdict for verdict in AblationVerdict}

_MK_KEBAB: Final = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_MK_MODEL_ID: Final = re.compile(r"(?=[a-z0-9._:-]*[0-9])[a-z0-9._:-]{3,128}")


class _Refused(Exception):
    """A value that does not fit. It carries the reason and never the value."""


def _refusal(message: str) -> ConfigError:
    return ConfigError(f"{SOURCE}: {message}")


def _shown(key: object) -> str:
    # redacted on both sides: an unprintable character can stand before or inside a token
    printable = "".join(char for char in redact_text(str(key)) if char.isprintable())
    return redact_text(printable)[:MAX_SHOWN_KEY_CHARS]


class _Reader:
    """One mapping of the file with its dotted path. Asking for a key marks it as known."""

    def __init__(self, mapping: Mapping[str, object], path: str) -> None:
        self._mapping = mapping
        self._path = path
        self._known: set[object] = set()
        self._children: list[_Reader] = []

    @property
    def path(self) -> str:
        return self._path

    def _dotted(self, key: str) -> str:
        return f"{self._path}.{key}" if self._path else key

    def read[T](self, key: str, default: T, convert: Callable[[object], T]) -> T:
        """The converted value of `key`, or `default` when the file leaves the key out."""
        self._known.add(key)
        if key not in self._mapping:
            return default
        try:
            return convert(self._mapping[key])
        except _Refused as refused:
            raise _refusal(f"{self._dotted(key)} {refused}") from None

    def optional_section(self, key: str) -> "_Reader | None":
        """The reader of the mapping under `key`, or None when the file leaves the key out."""
        self._known.add(key)
        if key not in self._mapping:
            return None
        value = self._mapping[key]
        if not isinstance(value, Mapping):
            raise _refusal(f"{self._dotted(key)} must be a mapping")
        child = _Reader(value, self._dotted(key))
        self._children.append(child)
        return child

    def section(self, key: str) -> "_Reader":
        """Like `optional_section`, with an empty section when the key is left out."""
        child = self.optional_section(key)
        return child if child is not None else _Reader({}, self._dotted(key))

    def finish(self) -> None:
        """Refuse the first key that nobody asked for, in this section or any below it."""
        for key in self._mapping:
            if key not in self._known:
                raise _refusal(f"{self._dotted(_shown(key))} is not a known key")
        for child in self._children:
            child.finish()


# --- value checks: each one turns a loaded value into the typed one, or refuses it -------------


def _range_text(low: int, high: int | None) -> str:
    return f"is out of range ({low} up)" if high is None else f"is out of range ({low} to {high})"


def _whole(low: int = 0, high: int | None = None) -> Callable[[object], int]:
    def convert(value: object) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise _Refused("must be a whole number")
        if value < low or (high is not None and value > high):
            raise _Refused(_range_text(low, high))
        return value

    return convert


def _optional_whole(low: int) -> Callable[[object], int | None]:
    check = _whole(low)

    def convert(value: object) -> int | None:
        return None if value is None else check(value)

    return convert


def _fraction(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise _Refused("must be a number")
    if not 0 <= value <= 1:
        raise _Refused("is out of range (0 to 1)")
    return float(value)


def _flag(value: object) -> bool:
    if not isinstance(value, bool):
        raise _Refused("must be true or false")
    return value


def _text(max_chars: int) -> Callable[[object], str]:
    def convert(value: object) -> str:
        if not isinstance(value, str):
            raise _Refused("must be text")
        if not 1 <= len(value) <= max_chars or not value.isprintable():
            raise _Refused(f"must be 1 to {max_chars} printable characters")
        return value

    return convert


def _kebab(max_chars: int) -> Callable[[object], str]:
    def convert(value: object) -> str:
        if not isinstance(value, str):
            raise _Refused("must be text")
        if not 1 <= len(value) <= max_chars or _MK_KEBAB.fullmatch(value) is None:
            raise _Refused(f"must be kebab-case, 1 to {max_chars} characters")
        return value

    return convert


def _branch(value: object) -> str:
    if not isinstance(value, str):
        raise _Refused("must be text")
    plain = value.isprintable() and not any(char.isspace() for char in value)
    if not 1 <= len(value) <= MAX_BRANCH_CHARS or not plain or value.startswith("-"):
        raise _Refused(
            f"must be 1 to {MAX_BRANCH_CHARS} characters without whitespace, "
            "control characters or a leading hyphen"
        )
    return value


def _exact(expected: str) -> Callable[[object], str]:
    def convert(value: object) -> str:
        if value != expected or not isinstance(value, str):
            raise _Refused(f"must be '{expected}'")
        return value

    return convert


def _choice(options: tuple[str, ...]) -> Callable[[object], str]:
    def convert(value: object) -> str:
        if not isinstance(value, str) or value not in options:
            raise _Refused(f"must be one of {', '.join(options)}")
        return value

    return convert


def _owner(value: object) -> str:
    if not isinstance(value, str) or not is_owner_token(value):
        raise _Refused("must be an owner token (@user, @org/team or an e-mail)")
    return value


def _model_id(value: object) -> str:
    if not isinstance(value, str) or _MK_MODEL_ID.fullmatch(value) is None:
        raise _Refused("must be a full model id (lowercase, 3 to 128 characters, with a digit)")
    return value


def _verdict(value: object) -> AblationVerdict:
    if isinstance(value, str) and value in VERDICTS_BY_NAME:
        return VERDICTS_BY_NAME[value]
    raise _Refused(f"must be one of {', '.join(VERDICTS_BY_NAME)}")


def _models_helping(value: object) -> ModelsHelping:
    if isinstance(value, str):
        if value == ALL_MODELS:
            return ALL_MODELS
        raise _Refused(f"must be a whole number or '{ALL_MODELS}'")
    return _whole(1)(value)


def _items[T](
    check: Callable[[object], T], *, min_items: int = 0, unique: bool = False
) -> Callable[[object], tuple[T, ...]]:
    def convert(value: object) -> tuple[T, ...]:
        if not isinstance(value, tuple):
            raise _Refused("must be a list")
        found: list[T] = []
        for position, item in enumerate(value):
            try:
                found.append(check(item))
            except _Refused as refused:
                raise _Refused(f"entry {position} {refused}") from None
        if len(found) < min_items:
            raise _Refused(f"needs at least {min_items} entries")
        if unique and len(set(found)) != len(found):
            raise _Refused("must not repeat an entry")
        return tuple(found)

    return convert


# --- the sections -----------------------------------------------------------------------------


def _read_marketplace(r: _Reader, d: MarketplaceSection) -> MarketplaceSection:
    owner = r.section("owner")
    return MarketplaceSection(
        name=r.read("name", d.name, _kebab(MAX_MARKETPLACE_NAME_CHARS)),
        owner=MarketplaceOwner(name=owner.read("name", d.owner.name, _text(MAX_OWNER_NAME_CHARS))),
        description=r.read("description", d.description, _text(MAX_DESCRIPTION_CHARS)),
        default_branch=r.read("default_branch", d.default_branch, _branch),
        release_branch=r.read("release_branch", d.release_branch, _branch),
        force_remove_deleted=r.read("force_remove_deleted", d.force_remove_deleted, _flag),
    )


def _read_github(r: _Reader, d: GithubSection) -> GithubSection:
    return GithubSection(
        owner_type=r.read("owner_type", d.owner_type, _choice(OWNER_TYPES)),
        platform_owners=r.read("platform_owners", d.platform_owners, _items(_owner)),
        platform_reviewers=r.read("platform_reviewers", d.platform_reviewers, _items(_owner)),
        graduation_authors=r.read("graduation_authors", d.graduation_authors, _items(_owner)),
        ci_context=r.read("ci_context", d.ci_context, _text(MAX_CI_CONTEXT_CHARS)),
        ci_integration_id=r.read("ci_integration_id", d.ci_integration_id, _optional_whole(1)),
    )


def _read_limits(r: _Reader, d: LimitsSection) -> LimitsSection:
    return LimitsSection(
        max_files=r.read("max_files", d.max_files, _whole(1, d.max_files)),
        max_file_bytes=r.read("max_file_bytes", d.max_file_bytes, _whole(1, d.max_file_bytes)),
        max_plugin_bytes=r.read(
            "max_plugin_bytes", d.max_plugin_bytes, _whole(1, d.max_plugin_bytes)
        ),
        max_config_bytes=r.read(
            "max_config_bytes", d.max_config_bytes, _whole(1, d.max_config_bytes)
        ),
    )


def _read_tiers(r: _Reader, d: TiersSection) -> TiersSection:
    domain, core, always_on = r.section("domain"), r.section("core"), r.section("always-on")
    names = _items(_kebab(MAX_PLUGIN_NAME_CHARS))
    approvals = _whole(0, MAX_APPROVALS)
    return TiersSection(
        domain=DomainTier(
            min_eval_cases=domain.read("min_eval_cases", d.domain.min_eval_cases, _whole()),
            approvals=domain.read("approvals", d.domain.approvals, approvals),
            allow_code_components=domain.read(
                "allow_code_components", d.domain.allow_code_components, _flag
            ),
        ),
        core=CoreTier(
            min_eval_cases=core.read("min_eval_cases", d.core.min_eval_cases, _whole()),
            approvals=core.read("approvals", d.core.approvals, approvals),
            allow_code_components=core.read(
                "allow_code_components", d.core.allow_code_components, _flag
            ),
            direct_add_allowlist=core.read(
                "direct_add_allowlist", d.core.direct_add_allowlist, names
            ),
        ),
        always_on=AlwaysOnTier(
            min_eval_cases=always_on.read("min_eval_cases", d.always_on.min_eval_cases, _whole()),
            approvals=always_on.read("approvals", d.always_on.approvals, approvals),
            allow_code_components=always_on.read(
                "allow_code_components", d.always_on.allow_code_components, _flag
            ),
            direct_add_allowlist=always_on.read(
                "direct_add_allowlist", d.always_on.direct_add_allowlist, names
            ),
            max_skills=always_on.read("max_skills", d.always_on.max_skills, _whole(1)),
            listing_budget_chars=always_on.read(
                "listing_budget_chars", d.always_on.listing_budget_chars, _whole(1)
            ),
            listing_warn_chars=always_on.read(
                "listing_warn_chars", d.always_on.listing_warn_chars, _whole(1)
            ),
        ),
    )


def _read_eval(r: _Reader, d: EvalGates) -> EvalGates:
    return EvalGates(
        min_runs=r.read("min_runs", d.min_runs, _whole()),
        min_wilson_lb95=r.read("min_wilson_lb95", d.min_wilson_lb95, _fraction),
    )


def _read_adoption(r: _Reader, d: AdoptionGates) -> AdoptionGates:
    return AdoptionGates(
        min_users_28d=r.read("min_users_28d", d.min_users_28d, _whole()),
        min_teams_28d=r.read("min_teams_28d", d.min_teams_28d, _whole()),
    )


def _read_retention(r: _Reader, d: RetentionGates) -> RetentionGates:
    return RetentionGates(
        min_activated=r.read("min_activated", d.min_activated, _whole()),
        min_wilson_lb95=r.read("min_wilson_lb95", d.min_wilson_lb95, _fraction),
    )


def _read_error(r: _Reader, d: ErrorGates) -> ErrorGates:
    return ErrorGates(max_wilson_ub95=r.read("max_wilson_ub95", d.max_wilson_ub95, _fraction))


def _read_core_gates(r: _Reader, d: CoreGates) -> CoreGates:
    quality = r.section("quality")
    return CoreGates(
        min_age_days=r.read("min_age_days", d.min_age_days, _whole()),
        min_hash_stable_days=r.read("min_hash_stable_days", d.min_hash_stable_days, _whole()),
        eval=_read_eval(r.section("eval"), d.eval),
        adoption=_read_adoption(r.section("adoption"), d.adoption),
        retention=_read_retention(r.section("retention"), d.retention),
        error=_read_error(r.section("error"), d.error),
        quality=CoreQuality(
            min_composite=quality.read("min_composite", d.quality.min_composite, _fraction)
        ),
        maintainers_min=r.read("maintainers_min", d.maintainers_min, _whole()),
        rollback_heading=r.read("rollback_heading", d.rollback_heading, _flag),
        ablation_models_helping=r.read(
            "ablation_models_helping", d.ablation_models_helping, _models_helping
        ),
        ablation_allowed=r.read(
            "ablation_allowed",
            d.ablation_allowed,
            _items(_verdict, min_items=1, unique=True),
        ),
        min_provenance_level=r.read("min_provenance_level", d.min_provenance_level, _whole()),
    )


def _override[T](
    r: _Reader, key: str, read: Callable[[_Reader, T], T], inherited: T, default: T | None
) -> T | None:
    """An always-on section that overrides a core one; keys it leaves out come from the core one."""
    section = r.optional_section(key)
    return default if section is None else read(section, inherited)


def _read_always_on_gates(r: _Reader, d: AlwaysOnGates, core: CoreGates) -> AlwaysOnGates:
    quality, reach = r.section("quality"), r.section("reach")
    return AlwaysOnGates(
        min_core_tenure_days=r.read("min_core_tenure_days", d.min_core_tenure_days, _whole()),
        quality=AlwaysOnQuality(
            min_composite=quality.read("min_composite", d.quality.min_composite, _fraction),
            consecutive_weeks=quality.read(
                "consecutive_weeks", d.quality.consecutive_weeks, _whole(1)
            ),
        ),
        reach=ReachGates(
            min_share_28d=reach.read("min_share_28d", d.reach.min_share_28d, _fraction)
        ),
        require_canary=r.read("require_canary", d.require_canary, _flag),
        min_hash_stable_days=r.read("min_hash_stable_days", d.min_hash_stable_days, _whole()),
        eval=_override(r, "eval", _read_eval, core.eval, d.eval),
        adoption=_override(r, "adoption", _read_adoption, core.adoption, d.adoption),
        retention=_override(r, "retention", _read_retention, core.retention, d.retention),
        error=_override(r, "error", _read_error, core.error, d.error),
        maintainers_min=r.read("maintainers_min", d.maintainers_min, _whole()),
        rollback_heading=r.read("rollback_heading", d.rollback_heading, _flag),
        ablation_models_helping=r.read(
            "ablation_models_helping", d.ablation_models_helping, _models_helping
        ),
        ablation_allowed=r.read(
            "ablation_allowed",
            d.ablation_allowed,
            _items(_verdict, min_items=1, unique=True),
        ),
        min_provenance_level=r.read("min_provenance_level", d.min_provenance_level, _whole()),
    )


def _read_demotion(r: _Reader, d: DemotionGates) -> DemotionGates:
    return DemotionGates(
        quality_below=r.read("quality_below", d.quality_below, _fraction),
        consecutive_weeks=r.read("consecutive_weeks", d.consecutive_weeks, _whole(1)),
        error_ub95_above=r.read("error_ub95_above", d.error_ub95_above, _fraction),
        min_invocations=r.read("min_invocations", d.min_invocations, _whole()),
    )


def _read_gates(r: _Reader, d: GatesSection) -> GatesSection:
    core = _read_core_gates(r.section("core"), d.core)
    return GatesSection(
        evidence_max_age_days=r.read("evidence_max_age_days", d.evidence_max_age_days, _whole()),
        core=core,
        always_on=_read_always_on_gates(r.section("always-on"), d.always_on, core),
        demotion=_read_demotion(r.section("demotion"), d.demotion),
    )


def _read_weights(r: _Reader, d: QualityWeights) -> QualityWeights:
    weights = QualityWeights(
        lint=r.read("lint", d.lint, _fraction),
        eval=r.read("eval", d.eval, _fraction),
        ablation=r.read("ablation", d.ablation, _fraction),
        usage=r.read("usage", d.usage, _fraction),
        retention=r.read("retention", d.retention, _fraction),
        error=r.read("error", d.error, _fraction),
        cost=r.read("cost", d.cost, _fraction),
        freshness=r.read("freshness", d.freshness, _fraction),
    )
    if abs(math.fsum(dataclasses.astuple(weights)) - 1.0) > WEIGHT_SUM_TOLERANCE:
        raise _refusal(f"{r.path} must add up to 1")
    return weights


def _read_ablation_values(r: _Reader, d: QualityAblationValues) -> QualityAblationValues:
    return QualityAblationValues(
        helps=r.read("helps", d.helps, _fraction),
        borderline=r.read("borderline", d.borderline, _fraction),
        absorbed=r.read("absorbed", d.absorbed, _fraction),
        hurts=r.read("hurts", d.hurts, _fraction),
        none=r.read("none", d.none, _fraction),
    )


def _read_quality(r: _Reader, d: QualitySection) -> QualitySection:
    min_n, budgets = r.section("min_n"), r.section("tier_budget_tokens")
    return QualitySection(
        weights=_read_weights(r.section("weights"), d.weights),
        min_n=QualityMinN(
            eval_runs=min_n.read("eval_runs", d.min_n.eval_runs, _whole()),
            activated_users=min_n.read("activated_users", d.min_n.activated_users, _whole()),
            invocations=min_n.read("invocations", d.min_n.invocations, _whole()),
        ),
        ablation_values=_read_ablation_values(r.section("ablation_values"), d.ablation_values),
        freshness_half_life_days=r.read(
            "freshness_half_life_days", d.freshness_half_life_days, _whole(1)
        ),
        tier_budget_tokens=QualityTierBudgets(
            domain=budgets.read("domain", d.tier_budget_tokens.domain, _whole(1)),
            core=budgets.read("core", d.tier_budget_tokens.core, _whole(1)),
            always_on=budgets.read("always-on", d.tier_budget_tokens.always_on, _whole(1)),
        ),
    )


# --- the entry point --------------------------------------------------------------------------


def _load(text: str) -> Mapping[str, object]:
    too_long = len(text) > MAX_TEXT_BYTES or (
        len(text.encode("utf-8", "surrogatepass")) > MAX_TEXT_BYTES
    )
    if too_long:
        raise _refusal(f"the file is longer than {MAX_TEXT_BYTES} bytes")
    loaded = load_mapping(text)
    if loaded.problem is not None:
        problem = loaded.problem
        raise _refusal(f"{problem.message} (line {problem.line}, column {problem.col})")
    return loaded.mapping or {}


def parse_config(text: str) -> MarketConfig:
    """Read a `yakiire.market.yaml`; a key the file leaves out takes its `DEFAULT_CONFIG` value."""
    mapping = _load(text)
    if "schema" not in mapping:
        raise _refusal("schema is missing")
    root = _Reader(mapping, "")
    defaults = DEFAULT_CONFIG
    config = MarketConfig(
        schema=root.read("schema", defaults.schema, _exact(defaults.schema)),
        marketplace=_read_marketplace(root.section("marketplace"), defaults.marketplace),
        github=_read_github(root.section("github"), defaults.github),
        limits=_read_limits(root.section("limits"), defaults.limits),
        tiers=_read_tiers(root.section("tiers"), defaults.tiers),
        supported_models=root.read(
            "supported_models",
            defaults.supported_models,
            _items(_model_id, min_items=1, unique=True),
        ),
        gates=_read_gates(root.section("gates"), defaults.gates),
        quality=_read_quality(root.section("quality"), defaults.quality),
    )
    root.finish()
    return config

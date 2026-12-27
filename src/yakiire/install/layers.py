"""The six config layers: read them, order them, fold them (spec 5.3 steps 1 to 4 and 6.4).

Order of the sources: the company layer (built-in `defaults.yaml`, then `<mk>/config/company.yaml`),
the persona files in listed order, the group file, the repo file, the dir files root-first, the
user file, the local files (`<repo>/.yakiire.local.yaml`, then `<cwd>/.yakiire.local.yaml`, then
`<yakiire home>/local.yaml`). The group and the personas are read first from company, repo, dir,
user, local and the two variables `YAKIIRE_GROUP` and `YAKIIRE_PERSONAS` (the pre-pass): the group
is last-wins (the variable beats every file, then local, user, the deepest dir, repo), the personas
are a union with the variable last. The environment is a mapping handed in by the caller; nothing
here reads the process one.

`marketplace.max_tier` comes from `<yakiire home>/local.yaml` alone (D-4 as changed on 26 December
2026): a repository can commit the `.yakiire.local.yaml` of a project folder, so the key is refused
there. The home file holds `version` and `marketplace` only, and a cap in it needs its own
`marketplace.name`, so that no other file chooses which catalog the cap binds to.

The fold only adds. A plugin or skill is seen first in one layer and later in others: each later
layer is appended to its `declared_by`, its `agents` are unioned (no list means every agent, and
that stays), and two pins must agree (`E_VERSION_CONFLICT` names both layers). Scalars are
last-wins. A layer file is read through `core.safeio` (no symlink, no pipe, 256 KiB at most) and
`core.strictyaml`. Given the catalog, `merge_layers` adds its always-on plugins as a synthetic
company layer, `company:always-on`, after the company files (spec 5.3 step 5).

A repository must not narrow or remove what the user's own items are installed for (S03 gate-5), so
the fold runs a second time over the user-side documents alone: company, user and env ones, plus the
personas and the group that those name. Repo, dir and local documents are left out, and so is a
persona or group that only they select. That gives `user_agents`, `user_plugins` and `user_skills`.
A project folder's local file is the one repository file that can replace the user's group (the
group is last-wins). The replaced group's file is then still loaded, for this second fold alone.
"""

import os
import re
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Final

from yakiire.core.safeio import Reason, UnsafeFile, read_untrusted_text
from yakiire.core.terminal import printable
from yakiire.install import persona, repo_root
from yakiire.install.catalog_model import Catalog
from yakiire.install.errors import InstallError, install_error
from yakiire.install.layer_schema import (
    FileLayerKind,
    LayerDoc,
    fail,
    parse_layer_text,
    shown_key,
)
from yakiire.install.roots import real
from yakiire.install.seam import AgentId, ItemKind, ItemRequest
from yakiire.install.tiers import cap_catalog

MAX_LAYER_BYTES: Final = 256 * 1024
DEFAULT_SYNC_MINUTES: Final = 360
YAKIIRE_DIR: Final = ".yakiire"
LAYER_FILE: Final = "yakiire.yaml"
LOCAL_FILE: Final = ".yakiire.local.yaml"
USER_FILE: Final = "user.yaml"
HOME_LOCAL_FILE: Final = "local.yaml"
# what a `local` layer can declare besides `marketplace`; the home file may set none of these
_NOT_IN_HOME_LOCAL: Final = ("group", "personas", "agents", "plugins", "skills", "sync")
ENV_GROUP: Final = "YAKIIRE_GROUP"
ENV_PERSONAS: Final = "YAKIIRE_PERSONAS"
ALWAYS_ON_REF: Final = "company:always-on"
# the kinds no repository can write; a persona or group is user-side only when one of them names it
_USER_SIDE_KINDS: Final = frozenset({"company", "user", "env"})
_ENV_SPLIT: Final = re.compile(r"[,\s]+")
_UNREADABLE: Final[Mapping[Reason, str]] = MappingProxyType(
    {
        "symlink": "is a symbolic link, which is not followed",
        "not_regular": "is not a regular file",
        "too_large": "is larger than 256 KiB",
        "unreadable": "cannot be read",
        "changed": "changed while it was being read",
        "not_text": "is not valid UTF-8 text",
    }
)


def _no_env() -> Mapping[str, str]:
    return MappingProxyType({})


@dataclass(frozen=True, slots=True)
class ResolveContext:
    """Where to look: the working folder, `$YAKIIRE_HOME`, the marketplace copy (`<mk>`, if any)
    and the variables `YAKIIRE_GROUP` and `YAKIIRE_PERSONAS` (the only two that are read)."""

    cwd: Path
    yakiire_home: Path
    marketplace_dir: Path | None = None
    env: Mapping[str, str] = field(default_factory=_no_env)


@dataclass(frozen=True, slots=True)
class MarketplaceRef:
    """The marketplace as configured; `max_tier` (D-4) is the local cap on its declared tier."""

    name: str | None = None
    url: str | None = None
    ref: str | None = None
    max_tier: str | None = None


@dataclass(frozen=True, slots=True)
class SyncConfig:
    interval_minutes: int = DEFAULT_SYNC_MINUTES
    auto_update: bool = True


@dataclass(frozen=True, slots=True)
class McpConfig:
    gateway_url: str | None = None
    token_env: str | None = None
    token_file: str | None = None
    allow_direct: bool = False


@dataclass(frozen=True, slots=True)
class EffectiveConfig:
    """The folded configuration (spec 4.4).

    `agents` is the union over every layer. `user_agents` is the union over the user-side layers,
    for the items of user scope: None means the same as `agents`, empty means every detected agent.
    `user_plugins` and `user_skills` are the items as the user-side layers alone ask for them.
    """

    group: str | None
    personas: tuple[str, ...]
    agents: tuple[AgentId, ...]
    plugins: tuple[ItemRequest, ...]
    skills: tuple[ItemRequest, ...]
    marketplace: MarketplaceRef
    sync: SyncConfig
    mcp: McpConfig
    user_agents: tuple[AgentId, ...] | None = None
    user_plugins: tuple[ItemRequest, ...] = ()
    user_skills: tuple[ItemRequest, ...] = ()


# --- reading ------------------------------------------------------------------------------------


def read_layer(
    path: Path, kind: FileLayerKind, ref: str, scope_dir: Path | None = None
) -> LayerDoc | None:
    """The layer in the file at `path`, None when there is no such file; E_CONFIG_PARSE when the
    file is a symlink, a pipe, too large, not UTF-8 text or not a valid layer."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise fail("E_CONFIG_PARSE", ref, "the file cannot be read", reason="unreadable") from exc
    try:
        text = read_untrusted_text(path, max_bytes=MAX_LAYER_BYTES)
    except UnsafeFile as exc:
        raise fail(
            "E_CONFIG_PARSE", ref, f"the file {_UNREADABLE[exc.reason]}", reason=exc.reason
        ) from exc
    return parse_layer_text(text, kind, ref, scope_dir)


def _project_layer(folder: Path, kind: FileLayerKind, ref: str) -> LayerDoc | None:
    """`<folder>/.yakiire/yakiire.yaml`; the `.yakiire` folder itself may not be a symlink."""
    marker = folder / YAKIIRE_DIR
    try:
        info = os.lstat(marker)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise fail("E_CONFIG_PARSE", ref, "the folder cannot be read", reason="unreadable") from exc
    if stat.S_ISLNK(info.st_mode):
        raise fail(
            "E_CONFIG_PARSE",
            ref,
            "the .yakiire folder is a symbolic link, which is not followed",
            reason="symlink",
        )
    return read_layer(marker / LAYER_FILE, kind, ref, folder)


def _relative(root: Path, folder: Path) -> str:
    return PurePosixPath(*folder.relative_to(root).parts).as_posix()


def _company_docs(ctx: ResolveContext) -> tuple[LayerDoc, ...]:
    defaults = parse_layer_text(persona.defaults_text(), "persona", "company:defaults.yaml")
    base = replace(defaults, kind="company")
    path = persona.company_file(ctx.marketplace_dir)
    file_doc = None if path is None else read_layer(path, "company", "company:config/company.yaml")
    return (base,) if file_doc is None else (base, file_doc)


def _repo_docs(root: Path | None, cwd: Path) -> tuple[LayerDoc, ...]:
    if root is None:
        return ()
    found: list[LayerDoc | None] = [_project_layer(root, "repo", "repo:.yakiire/yakiire.yaml")]
    for folder in repo_root.dir_chain(root, cwd)[1:]:
        ref = f"dir:{printable(_relative(root, folder))}/{YAKIIRE_DIR}/{LAYER_FILE}"
        found.append(_project_layer(folder, "dir", ref))
    return tuple(doc for doc in found if doc is not None)


def _user_docs(ctx: ResolveContext) -> tuple[LayerDoc, ...]:
    doc = read_layer(ctx.yakiire_home / USER_FILE, "user", f"user:{USER_FILE}")
    return () if doc is None else (doc,)


def _local_docs(root: Path | None, cwd: Path) -> tuple[LayerDoc, ...]:
    folders = [cwd] if root is None else [root, *([cwd] if cwd != root else [])]
    base = cwd if root is None else root
    found: list[LayerDoc | None] = []
    for folder in folders:
        prefix = "" if folder == base else f"{printable(_relative(base, folder))}/"
        found.append(_project_local_doc(folder, f"local:{prefix}{LOCAL_FILE}"))
    return tuple(doc for doc in found if doc is not None)


def _project_local_doc(folder: Path, ref: str) -> LayerDoc | None:
    """`<folder>/.yakiire.local.yaml`, which the repository may have committed: no tier cap."""
    doc = read_layer(folder / LOCAL_FILE, "local", ref, folder)
    if doc is not None and "max_tier" in doc.marketplace:
        raise fail(
            "E_CONFIG_FORBIDDEN_KEY",
            ref,
            "key 'marketplace.max_tier' is not allowed in a project folder: set it in"
            f" {HOME_LOCAL_FILE} in the yakiire home",
            key="marketplace.max_tier",
            kind="local",
        )
    return doc


def _home_local_docs(ctx: ResolveContext) -> tuple[LayerDoc, ...]:
    """`<yakiire home>/local.yaml`: the one file that may cap the marketplace."""
    ref = f"local:{HOME_LOCAL_FILE}"
    doc = read_layer(ctx.yakiire_home / HOME_LOCAL_FILE, "local", ref)
    if doc is None:
        return ()
    for key in _NOT_IN_HOME_LOCAL:
        if getattr(doc, key):
            raise fail(
                "E_CONFIG_FORBIDDEN_KEY",
                ref,
                f"key {key!r} is not allowed: this file holds only version and marketplace",
                key=key,
                kind="local",
            )
    market = doc.marketplace
    if market.get("max_tier") is not None and market.get("name") is None:
        raise fail(
            "E_CONFIG_PARSE",
            ref,
            "marketplace.name: is needed beside max_tier, to say which catalog the cap is for",
            reason="value",
            key="marketplace.name",
        )
    return (doc,)


def _env_docs(env: Mapping[str, str]) -> tuple[LayerDoc, ...]:
    docs: list[LayerDoc] = []
    group = env.get(ENV_GROUP, "").strip()
    if group:
        docs.append(LayerDoc(kind="env", ref=f"env:{ENV_GROUP}", group=group))
    names = tuple(dict.fromkeys(n for n in _ENV_SPLIT.split(env.get(ENV_PERSONAS, "")) if n))
    if names:
        docs.append(LayerDoc(kind="env", ref=f"env:{ENV_PERSONAS}", personas=names))
    return tuple(docs)


def _named_layer(path: Path | None, kind: FileLayerKind, ref: str) -> LayerDoc | None:
    return None if path is None else read_layer(path, kind, ref)


def _persona_doc(ctx: ResolveContext, name: str) -> LayerDoc:
    ref = f"persona:{printable(name)}"
    found = _named_layer(persona.persona_file(ctx.marketplace_dir, name), "persona", ref)
    if found is not None:
        return found
    shipped = persona.builtin_persona_text(name)
    if shipped is not None:
        return parse_layer_text(shipped, "persona", ref)
    raise _unknown("E_UNKNOWN_PERSONA", "persona", name)


def _group_doc(ctx: ResolveContext, name: str) -> LayerDoc:
    ref = f"group:{printable(name)}"
    found = _named_layer(persona.group_file(ctx.marketplace_dir, name), "group", ref)
    if found is None:
        raise _unknown("E_UNKNOWN_GROUP", "group", name)
    return found


def _unknown(code: str, what: str, name: str) -> InstallError:
    shown = shown_key(name)
    return install_error(
        code, f"{what} {shown!r} has no file in the marketplace config", {what: shown}
    )


def _last_group(docs: Sequence[LayerDoc]) -> str | None:
    return next((doc.group for doc in reversed(docs) if doc.group is not None), None)


def load_layers(ctx: ResolveContext) -> tuple[LayerDoc, ...]:
    """Every layer that exists for `ctx`, in the order of spec 5.3 step 3 (the fold's order).

    When a project file replaced the group `user.yaml` names, that group's file is returned too, as
    a `user` document before the group in effect; `merge_layers` folds it into the user-side view
    alone (S03 gate-5). The env variable beats every file, so only the group of the user file can
    be lost.
    """
    cwd = real(ctx.cwd)
    root = repo_root.find_repo_root(cwd)
    company = _company_docs(ctx)
    project = _repo_docs(root, cwd)
    user = _user_docs(ctx)
    local = (*_local_docs(root, cwd), *_home_local_docs(ctx))
    env = _env_docs(ctx.env)
    prepass = (*company, *project, *user, *local, *env)
    own_group = _last_group([d for d in prepass if d.kind in _USER_SIDE_KINDS])
    group = _last_group(prepass)
    names = tuple(dict.fromkeys(n for d in prepass for n in d.personas))
    personas = tuple(_persona_doc(ctx, name) for name in names)
    replaced: tuple[LayerDoc, ...] = ()
    if own_group is not None and own_group != group:
        replaced = (replace(_group_doc(ctx, own_group), kind="user"),)
    groups = () if group is None else (_group_doc(ctx, group),)
    return (*company, *personas, *replaced, *groups, *project, *user, *local, *env)


# --- folding ------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Seen:
    """One plugin or skill as far as the fold has seen it."""

    item: ItemRequest
    version_ref: str | None


def _union[T](first: Sequence[T], second: Sequence[T]) -> tuple[T, ...]:
    return tuple(dict.fromkeys((*first, *second)))


def _union_agents(
    first: tuple[AgentId, ...] | None, second: tuple[AgentId, ...] | None
) -> tuple[AgentId, ...] | None:
    return None if first is None or second is None else _union(first, second)


def _conflict(item: ItemRequest, first: _Seen, ref: str, version: str) -> InstallError:
    first_ref = first.version_ref or ""
    return install_error(
        "E_VERSION_CONFLICT",
        f"{item.kind} {printable(item.name)!r} is pinned to {first.item.version} by "
        f"{printable(first_ref)} and to {version} by {printable(ref)}",
        {
            "kind": item.kind,
            "name": item.name,
            "layers": (first_ref, ref),
            "versions": (first.item.version, version),
        },
    )


def _first_sight(item: ItemRequest, ref: str) -> _Seen:
    pinned = ref if item.version is not None else None
    return _Seen(replace(item, declared_by=(ref,)), pinned)


def _later_sight(seen: _Seen, item: ItemRequest, ref: str) -> _Seen:
    known = seen.item
    version, version_ref = known.version, seen.version_ref
    if item.version is not None:
        if known.version is None:
            version, version_ref = item.version, ref
        elif known.version != item.version:
            raise _conflict(item, seen, ref, item.version)
    marketplace = known.marketplace
    if item.marketplace is not None:
        if marketplace is None:
            marketplace = item.marketplace
        elif marketplace != item.marketplace:
            raise install_error(
                "E_AMBIGUOUS_REF",
                f"{item.kind} {printable(item.name)!r} names two marketplaces: "
                f"{printable(marketplace)} and {printable(item.marketplace)}",
                {"kind": item.kind, "name": item.name},
            )
    declared_by = known.declared_by if ref in known.declared_by else (*known.declared_by, ref)
    merged = replace(
        known,
        marketplace=marketplace,
        version=version,
        agents=_union_agents(known.agents, item.agents),
        declared_by=declared_by,
    )
    return _Seen(merged, version_ref)


def _fold_items(docs: Sequence[LayerDoc], kind: ItemKind) -> tuple[ItemRequest, ...]:
    table: dict[str, _Seen] = {}
    for doc in docs:
        for item in doc.plugins if kind == "plugin" else doc.skills:
            seen = table.get(item.name)
            table[item.name] = (
                _first_sight(item, doc.ref) if seen is None else _later_sight(seen, item, doc.ref)
            )
    return tuple(seen.item for seen in table.values())


def _patched(docs: Sequence[LayerDoc], block: str) -> Mapping[str, object]:
    """The fields of `block` (`marketplace`, `sync` or `mcp`) as the layers set them, last wins."""
    merged: dict[str, object] = {}
    for doc in docs:
        merged = {**merged, **getattr(doc, block)}
    return merged


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _config_sync(fields: Mapping[str, object]) -> SyncConfig:
    interval = fields.get("interval_minutes")
    auto_update = fields.get("auto_update")
    return SyncConfig(
        interval if type(interval) is int else DEFAULT_SYNC_MINUTES,
        auto_update if type(auto_update) is bool else True,
    )


def _config_mcp(fields: Mapping[str, object]) -> McpConfig:
    allow_direct = fields.get("allow_direct")
    return McpConfig(
        _text(fields.get("gateway_url")),
        _text(fields.get("token_env")),
        _text(fields.get("token_file")),
        allow_direct if type(allow_direct) is bool else False,
    )


def _with_always_on(docs: Sequence[LayerDoc], catalog: Catalog) -> tuple[LayerDoc, ...]:
    """`docs` with the catalog's always-on plugins as one company layer after the company files."""
    plugins = tuple(ItemRequest(kind="plugin", name=p.name) for p in catalog.always_on())
    if not plugins:
        return tuple(docs)
    last_company = max((i for i, doc in enumerate(docs) if doc.kind == "company"), default=-1)
    promoted = LayerDoc(kind="company", ref=ALWAYS_ON_REF, plugins=plugins)
    return (*docs[: last_company + 1], promoted, *docs[last_company + 1 :])


def _user_side(docs: Sequence[LayerDoc]) -> tuple[LayerDoc, ...]:
    """Company, user and env documents, and the personas and the group that one of them names."""
    own = [doc for doc in docs if doc.kind in _USER_SIDE_KINDS]
    personas = (f"persona:{printable(name)}" for doc in own for name in doc.personas)
    groups = (f"group:{printable(doc.group)}" for doc in own if doc.group is not None)
    selected = frozenset((*personas, *groups))
    return tuple(doc for doc in docs if doc.kind in _USER_SIDE_KINDS or doc.ref in selected)


def merge_layers(docs: Sequence[LayerDoc], catalog: Catalog | None = None) -> EffectiveConfig:
    """Fold `docs` (in layer order) into one configuration. Pure: no file, no environment.

    With `catalog`, every plugin whose `metadata.tier` is `always-on` joins first, as the layer
    `company:always-on` right after the company files, in catalog order. It reads the tier the
    marketplace declares as it stands: a caller that has a real catalog uses `merge_layers_capped`.
    """
    if catalog is not None:
        docs = _with_always_on(docs, catalog)
    own = _user_side(docs)
    group, own_group = _last_group(docs), _last_group(own)
    if own_group is not None and own_group != group:
        # the replaced group of the user is part of the user-side view and of nothing else
        replaced = f"group:{printable(own_group)}"
        docs = tuple(doc for doc in docs if doc.ref != replaced)
    personas: tuple[str, ...] = ()
    agents: tuple[AgentId, ...] = ()
    for doc in docs:
        personas = _union(personas, doc.personas)
        agents = _union(agents, doc.agents)
    market = _patched(docs, "marketplace")
    return EffectiveConfig(
        group=group,
        personas=personas,
        agents=agents,
        plugins=_fold_items(docs, "plugin"),
        skills=_fold_items(docs, "skill"),
        marketplace=MarketplaceRef(
            _text(market.get("name")),
            _text(market.get("url")),
            _text(market.get("ref")),
            _text(market.get("max_tier")),
        ),
        sync=_config_sync(_patched(docs, "sync")),
        mcp=_config_mcp(_patched(docs, "mcp")),
        user_agents=tuple(dict.fromkeys(a for doc in own for a in doc.agents)),
        user_plugins=_fold_items(own, "plugin"),
        user_skills=_fold_items(own, "skill"),
    )


def merge_layers_capped(
    docs: Sequence[LayerDoc], catalog: Catalog
) -> tuple[EffectiveConfig, Catalog]:
    """Fold `docs` over `catalog` with its tiers capped by the local `marketplace.max_tier` (D-4).

    The cap is read from the LOCAL layers alone (the schema refuses the key in every other kind, and
    a company layer is the marketplace's own word), last layer wins, and it binds only when those
    layers name this very catalog; otherwise the marketplace is not configured here and is capped
    at `external`. The always-on auto-join then runs on the effective tiers.

    Returns the folded configuration and the capped catalog. The caller has to hand that catalog,
    not the one it passed in, to the planner and to `gate.candidate_of`: only its items carry
    effective tiers. Pure: no file, no environment.

    `config.marketplace` is the plain fold of every layer and says what the layers wrote, not what
    bound: with a nameless local block, or a local name that is not this catalog's, its `max_tier`
    can show a value that was NOT applied (the catalog is then `external`). The applied cap is the
    tier of the returned catalog's items, so a caller (display, doctor) must never read
    `config.marketplace.max_tier` as the effective cap. The mismatch only ever fails safe.
    """
    local = _patched([doc for doc in docs if doc.kind == "local"], "marketplace")
    cap = _text(local.get("max_tier")) if _text(local.get("name")) == catalog.name else None
    capped = cap_catalog(catalog, cap)
    return merge_layers(docs, capped), capped

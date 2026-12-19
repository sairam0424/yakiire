"""Persona and group files, the shipped `engineer` persona and the built-in `defaults.yaml`.

A persona is `<mk>/config/personas/<name>.yaml` and a group is `<mk>/config/groups/<name>.yaml`
(`<mk>` is the marketplace copy). The name goes into a path, so it must be a plain lowercase name
(`LAYER_NAME_RE`): `../x` and `a/b` have no file. `engineer` is shipped and asks for nothing beyond
the catalog's always-on items; a file of the same name in the marketplace replaces it.

`defaults.yaml` is the built-in base of the company layer. It is read through `importlib.resources`
(the file ships inside the package), never by a path built from `__file__`.
"""

from importlib.resources import files
from pathlib import Path
from typing import Final

from yakiire.install.layer_schema import LAYER_NAME_RE

CONFIG_DIR: Final = "config"
PERSONA_DIR: Final = "personas"
GROUP_DIR: Final = "groups"
DEFAULTS_RESOURCE: Final = "defaults.yaml"
BUILTIN_PERSONAS: Final = {
    "engineer": "version: 1\ndescription: Engineer, always-on items only\n",
}


def valid_name(name: str) -> bool:
    """True for a name that is safe to put in a file name."""
    return LAYER_NAME_RE.fullmatch(name) is not None


def persona_file(marketplace_dir: Path | None, name: str) -> Path | None:
    """The persona file of `name`, or None when there is no marketplace copy or the name is bad."""
    if marketplace_dir is None or not valid_name(name):
        return None
    return marketplace_dir / CONFIG_DIR / PERSONA_DIR / f"{name}.yaml"


def group_file(marketplace_dir: Path | None, name: str) -> Path | None:
    """The group file of `name`, or None when there is no marketplace copy or the name is bad."""
    if marketplace_dir is None or not valid_name(name):
        return None
    return marketplace_dir / CONFIG_DIR / GROUP_DIR / f"{name}.yaml"


def company_file(marketplace_dir: Path | None) -> Path | None:
    """The company layer file of the marketplace copy, or None without a copy."""
    if marketplace_dir is None:
        return None
    return marketplace_dir / CONFIG_DIR / "company.yaml"


def builtin_persona_text(name: str) -> str | None:
    """The text of a shipped persona, or None."""
    return BUILTIN_PERSONAS.get(name)


def defaults_text() -> str:
    """The text of the built-in `defaults.yaml` of this package."""
    return files("yakiire.install").joinpath(DEFAULTS_RESOURCE).read_text(encoding="utf-8")

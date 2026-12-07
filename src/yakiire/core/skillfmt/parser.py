"""One SKILL.md, found, read, split and loaded (S01 5.2, 4.4).

`parse_text` is the pure core: a decoded text in, a `ParsedSkill` out, no file touched, no
exception for any content (a bad file is a diagnostic). `parse_skill` and `read_stage1` find the
file in a folder and read it, and hand the text to the same core. They raise `SkillIOError` only
when the operating system refuses to list the folder or read the file.

The file is found by the names the directory lists, never by asking whether `SKILL.md` exists: on a
case-insensitive disk that answers yes for `skill.md`. An entry that is not a plain file (a folder,
a pipe) is never opened. A link is followed only when its real path stays inside the skill folder,
and then the resolved path is read; a link that leaves the folder is not read at all. Every read of
the file goes through `core.safeio` (no follow of a last-component link, a size check on the open
descriptor before a byte is read, a cap), so a pipe, `/dev/zero` or a sparse 20 GiB file named
SKILL.md cannot hang or exhaust the run.

Diagnostics carry the rule that reports them and the machine reason: SK-LAY-001 (`missing`,
`lowercase_name`, `not_regular_file`, `escapes_root`), SK-LAY-002 (`file_too_large`, `not_utf8`,
`nul_byte`, `frontmatter_too_large`), SK-FM-001 (the opening delimiter is not line 1: `bom`,
`leading_blank_line`, `leading_whitespace`, `no_opening_delimiter`), SK-FM-002 (`unclosed`) and
SK-FM-003 (from `frontmatter`). A file-level problem is anchored at 1:1. `dir_name` is the base of
the absolute path as it was given, never of the resolved one.

`read_stage1` is the cheap reader behind the always-loaded listing: it reads at most
`STAGE1_READ_BYTES` (the frontmatter limit plus room for the two delimiter lines) and never looks
past them. A prefix that is full and holds no closing line is reported as a frontmatter too large
to read, because it cannot be told from one that closes later.

`spec_errors` is the one function here that goes through the lint engine: it runs the rules tagged
`@spec` on a folder and returns their errors as plain strings, the way the reference validator of
the spec does. The engine imports this module, so the engine is imported inside the function.
"""

import codecs
import errno
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final

from yakiire.core.safeio import UnsafeFile, read_untrusted_bytes, read_untrusted_prefix
from yakiire.core.skillfmt.constants import MAX_FRONTMATTER_BYTES, MAX_SKILL_MD_BYTES
from yakiire.core.skillfmt.errors import SkillIOError
from yakiire.core.skillfmt.frontmatter import as_boolean, load_frontmatter
from yakiire.core.skillfmt.models import Diagnostic, KeyPos, ParsedSkill, Stage1
from yakiire.core.skillfmt.split import FM_FIRST_LINE, split_frontmatter

SKILL_MD: Final = "SKILL.md"
STAGE1_PREFIX_MARGIN: Final = 64  # room for the delimiter lines and a few trailing blanks
STAGE1_READ_BYTES: Final = MAX_FRONTMATTER_BYTES + STAGE1_PREFIX_MARGIN

_SPEC_TAG: Final = "@spec"
_LAYOUT_RULE: Final = "SK-LAY-001"
_CONTENT_RULE: Final = "SK-LAY-002"
_OPENING_RULE: Final = "SK-FM-001"
_CLOSING_RULE: Final = "SK-FM-002"
_DANGLING_ERRNOS: Final = frozenset({errno.ENOENT, errno.ENOTDIR, errno.ELOOP})
_UNREADABLE_FALLBACK: Final = "the file cannot be read"
_CHANGED: Final = "the file changed while it was being read"
_OPENING_PROBLEMS: Final[Mapping[str, tuple[str, str]]] = MappingProxyType(
    {
        "bom": (
            "the file starts with a byte order mark, so it has no frontmatter",
            "save the file as UTF-8 without a byte order mark",
        ),
        "leading_blank_line": (
            "the first line is blank, so the file has no frontmatter",
            "make line 1 exactly ---",
        ),
        "leading_whitespace": (
            "the opening --- line is indented, so the file has no frontmatter",
            "remove the spaces before ---",
        ),
        "no_opening_delimiter": (
            "the file does not start with a --- line, so it has no frontmatter",
            "start the file with a --- line",
        ),
    }
)


@dataclass(frozen=True, slots=True)
class _Origin:
    """Where a parsed text came from: what the `ParsedSkill` records about its file."""

    dir_name: str
    root: Path | None
    real_root: Path | None
    name: str | None


@dataclass(frozen=True, slots=True)
class _Located:
    """The skill file of a folder: its real root, its name on disk, the path to read (None when
    it cannot be used) and the layout diagnostics."""

    real_root: Path
    name: str | None
    path: Path | None
    diagnostics: tuple[Diagnostic, ...]

    def origin(self, skill_dir: Path) -> _Origin:
        return _Origin(_dir_name(skill_dir), skill_dir, self.real_root, self.name)

    def entry(self, skill_dir: Path) -> Path:
        """The path the folder lists the skill file under, as an error message names it."""
        return skill_dir / (self.name or SKILL_MD)


# --- the public readers -----------------------------------------------------------------------


def parse_text(text: str, *, dir_name: str, root: Path | None = None) -> ParsedSkill:
    """The skill that `text` (a whole SKILL.md, already decoded) describes. Never raises."""
    return _from_text(text, _Origin(dir_name, root, None, SKILL_MD))


def parse_skill(skill_dir: Path) -> ParsedSkill:
    """Parse the SKILL.md in `skill_dir`.

    Never raises on content. Raises SkillIOError (exit 2) when the folder cannot be listed or the
    file cannot be read.
    """
    located = _locate(skill_dir)
    origin = located.origin(skill_dir)
    if located.path is None:
        return _skill(origin, diagnostics=located.diagnostics)
    decoded = _decode(_read_whole(located.path, located.entry(skill_dir)), final=True)
    if isinstance(decoded, Diagnostic):
        return _skill(origin, diagnostics=(*located.diagnostics, decoded))
    return _from_text(decoded, origin, earlier=located.diagnostics)


def read_stage1(skill_dir: Path) -> Stage1:
    """The listing fields of the skill (name, description, when_to_use, the invocation switch),
    from at most `STAGE1_READ_BYTES` of the file; the body is never read."""
    located = _locate(skill_dir)
    if located.path is None:
        return Stage1(None, None, None, False, located.diagnostics)
    prefix = _read_prefix(located.path, located.entry(skill_dir))
    full = len(prefix) >= STAGE1_READ_BYTES
    decoded = _decode(prefix, final=not full)
    if isinstance(decoded, Diagnostic):
        return Stage1(None, None, None, False, (*located.diagnostics, decoded))
    parsed = _from_text(
        decoded, located.origin(skill_dir), earlier=located.diagnostics, truncated=full
    )
    values = parsed.frontmatter or {}
    return Stage1(
        _text_value(values.get("name")),
        _text_value(values.get("description")),
        _text_value(values.get("when_to_use")),
        as_boolean(values.get("disable-model-invocation")) is True,
        parsed.diagnostics,
    )


def read_stage2(parsed: ParsedSkill) -> str:
    """The body of the skill (stage 2); empty when the body could not be located."""
    return parsed.body or ""


def spec_errors(skill_dir: Path) -> list[str]:
    """The errors of the Agent Skills spec in the skill of `skill_dir`; an empty list is valid.

    The rules tagged `@spec` run through the lint engine, and each of their error findings gives
    one string, `<rule id>: <message>`, in the order of the report. A warning of those rules and an
    error of any other rule are not spec errors. Raises SkillIOError (exit 2) when the folder
    cannot be listed or the file cannot be read, as `parse_skill` does.
    """
    # The engine imports this module, so it is imported here and not at the top.
    from yakiire.core.lint.engine import lint_skill
    from yakiire.core.lint.models import LintContext

    parsed = parse_skill(skill_dir)
    ctx = LintContext(select=(_SPEC_TAG,), cwd=Path(os.sep))
    result = lint_skill(parsed, ctx, display=parsed.dir_name)
    return [
        f"{item.rule_id}: {item.message}" for item in result.findings if item.severity == "error"
    ]


def _text_value(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _dir_name(skill_dir: Path) -> str:
    return os.path.basename(os.path.abspath(skill_dir))


# --- finding the file -------------------------------------------------------------------------


def _locate(skill_dir: Path) -> _Located:
    """The SKILL.md of `skill_dir` by the names the directory lists, and whether it may be read."""
    real_root = Path(os.path.realpath(skill_dir))
    name = _listed_name(skill_dir)
    if name is None:
        return _Located(real_root, None, None, (_missing(),))
    path, problem = _readable_path(skill_dir / name, real_root)
    if problem is not None:
        return _Located(real_root, name, None, (problem,))
    notes = () if name == SKILL_MD else (_misnamed(name),)
    return _Located(real_root, name, path, notes)


def _listed_name(skill_dir: Path) -> str | None:
    """`SKILL.md` if the folder lists it, else the first listed spelling of the name, else None."""
    try:
        with os.scandir(skill_dir) as entries:
            spellings = sorted(e.name for e in entries if e.name.casefold() == SKILL_MD.casefold())
    except OSError as error:
        raise SkillIOError(skill_dir, error.strerror or type(error).__name__) from error
    if SKILL_MD in spellings:
        return SKILL_MD
    return spellings[0] if spellings else None


def _readable_path(entry: Path, real_root: Path) -> tuple[Path | None, Diagnostic | None]:
    """The path to read for the directory entry `entry`, or the layout problem that rules it out."""
    try:
        mode = os.lstat(entry).st_mode
    except OSError as error:
        raise SkillIOError(entry, error.strerror or type(error).__name__) from error
    if stat.S_ISREG(mode):
        return entry, None
    if stat.S_ISLNK(mode):
        return _followed(entry, real_root)
    return None, _not_regular()


def _followed(entry: Path, real_root: Path) -> tuple[Path | None, Diagnostic | None]:
    """A link is read only if it ends at a plain file inside the folder; the resolved path is
    what gets read, so nothing outside the folder is ever opened."""
    target = Path(os.path.realpath(entry))
    if not target.is_relative_to(real_root):
        return None, _escapes_root()
    try:
        mode = os.stat(target).st_mode
    except OSError as error:
        if error.errno in _DANGLING_ERRNOS:
            return None, _not_regular()
        raise SkillIOError(entry, error.strerror or type(error).__name__) from error
    return (target, None) if stat.S_ISREG(mode) else (None, _not_regular())


# --- reading and decoding ---------------------------------------------------------------------


def _read_whole(path: Path, shown: Path) -> bytes | Diagnostic:
    try:
        return read_untrusted_bytes(path, max_bytes=MAX_SKILL_MD_BYTES)
    except UnsafeFile as error:
        return _refused(error, shown)


def _read_prefix(path: Path, shown: Path) -> bytes:
    try:
        return read_untrusted_prefix(path, n=STAGE1_READ_BYTES)
    except UnsafeFile as error:
        refusal = _refused(error, shown)
        raise SkillIOError(shown, refusal.message) from error


def _refused(error: UnsafeFile, shown: Path) -> Diagnostic:
    """The diagnostic for a file `core.safeio` refused; an OS-level failure is raised instead."""
    if error.reason == "too_large":
        return _file_too_large()
    if error.reason in ("not_regular", "symlink"):
        return _not_regular()
    if error.reason == "changed":
        raise SkillIOError(shown, _CHANGED) from error
    cause = error.__cause__
    detail = cause.strerror if isinstance(cause, OSError) else None
    raise SkillIOError(shown, detail or _UNREADABLE_FALLBACK) from error


def _decode(data: bytes | Diagnostic, *, final: bool) -> str | Diagnostic:
    """Strict UTF-8. With `final` false the bytes end where the file goes on, so a character cut
    in half at the end is left out instead of being an error."""
    if isinstance(data, Diagnostic):
        return data
    try:
        return codecs.getincrementaldecoder("utf-8")().decode(data, final=final)
    except UnicodeDecodeError:
        return _nul_byte() if b"\x00" in data else _not_utf8()


# --- from text to a parsed skill --------------------------------------------------------------


def _from_text(
    text: str,
    origin: _Origin,
    *,
    earlier: tuple[Diagnostic, ...] = (),
    truncated: bool = False,
) -> ParsedSkill:
    """Split `text`, load its frontmatter and collect every diagnostic. `truncated` says that
    `text` is only the start of a longer file."""
    if "\x00" in text:
        return _skill(origin, diagnostics=(*earlier, _nul_byte()))
    normalized = text.replace("\r\n", "\n")
    parts = split_frontmatter(normalized)
    if parts.status == "unclosed":
        problem = _frontmatter_too_large() if truncated else _unclosed()
        return _skill(origin, text=normalized, diagnostics=(*earlier, problem))
    if parts.status in _OPENING_PROBLEMS:
        problem = _opening_problem(parts.status)
        return _skill(origin, text=normalized, diagnostics=(*earlier, problem))
    if parts.status == "too_large":
        return _skill(
            origin,
            text=normalized,
            fm_last_line=parts.fm_last_line,
            body=parts.body_text,
            body_first_line=parts.body_first_line,
            diagnostics=(*earlier, _frontmatter_too_large()),
        )
    loaded = load_frontmatter(parts.fm_text, parts.fm_first_line)
    return _skill(
        origin,
        text=normalized,
        fm_last_line=parts.fm_last_line,
        frontmatter=loaded.mapping,
        key_pos=loaded.key_pos,
        body=parts.body_text,
        body_first_line=parts.body_first_line,
        diagnostics=(*earlier, *loaded.diagnostics),
    )


def _skill(
    origin: _Origin,
    *,
    text: str = "",
    fm_last_line: int | None = None,
    frontmatter: Mapping[str, object] | None = None,
    key_pos: Mapping[str, KeyPos] | None = None,
    body: str | None = None,
    body_first_line: int | None = None,
    diagnostics: tuple[Diagnostic, ...] = (),
) -> ParsedSkill:
    return ParsedSkill(
        root=origin.root,
        real_root=origin.real_root,
        dir_name=origin.dir_name,
        skill_md_name=origin.name,
        text=text,
        fm_first_line=FM_FIRST_LINE,
        fm_last_line=fm_last_line,
        frontmatter=frontmatter,
        key_pos={} if key_pos is None else key_pos,
        body=body,
        body_first_line=body_first_line,
        diagnostics=diagnostics,
    )


# --- the diagnostics this module reports ------------------------------------------------------


def _layout(
    reason: str, message: str, hint: str, data: Mapping[str, object] | None = None
) -> Diagnostic:
    return Diagnostic(_LAYOUT_RULE, reason, message, 1, 1, hint, data or {})


def _content(reason: str, message: str, data: Mapping[str, object] | None = None) -> Diagnostic:
    return Diagnostic(_CONTENT_RULE, reason, message, 1, 1, None, data or {})


def _missing() -> Diagnostic:
    return _layout(
        "missing", "the skill folder has no SKILL.md", "add a file named SKILL.md, in capitals"
    )


def _misnamed(name: str) -> Diagnostic:
    return _layout(
        "lowercase_name",
        "the skill file must be named SKILL.md, in capitals",
        f"rename {name} to SKILL.md",
        {"name": name},
    )


def _not_regular() -> Diagnostic:
    return _layout(
        "not_regular_file",
        "SKILL.md is not a regular file",
        "make SKILL.md a plain file, or a link to one inside the skill folder",
    )


def _escapes_root() -> Diagnostic:
    return _layout(
        "escapes_root",
        "SKILL.md is a link that leads outside the skill folder",
        "copy the file into the skill folder instead of linking to it",
    )


def _file_too_large() -> Diagnostic:
    return _content(
        "file_too_large",
        f"SKILL.md is larger than {MAX_SKILL_MD_BYTES:,} bytes",
        {"limit": MAX_SKILL_MD_BYTES},
    )


def _not_utf8() -> Diagnostic:
    return _content("not_utf8", "SKILL.md is not valid UTF-8")


def _nul_byte() -> Diagnostic:
    return _content("nul_byte", "SKILL.md contains a NUL byte")


def _frontmatter_too_large() -> Diagnostic:
    return _content(
        "frontmatter_too_large",
        f"the frontmatter is larger than {MAX_FRONTMATTER_BYTES:,} bytes",
        {"limit": MAX_FRONTMATTER_BYTES},
    )


def _opening_problem(reason: str) -> Diagnostic:
    message, hint = _OPENING_PROBLEMS[reason]
    return Diagnostic(_OPENING_RULE, reason, message, 1, 1, hint)


def _unclosed() -> Diagnostic:
    return Diagnostic(
        _CLOSING_RULE,
        "unclosed",
        "the frontmatter is never closed: no --- line follows it",
        1,
        1,
        "close the frontmatter with a --- line",
    )

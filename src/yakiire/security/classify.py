"""What a file in a skill folder is, decided from its name, its first bytes and its size (S12 5.2).

Four answers (`FileClass.kind`):

- `text`: a file to be read and scanned. It is an executable component (surface `code`) when its
  extension is a code extension, when any execute bit is set, or when it starts with `#!`; else a
  configuration file (`config`) by extension; else an `instruction`.
- `asset_ok`: an image or a PDF by its magic number. It is not inspected. An executable component
  is never an allowed asset: a `.sh` that starts like a PNG is a script with something wrong in it.
- `asset_bad`: a known-bad binary or archive (ELF, Mach-O, PE, zip family, gzip, bzip2, xz, 7z,
  tar, `.pyc`, any path with a `__pycache__` component). The plan's rule is the component, so the
  last one counts too: a file that is itself named `__pycache__` is reported like one below such a
  folder and is not read as text. It counts as scanned (SCAN-AST-002) and is never opened,
  decompressed or read further.
- `unscannable`: too large, not UTF-8 text, or holding a NUL byte (SCAN-AST-004, the scan is then
  incomplete). `token` says which.

The decision is made from the first `HEAD_BYTES` bytes, so a file is judged without being read in
full. Names are compared case-insensitively, because a case-insensitive filesystem loads `RUN.PY`
as `run.py`. `classify` never raises. Standard library only.

Size and assets, a point the plan leaves open: it says a file over the limit (8 MiB) is
`file_too_large` without being read, and it does not say what an allowed asset over the limit is.
Decision: an allowed asset (png, jpeg, gif, webp, pdf) is judged by its magic head alone, whatever
its size, and stays `asset_ok` above the limit (it is never read, so its size costs the scan
nothing); the size rule is the rule for the files that would be read as text (text, code,
configuration, unknown). A known-bad name or magic is judged before the size too. So the caller
reads the head of every file, also one over the limit, and never reads more of an asset than that
head; for an over-limit file whose head it did not read (an empty head) the size alone decides and
the file is `file_too_large`.
"""

import codecs
from dataclasses import dataclass
from typing import Final, Literal

from yakiire.security.models import Surface

type Kind = Literal["text", "asset_ok", "asset_bad", "unscannable"]

HEAD_BYTES: Final = 512

CODE_EXTENSIONS: Final = frozenset(
    {
        ".py",
        ".sh",
        ".bash",
        ".zsh",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".rb",
        ".pl",
        ".ps1",
        ".bat",
        ".cmd",
        ".lua",
        ".php",
    }
)
CONFIG_EXTENSIONS: Final = frozenset({".json", ".jsonc", ".yaml", ".yml", ".toml"})

_SHEBANG: Final = b"#!"
_PYCACHE: Final = "__pycache__"
_PYC_EXTENSION: Final = ".pyc"
_TAR_OFFSET: Final = 257
_TAR_MARKER: Final = b"ustar"
_RIFF: Final = b"RIFF"
_WEBP: Final = b"WEBP"
_WEBP_OFFSET: Final = 8

# (token, magic number at offset 0), in the order they are tried; the tar marker is at offset 257.
_KNOWN_BAD_MAGIC: Final[tuple[tuple[str, bytes], ...]] = (
    ("elf", b"\x7fELF"),
    ("macho", b"\xfe\xed\xfa\xce"),
    ("macho", b"\xfe\xed\xfa\xcf"),
    ("macho", b"\xcf\xfa\xed\xfe"),
    ("macho", b"\xce\xfa\xed\xfe"),
    ("macho", b"\xca\xfe\xba\xbe"),
    ("pe", b"MZ"),
    ("zip", b"PK\x03\x04"),
    ("gzip", b"\x1f\x8b"),
    ("bzip2", b"BZh"),
    ("xz", b"\xfd7zXZ\x00"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
)
_ASSET_MAGIC: Final[tuple[bytes, ...]] = (
    b"\x89PNG",
    b"\xff\xd8\xff",
    b"GIF8",
    b"%PDF-",
)


@dataclass(frozen=True, slots=True)
class FileClass:
    """The verdict on one file: its kind, the surface its findings belong to, whether it is an
    executable component, and a token that says why for the two kinds that are reported."""

    kind: Kind
    surface: Surface
    executable: bool
    token: str | None


def classify(
    rel: str, head: bytes, size: int, mode_executable: bool, max_file_bytes: int
) -> FileClass:
    """Classify the file `rel` (a forward-slash path) from its first bytes, size and mode.

    `head` is the first `HEAD_BYTES` bytes of the file, or empty when it was not read;
    `mode_executable` is whether any execute bit is set; `max_file_bytes` is the largest file that
    is scanned as text.
    """
    executable = _is_executable_component(rel, head, mode_executable)
    token = _known_bad_name(rel) or _known_bad_magic(head)
    if token is not None:
        return FileClass("asset_bad", "asset", executable, token)
    if not executable and _is_allowed_asset(head):
        return FileClass("asset_ok", "asset", False, None)
    defect = "file_too_large" if size > max_file_bytes else _text_defect(head, size)
    if defect is not None:
        return FileClass("unscannable", "asset", executable, defect)
    return FileClass("text", _text_surface(rel, executable), executable, None)


def _extension(rel: str) -> str:
    """The case-folded text from the last dot of `rel` (`.sh` has one), or none.

    A dot in a folder name gives a text with a slash in it, which no table lists, so only the dot
    of the file's own name can ever match one.
    """
    dot = rel.rfind(".")
    return rel[dot:].casefold() if dot >= 0 else ""


def _is_executable_component(rel: str, head: bytes, mode_executable: bool) -> bool:
    return mode_executable or head.startswith(_SHEBANG) or _extension(rel) in CODE_EXTENSIONS


def _text_surface(rel: str, executable: bool) -> Surface:
    if executable:
        return "code"
    return "config" if _extension(rel) in CONFIG_EXTENSIONS else "instruction"


def _known_bad_name(rel: str) -> str | None:
    if any(part.casefold() == _PYCACHE for part in rel.split("/")):
        return "pycache"
    return "pyc" if _extension(rel) == _PYC_EXTENSION else None


def _known_bad_magic(head: bytes) -> str | None:
    for token, magic in _KNOWN_BAD_MAGIC:
        if head.startswith(magic):
            return token
    if head[_TAR_OFFSET : _TAR_OFFSET + len(_TAR_MARKER)] == _TAR_MARKER:
        return "tar"
    return None


def _is_allowed_asset(head: bytes) -> bool:
    if any(head.startswith(magic) for magic in _ASSET_MAGIC):
        return True
    return head.startswith(_RIFF) and head[_WEBP_OFFSET : _WEBP_OFFSET + len(_WEBP)] == _WEBP


def _text_defect(head: bytes, size: int) -> str | None:
    """Why the head cannot start a UTF-8 text file, or None.

    A character cut off by the end of the head is not a defect when more of the file follows.
    """
    if b"\x00" in head:
        return "contains_nul"
    decoder = codecs.getincrementaldecoder("utf-8")()
    try:
        decoder.decode(head, final=size <= len(head))
    except UnicodeDecodeError:
        return "not_utf8"
    return None

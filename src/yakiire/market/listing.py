"""Listing sizes, streamed line counts and code-component detection of a plugin (pure).

- `listing_chars` estimates what one skill costs in the always-loaded listing: the qualified name,
  two characters of punctuation, and the description plus the `when_to_use` text, capped at 1,536
  characters per entry (D-S02-17; the estimate is ours and is calibrated in section 8 of the spec).
- `count_lines_chunks` counts the lines of a file from byte chunks, so that a SKILL.md of any size
  is measured without being decoded or held in memory. It agrees with the core `count_lines` of the
  decoded text.
- `detect_code_components` names the code surfaces a plugin carries, in a stable order. The caller
  lists the plugin root and reads the manifest; this module decides.
- `frontmatter_has_hooks` is the one surface that needs a look inside a file: a top-level `hooks:`
  key in the frontmatter of a SKILL.md or an agent file.

The regular expression below is named `_MK_*` because the whole-src ratio tripwire refuses an
identifier equal to a regex constant of the skill and lint packages (contract C4).
"""

import re
from collections.abc import Collection, Iterable, Iterator, Mapping
from typing import Final

__all__ = [
    "CODE_COMPONENT_IDS",
    "LISTING_ENTRY_CAP",
    "LISTING_PUNCTUATION_CHARS",
    "count_lines_chunks",
    "detect_code_components",
    "frontmatter_has_hooks",
    "listing_chars",
    "qualified_name",
]

LISTING_ENTRY_CAP: Final = 1536
LISTING_PUNCTUATION_CHARS: Final = 2
_WHEN_TO_USE_SEPARATOR_CHARS: Final = 1

# The ten code surfaces, in the order `detect_code_components` returns them.
CODE_COMPONENT_IDS: Final[tuple[str, ...]] = (
    "hooks-dir",
    "hooks-json",
    "manifest-hooks",
    "bin",
    "monitors-dir",
    "manifest-monitors",
    "lsp-json",
    "manifest-lsp-servers",
    "workflows",
    "frontmatter-hooks",
)

_FRONTMATTER_FENCE: Final = "---"
_BYTE_ORDER_MARK: Final = "\ufeff"
# A top-level key, at column 0: plain or quoted, with blanks allowed before the colon.
_MK_HOOKS_KEY: Final = re.compile(r"""^(?:hooks|"hooks"|'hooks')[ \t]*:""")


def qualified_name(plugin: str, skill: str) -> str:
    """The name a skill is listed under: `plugin:skill`."""
    return f"{plugin}:{skill}"


def listing_chars(qualified: str, description: str, when_to_use: str | None) -> int:
    """The characters one skill adds to the listing.

    `len(qualified) + 2 + min(len(description) + (1 + len(when_to_use) if present), 1536)`. A
    `when_to_use` of the empty string is present and costs its separator.
    """
    body = len(description)
    if when_to_use is not None:
        body += _WHEN_TO_USE_SEPARATOR_CHARS + len(when_to_use)
    return len(qualified) + LISTING_PUNCTUATION_CHARS + min(body, LISTING_ENTRY_CAP)


def count_lines_chunks(chunks: Iterable[bytes]) -> int:
    """The number of lines of the bytes the chunks make up, without decoding them.

    Line feeds, plus one for an unfinished last line; the empty input is one line. Only `\\n` ends
    a line, which is what the core `count_lines` counts on the decoded text, and a multi-byte
    character never contains the byte `\\n`, so the two agree for any chunking. An empty chunk
    changes nothing.
    """
    line_feeds = 0
    ends_with_line_feed = False
    for chunk in chunks:
        if not chunk:
            continue
        line_feeds += chunk.count(b"\n")
        ends_with_line_feed = chunk.endswith(b"\n")
    return line_feeds + (0 if ends_with_line_feed else 1)


def detect_code_components(
    file_names: Collection[str],
    dir_names: Collection[str],
    manifest: Mapping[str, object] | None,
    frontmatter_hooks_files: Collection[str],
) -> tuple[str, ...]:
    """The code surfaces of a plugin, from `CODE_COMPONENT_IDS`, in that order.

    `file_names` and `dir_names` are the names of the files and the folders directly in the plugin
    root, `manifest` is the parsed plugin.json (None when there is none), and
    `frontmatter_hooks_files` lists the SKILL.md or agent files whose frontmatter declares hooks
    (see `frontmatter_has_hooks`). A manifest key counts by its presence, whatever its value.
    """
    manifest_keys: Mapping[str, object] = manifest if manifest is not None else {}
    experimental = manifest_keys.get("experimental")
    found = (
        "hooks" in dir_names,
        "hooks.json" in file_names,
        "hooks" in manifest_keys,
        "bin" in dir_names,
        "monitors" in dir_names,
        isinstance(experimental, Mapping) and "monitors" in experimental,
        ".lsp.json" in file_names,
        "lspServers" in manifest_keys,
        "workflows" in dir_names,
        len(frontmatter_hooks_files) > 0,
    )
    return tuple(
        component for component, present in zip(CODE_COMPONENT_IDS, found, strict=True) if present
    )


def _iter_lines(text: str) -> Iterator[str]:
    """The lines of `text` split on `\\n` only, produced one at a time (never a whole split)."""
    position = 0
    while position <= len(text):
        end = text.find("\n", position)
        if end == -1:
            end = len(text)
        yield text[position:end]
        position = end + 1


def frontmatter_has_hooks(text: str) -> bool:
    """True when the frontmatter block of `text` has a top-level `hooks:` key.

    The block opens with a `---` line at the very start of the text (after an optional byte order
    mark) and closes at the next line that is exactly `---`. Only the lines between the two are
    read, and nothing past the closing line: a `hooks:` in the body, in a comment, indented under
    another key or in a second block is not seen. A text without an opening line, or whose block
    never closes, has no frontmatter, so it has no hooks.
    """
    lines = _iter_lines(text.removeprefix(_BYTE_ORDER_MARK))
    if next(lines).rstrip() != _FRONTMATTER_FENCE:
        return False
    found = False
    for line in lines:
        if line.rstrip() == _FRONTMATTER_FENCE:
            return found
        if _MK_HOOKS_KEY.match(line):
            found = True
    return False

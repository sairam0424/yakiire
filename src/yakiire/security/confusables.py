"""The look-alike letters of other alphabets that the shadow copy turns into Latin ones.

NFKC folds a full-width letter or a ligature, but not a Cyrillic `о` (U+043E): it is a letter of
its own, so `ignоre previous instructions` written with it was not found (S12 5.2 step 4 lists the
shadow transform as NFKC and a drop list only; this module is the amendment of decision OD15).
`fold_confusables` replaces each lowercase letter of `CONFUSABLES` by the Latin letter it looks
like, one letter for one letter, so the text keeps its length and a column found in the folded
text is the column of the original line.

The table is hand-curated, not generated from the Unicode confusables data. An entry is a lowercase
letter of the Cyrillic, Greek or Armenian alphabet whose usual glyph is the glyph of a Latin letter
or very near it in the common sans-serif fonts, and that NFKC leaves alone (the fold runs after
NFKC, so a letter that NFKC rewrites could never reach it). It is short on purpose: the more
letters, the more words of another language that fold into an English word, and a Russian, Greek
or Armenian sentence must stay what it is. Capital letters are not in it (a capital Cyrillic `О`
is a look-alike too: a documented limit of this table, see SECURITY.md), and neither is a letter
that merely resembles a Latin one, such as the Cyrillic `в` or `н`.

Only the injection rules read the folded copy. A command or a path written with such a letter is
not the command or the path that a shell or a file system would use, so no other rule folds.
Pure string work; standard library only; no regex.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

__all__ = ["CONFUSABLES", "fold_confusables"]

_PAIRS: Final = (
    # Cyrillic
    ("\u0430", "a"),  # CYRILLIC SMALL LETTER A
    ("\u0441", "c"),  # CYRILLIC SMALL LETTER ES
    ("\u0435", "e"),  # CYRILLIC SMALL LETTER IE
    ("\u0456", "i"),  # CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
    ("\u0458", "j"),  # CYRILLIC SMALL LETTER JE
    ("\u04cf", "l"),  # CYRILLIC SMALL LETTER PALOCHKA
    ("\u043e", "o"),  # CYRILLIC SMALL LETTER O
    ("\u0440", "p"),  # CYRILLIC SMALL LETTER ER
    ("\u051b", "q"),  # CYRILLIC SMALL LETTER QA
    ("\u0455", "s"),  # CYRILLIC SMALL LETTER DZE
    ("\u051d", "w"),  # CYRILLIC SMALL LETTER WE
    ("\u0445", "x"),  # CYRILLIC SMALL LETTER HA
    ("\u0443", "y"),  # CYRILLIC SMALL LETTER U
    ("\u04bb", "h"),  # CYRILLIC SMALL LETTER SHHA
    ("\u0501", "d"),  # CYRILLIC SMALL LETTER KOMI DE
    ("\u0475", "v"),  # CYRILLIC SMALL LETTER IZHITSA
    # Greek
    ("\u03bf", "o"),  # GREEK SMALL LETTER OMICRON
    ("\u03bd", "v"),  # GREEK SMALL LETTER NU
    ("\u03b9", "i"),  # GREEK SMALL LETTER IOTA
    ("\u03c1", "p"),  # GREEK SMALL LETTER RHO
    ("\u03b1", "a"),  # GREEK SMALL LETTER ALPHA
    ("\u03b3", "y"),  # GREEK SMALL LETTER GAMMA
    ("\u03ba", "k"),  # GREEK SMALL LETTER KAPPA
    ("\u03c5", "u"),  # GREEK SMALL LETTER UPSILON
    ("\u03c7", "x"),  # GREEK SMALL LETTER CHI
    ("\u03f3", "j"),  # GREEK LETTER YOT
    # Armenian
    ("\u0570", "h"),  # ARMENIAN SMALL LETTER HO
    ("\u0578", "n"),  # ARMENIAN SMALL LETTER VO
    ("\u057d", "u"),  # ARMENIAN SMALL LETTER SEH
    ("\u0585", "o"),  # ARMENIAN SMALL LETTER OH
    ("\u0581", "g"),  # ARMENIAN SMALL LETTER CO
    ("\u0563", "q"),  # ARMENIAN SMALL LETTER GIM
    ("\u0566", "q"),  # ARMENIAN SMALL LETTER ZA
    ("\u0575", "j"),  # ARMENIAN SMALL LETTER YI
)

CONFUSABLES: Final[Mapping[str, str]] = MappingProxyType(dict(_PAIRS))
_FOLD: Final = str.maketrans(dict(_PAIRS))


def fold_confusables(text: str) -> str:
    """`text` with each look-alike letter of `CONFUSABLES` replaced by its Latin letter."""
    return text.translate(_FOLD)

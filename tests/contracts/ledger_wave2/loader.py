"""Reads the wave-2 ledger rows of the four lanes for `test_docs_ledger.py`.

Each lane (s02, s03, s05, s12) owns one `<lane>_tokens` and one `<lane>_numbers` module in this
package. A `_tokens` module exposes `TOKENS` and a `_numbers` module exposes `NUMBERS`: a mapping
from the name of a document (`README.md`, `CHANGELOG.md`, `SECURITY.md`) to a tuple of rows
(`Entry` for tokens, `NumberEntry` for numbers). A document that a module has no key for gets no
rows from it.

A module that is not on disk is skipped, so a lane that has not added its modules yet costs nothing.
A module that is on disk is imported, and what is wrong with it (a missing table, a table that is
not a mapping, a row of the wrong type) raises and names the module: a ledger that quietly lost the
rows of a lane could not fail.

Which module holds a row: the row of a paragraph that already has an `Entry` in the older ledger
files is edited in those files. The `Entry` of a NEW paragraph goes into the `s12_*` modules (or the
module of the lane that adds the paragraph), because two entries must not claim one paragraph.
"""

import importlib
import importlib.util
from collections.abc import Mapping, Sequence
from typing import Final

from tests.contracts.test_docs_ledger_support import Entry, NumberEntry

PACKAGE: Final = "tests.contracts.ledger_wave2"
LANES: Final = ("s02", "s03", "s05", "s12")
TOKEN_MODULES: Final = tuple(f"{PACKAGE}.{lane}_tokens" for lane in LANES)
NUMBER_MODULES: Final = tuple(f"{PACKAGE}.{lane}_numbers" for lane in LANES)
TOKEN_TABLE: Final = "TOKENS"
NUMBER_TABLE: Final = "NUMBERS"


def _is_on_disk(name: str) -> bool:
    """True when `find_spec` finds the module; a missing module or parent is not an error."""
    try:
        return importlib.util.find_spec(name) is not None
    except ModuleNotFoundError as error:
        missing = error.name
        if missing is not None and (name == missing or name.startswith(f"{missing}.")):
            return False
        raise


def _rows_of[Row](
    module_name: str, table_name: str, document: str, row_type: type[Row]
) -> tuple[Row, ...]:
    """The rows that one module holds for `document`; the module must be on disk."""
    module = importlib.import_module(module_name)
    if not hasattr(module, table_name):
        raise AttributeError(f"{module_name} has no {table_name} table")
    table = getattr(module, table_name)
    if not isinstance(table, Mapping):
        raise TypeError(f"{module_name}.{table_name} is not a mapping from a document to rows")
    found = table.get(document, ())
    if not isinstance(found, tuple):
        raise TypeError(f"{module_name}.{table_name}[{document!r}] is not a tuple of rows")
    rows: list[Row] = []
    for row in found:
        if not isinstance(row, row_type):
            raise TypeError(
                f"{module_name}.{table_name}[{document!r}] holds a {type(row).__name__}, "
                f"not a {row_type.__name__}"
            )
        rows.append(row)
    return tuple(rows)


def _collect[Row](
    document: str,
    modules: Sequence[str],
    table_name: str,
    row_type: type[Row],
) -> tuple[Row, ...]:
    rows: list[Row] = []
    for name in modules:
        if _is_on_disk(name):
            rows.extend(_rows_of(name, table_name, document, row_type))
    return tuple(rows)


def wave2_tokens(document: str, modules: Sequence[str] = TOKEN_MODULES) -> tuple[Entry, ...]:
    """The token rows (`Entry`) that the wave-2 modules hold for `document`, in module order."""
    return _collect(document, modules, TOKEN_TABLE, Entry)


def wave2_numbers(
    document: str, modules: Sequence[str] = NUMBER_MODULES
) -> tuple[NumberEntry, ...]:
    """The number rows (`NumberEntry`) that the wave-2 modules hold for `document`, in order."""
    return _collect(document, modules, NUMBER_TABLE, NumberEntry)

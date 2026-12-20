"""The installer of the scan extension: what the root command puts into `ctx.obj`.

`scan skill` and `scan plugin` reach the supply-chain code only through the seam of
`yakiire.security.extension`: they read `ctx.obj` with `extension_from` and never import this
package. This module is what fills `ctx.obj`. The root callback calls `context_for` once, when the
sub-command is `scan`, and stores the answer. Every other command never imports this module.

`context_for(existing)` returns a NEW dict: a copy of `existing` when that is a Mapping (anything
else is dropped) and, under `EXTENSION_KEY`, a `LazyScanExtension`. A value already stored under
that key is kept, so a caller that injected its own extension (a test, an embedder) is not
overwritten. The input is never changed.

`LazyScanExtension` is the value stored. It holds a factory and builds the real extension on its
first `prepare` or `finish`, once, then delegates every call to it. So the cost of the real
extension (the home check, the ledger reader, the store, the outside scanner) is paid only by a
scan that asked for an option which needs it; the root callback stays cheap, and a scan with every
new option off never builds anything. A factory that cannot be imported is the same answer as no
extension at all: `ExtensionUnavailable` (exit 2), so the option that was asked for fails closed
instead of being dropped. Any other exception of the factory is a bug and propagates.

`default_factory` imports `yakiire.supplychain.cli_scan_ext` and calls `make_extension()`; that
import is the only one of this package here, and it sits inside the function. The runtime imports
of this module are the standard library and `yakiire.security.extension`, so importing it loads no
ledger, store, output writer, home check, baseline reader, outside-scanner adapter, `core.proc` or
database library. Nothing here reads the environment, the yakiire home or the disk.
"""

from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING

from yakiire.security.extension import EXTENSION_KEY, ExtensionUnavailable, extension_from

if TYPE_CHECKING:  # names for the type checker only: no runtime edge to these modules
    from pathlib import Path

    from yakiire.security.extension import (
        Finished,
        Kind,
        Prepared,
        ScanExtension,
        ScanExtras,
    )
    from yakiire.security.models import ScanResult

__all__ = ["LazyScanExtension", "context_for", "default_factory"]


class LazyScanExtension:
    """A `ScanExtension` that builds the real one on first use and then delegates to it."""

    __slots__ = ("_built", "_factory")

    def __init__(self, factory: "Callable[[], ScanExtension]") -> None:
        self._factory = factory
        self._built: ScanExtension | None = None

    def prepare(self, extras: "ScanExtras", *, ruleset_version: str) -> "Prepared":
        return self._extension().prepare(extras, ruleset_version=ruleset_version)

    def finish(
        self,
        extras: "ScanExtras",
        prepared: "Prepared",
        results: "Sequence[ScanResult]",
        *,
        folders: "Sequence[Path]",
        rendered: str,
        exit_code: int,
        target_kind: "Kind",
    ) -> "Finished":
        return self._extension().finish(
            extras,
            prepared,
            results,
            folders=folders,
            rendered=rendered,
            exit_code=exit_code,
            target_kind=target_kind,
        )

    def _extension(self) -> "ScanExtension":
        """The real extension: built by the first call, kept for every later one.

        What the factory returns goes through the seam's own check, so a factory that answers None
        or something without `prepare` and `finish` is `ExtensionUnavailable` too, and the cache
        never holds a value that cannot work.
        """
        if self._built is None:
            try:
                built = self._factory()
            except ImportError as error:
                raise ExtensionUnavailable from error
            self._built = extension_from({EXTENSION_KEY: built})
        return self._built


def default_factory() -> "ScanExtension":
    """The real extension of the supplychain package (imported here, on the first use)."""
    from yakiire.supplychain.cli_scan_ext import make_extension

    return make_extension()


def context_for(
    existing: object = None,
    *,
    factory: "Callable[[], ScanExtension]" = default_factory,
) -> dict[str, object]:
    """A new `ctx.obj`: `existing` (a Mapping, else nothing) plus the lazy extension.

    A value already stored under `EXTENSION_KEY` wins. `existing` itself is not changed.
    """
    context: dict[str, object] = dict(existing) if isinstance(existing, Mapping) else {}
    if EXTENSION_KEY not in context:
        context[EXTENSION_KEY] = LazyScanExtension(factory)
    return context

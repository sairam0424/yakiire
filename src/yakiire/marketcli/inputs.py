"""The plugin a `market` command is about, and the evidence it is judged on.

The plugin is the record discovery makes of the checkout. The evidence is a signals file, read as
one plain file (a link is refused) and parsed strictly. The file says which plugin and version it
is about and is refused for any other; the content hash and the tier are always those of the
record, so a file cannot speak for another content of the plugin.

Nothing of `yakiire.market` is imported at module level, so loading the command group stays cheap.
"""

from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from yakiire.market.config_model import MarketConfig
    from yakiire.market.gate_models import GateEvidence
    from yakiire.market.models import PluginRecord
    from yakiire.market.ports import Ports

__all__ = ["FileSignalSource", "anchored", "find_record", "read_signals"]


def find_record(root: Path, cfg: "MarketConfig", ports: "Ports", name: str) -> "PluginRecord":
    """The one plugin of the checkout `root` whose manifest name is `name`."""
    from yakiire.market.discover import discover_plugins
    from yakiire.market.errors import MarketError

    found = tuple(record for record in discover_plugins(root, cfg, ports) if record.name == name)
    if not found:
        raise MarketError(f"no plugin named {name} in this marketplace")
    if len(found) > 1:
        raise MarketError(f"more than one plugin is named {name}")
    return found[0]


def read_signals(path: Path) -> "GateEvidence":
    """The evidence in the signals file `path`."""
    from yakiire.market.errors import SignalsFileError
    from yakiire.market.safe_io import UnsafeFile, read_regular_file
    from yakiire.market.signals import MAX_SIGNALS_BYTES, parse_gate_evidence

    try:
        data = read_regular_file(path, max_bytes=MAX_SIGNALS_BYTES)
    except UnsafeFile as error:
        raise SignalsFileError(f"signals file: {error}") from None
    return parse_gate_evidence(data)


class FileSignalSource:
    """A `signals.SignalSource` over the evidence of one file."""

    def __init__(self, evidence: "GateEvidence") -> None:
        self._evidence = evidence

    def gate_evidence(self, plugin: str, version: str, *, now: datetime) -> "GateEvidence":
        """The evidence of the file, if it is about `plugin` at `version`."""
        from yakiire.market.errors import SignalsUnavailable

        if (self._evidence.plugin, self._evidence.version) != (plugin, version):
            raise SignalsUnavailable(("the signals file (it is about another plugin or version)",))
        return self._evidence


def anchored(record: "PluginRecord", path: Path, *, now: datetime) -> "GateEvidence":
    """The evidence of the file `path` for `record`, with the hash and the tier of the record."""
    from yakiire.market.errors import MarketError

    if record.name is None or record.version is None or record.content_hash is None:
        raise MarketError("the plugin has no readable name, version or content; run market ci")
    source = FileSignalSource(read_signals(path))
    evidence = source.gate_evidence(record.name, record.version, now=now)
    # one prefix, whichever form the record holds
    digest = "sha256:" + record.content_hash.removeprefix("sha256:")
    return replace(evidence, content_hash=digest, current_tier=record.tier)

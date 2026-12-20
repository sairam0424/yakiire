"""The evidence payload of a tier move and its hash (S02 4.2, 5.8).

`build_graduation_payload(result, ev, *, config_sha256, evaluated_at)` turns the outcome of
`evaluate_gates` or `evaluate_demotion` into the plain JSON object of one move file
(`yakiire.market.graduation/1`): `schema, kind, plugin, version, content_hash, from_tier, to_tier,
evaluated_at, config_sha256, signals, gates, passed`. A demotion carries `triggers` (the same row
shape) instead of `gates`. `signals` is the evidence as `gate_evidence_to_dict` prints it: counts
and flags, never a per-user record. The payload is built from copies: nothing in it shares a
mapping or a list with the frozen rows it came from.

`evidence_sha256_of(payload)` is the SHA-256 of the canonical JSON of the payload without its
`evidence_sha256` key, 64 lowercase hex characters. The `sha256:` prefix is added where a file is
written (M3), never here, and a stale `evidence_sha256` key never reaches the digest, so a payload
that already carries one hashes to the same value as the payload without it.

The key order of a payload does not matter to the hash (canonical JSON sorts every level); the
text of a stored file and the digest of its object stay in step because the same canonical form
is used to write both.

PROPOSAL (the spec is silent, recorded for the PR body):
- `passed` of a demotion payload is True when any trigger fired, the `passed` of its `GateResult`.
- `from_tier` is `ev.current_tier`, `to_tier` is `result.target`; the two are echoed as they are,
  the move itself is checked by the CI of M2 (V2, V9), not here.
"""

from collections.abc import Mapping, Sequence
from typing import Any, Final

from yakiire.core.canonical_json import canonical_sha256
from yakiire.market.gate_models import GateEvidence, GateResult, GateRow
from yakiire.market.signals import gate_evidence_to_dict

__all__ = ["GRADUATION_SCHEMA", "build_graduation_payload", "evidence_sha256_of"]

GRADUATION_SCHEMA: Final = "yakiire.market.graduation/1"
EVIDENCE_HASH_KEY: Final = "evidence_sha256"  # the key the digest is taken without


def _plain(value: object) -> Any:
    """`value` as plain JSON containers: every mapping a dict, every sequence a list, a copy."""
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, str | bytes):
        return [_plain(item) for item in value]
    return value


def _row_dict(row: GateRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "passed": row.passed,
        "observed": _plain(row.observed),
        "threshold": _plain(row.threshold),
    }


def build_graduation_payload(
    result: GateResult,
    ev: GateEvidence,
    *,
    config_sha256: str,
    evaluated_at: str,
) -> dict[str, Any]:
    """The evidence object of a move, without `evidence_sha256` (add `evidence_sha256_of`).

    `evaluated_at` and `config_sha256` are echoed as given: the stamp form
    (`YYYY-MM-DDTHH:MM:SSZ`) and the bare 64 hex digest of the configuration are the caller's
    to supply.
    """
    rows_key = "gates" if result.kind == "graduation" else "triggers"
    return {
        "schema": GRADUATION_SCHEMA,
        "kind": result.kind,
        "plugin": ev.plugin,
        "version": ev.version,
        "content_hash": ev.content_hash,
        "from_tier": ev.current_tier.value,
        "to_tier": result.target.value,
        "evaluated_at": evaluated_at,
        "config_sha256": config_sha256,
        "signals": gate_evidence_to_dict(ev),
        rows_key: [_row_dict(row) for row in result.rows],
        "passed": result.passed,
    }


def evidence_sha256_of(payload: Mapping[str, Any]) -> str:
    """The SHA-256 of the canonical JSON of `payload` without its `evidence_sha256` key.

    64 lowercase hex characters, no `sha256:` prefix. Raises TypeError for a value JSON cannot
    represent and ValueError for NaN or infinity; neither is turned into text.
    """
    return canonical_sha256(
        {key: item for key, item in payload.items() if key != EVIDENCE_HASH_KEY}
    )

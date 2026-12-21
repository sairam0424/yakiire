"""The rollup of the S05 telemetry pipeline (M2): identity, install drain, measure refresh.

This module is built in parts. This part holds the third reader of the install identity file
(decision D16); the later parts add the install drain, the alias merge, the skill version sync, the
measure refresh and the `rollup` entry point.

The commands of this wave stay UNREGISTERED: nothing in `yakiire.cli` or `yakiire.telemetry.hook`
imports this module, and no console command calls it yet (the wiring is a later docs-queue wave and
milestone M3).

Deviations from the S05 spec, named here so a reader of the code finds them (the pull request body
lists the same):

* `build_invocations` lives in `inv_write.py`, not in `derive.py`: `derive.py` is a shipped file
  that may not be edited.
* `prune` and `rollup` are plain functions. Spec 5.5 puts the prune on `TelemetryStore`, but that
  needs an edit of `store.py`, for which no owner row exists.
* `dirty_sessions` takes the derive configuration and selects sessions by the time a batch was
  RECEIVED, by the last event time and by a user, team, agent or evaluation flag that differs from
  the session row. Spec 5.5 step 3 says last event time only; a late replay, or a hook copy that
  wins the dedupe upsert with an old timestamp, would then never be rebuilt, and an incremental
  rollup would differ from a full rebuild. This assumes the store clock and `cfg.now` are the same
  host clock.
* The alias merge rewrites the user key of SEALED invocation rows (that one column only).
* The quality of an invocation is folded in a fixed order (hook only, OTel only, degraded, full).
* The rollup event `telemetry.rollup.completed` is also emitted with status `failed`.

The identity file. `hook.py` and `cli.py` each keep a private reader of
`<telemetry dir>/identity.json` and may not be edited in this wave, so this module carries a third
one. It differs from the hook reader on one point on purpose: it never follows a symbolic link (the
hook follows one so that a dotfile manager can link the file into place; the rollup is a reader of
the owner's own store and takes no such guess). Standard library and M1 types only.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from yakiire.telemetry import fileio

IDENTITY_FILE_NAME: Final[str] = "identity.json"
#: The same cap as the hook emitter and the CLI: a real identity file is a few hundred bytes.
MAX_IDENTITY_BYTES: Final[int] = 64 * 1024


@dataclass(frozen=True, slots=True)
class InstallIdentity:
    """Who this install is: the random user reference and the optional team.

    `user_ref` stays out of `repr` so that a log line or a failed assertion never carries it.
    """

    user_ref: str = field(repr=False)
    team: str | None = None


def read_install_identity(telemetry_dir: Path) -> InstallIdentity | None:
    """The identity of this install, or None when there is nothing to act on.

    Reads `identity.json` in `telemetry_dir` through one non-blocking descriptor opened without
    following a link, accepts a regular file of at most 64 KiB holding a JSON object, and returns
    an identity only when `enabled` is the JSON value true and `user_ref` is a non-empty string.
    `team` is kept when it is a non-empty string and is None otherwise (a PROPOSAL: the spec only
    says the team is optional). Every other case (a missing file or folder, a link, a folder, a
    pipe, a file that is too big or cannot be read, bad JSON, JSON that is not an object, `enabled`
    false, missing or not the value true, an empty or missing user reference) is None. Nothing is
    raised for those cases and no text of the file is echoed.
    """
    path = telemetry_dir / IDENTITY_FILE_NAME
    try:
        with fileio.open_regular_file(path, MAX_IDENTITY_BYTES) as handle:
            body = handle.read(MAX_IDENTITY_BYTES + 1)
        if len(body) > MAX_IDENTITY_BYTES:
            return None
        loaded = json.loads(body)
    except (OSError, ValueError, RecursionError):  # RecursionError: nested far too deep to parse
        return None
    if not isinstance(loaded, dict) or loaded.get("enabled") is not True:
        return None
    user_ref = loaded.get("user_ref")
    if not isinstance(user_ref, str) or not user_ref:
        return None
    team = loaded.get("team")
    return InstallIdentity(user_ref=user_ref, team=team if isinstance(team, str) and team else None)

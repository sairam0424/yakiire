"""Builders for the experiment feed tests: the T28 feed of S07 and the renderer of S07 5.5a.

The renderer is the one rule of 5.5a (`json.dumps(sort_keys=True, indent=2, ensure_ascii=False)`
plus a newline). Every expected number below was recomputed with hashlib in a script of its own,
not read from `core.arms`; `reference_bucket` is that formula, written a second time.
"""

import hashlib
import json
from typing import Final

from yakiire.core.arms import Arm

SCHEMA: Final = "yakiire.market.experiments/1"
MARKETPLACE: Final = "acme"
GENERATED_AT: Final = "2026-12-01T06:00:00Z"
SERIAL: Final = 7
PREFIX: Final = "sha256:"
EXP_ID: Final = "01JEXP"
SKILL: Final = "slugify"
CONTROL: Final = "133c5bdedf4a6ed62157db36e8997b9b1099a4839d5cfa6c86f11d4268ff2a0b"
CANDIDATE: Final = "6d63bfce7035db04d650a09b0c0c91b8fe3e57c4d8cabfb0d4a5221b91c61ef7"
PR_EXP_ID: Final = "01JEXQ"
PR_SKILL: Final = "pr-review"
PR_CONTROL: Final = "ad04966900958026a9804a2c73ea02a364db00f3d89506a2ac9c1a47f09947d0"
PR_CANDIDATE: Final = "537af1cf50ad51959bda8b65840ff75760ac79793835fbe46a33f17d65ede75b"

# (user, arm, bucket, subject) of experiment 01JEXP at weight 5000 (S07 T11 and T29).
T28_USERS: Final[tuple[tuple[str, Arm, int, str], ...]] = (
    ("user-1", "candidate", 2558, "723eb66eab9a9415c159ca1f0c530caf"),
    ("user-2", "control", 6713, "3187b2c9affabe511d7247df6bd2ac86"),
    ("user-3", "candidate", 4717, "b716577d4d5b34e1fdb9978c7e69a36d"),
)
# user-1 on experiment 01JEXQ at weight 2500: (arm, bucket, subject) (S07 T29 c).
PR_USER_1: Final[tuple[Arm, int, str]] = ("control", 8347, "fc1423eb638ec82029c46dcb9df8660f")


def reference_digest(exp_id: str, user_ref: str) -> str:
    return hashlib.sha256(f"{exp_id}:{user_ref}".encode()).hexdigest()


def reference_bucket(exp_id: str, user_ref: str) -> int:
    return int(reference_digest(exp_id, user_ref)[:8], 16) % 10_000


def entry(**changes: object) -> dict[str, object]:
    """The slugify experiment of T28 (kind ab, running, step 0, weight 5000), with overrides."""
    base: dict[str, object] = {
        "exp_id": EXP_ID,
        "skill_key": SKILL,
        "kind": "ab",
        "state": "running",
        "step_idx": 0,
        "weight_bp": 5000,
        "control_hash": PREFIX + CONTROL,
        "candidate_hash": PREFIX + CANDIDATE,
        "path": f"trees/{EXP_ID}/{SKILL}",
    }
    return {**base, **changes}


def pr_entry(**changes: object) -> dict[str, object]:
    """The held canary on pr-review of T28 (step 1, weight 2500), with overrides."""
    base = entry(
        exp_id=PR_EXP_ID,
        skill_key=PR_SKILL,
        kind="canary",
        state="held",
        step_idx=1,
        weight_bp=2500,
        control_hash=PREFIX + PR_CONTROL,
        candidate_hash=PREFIX + PR_CANDIDATE,
        path=f"trees/{PR_EXP_ID}/{PR_SKILL}",
    )
    return {**base, **changes}


def doc(
    *, experiments: list[dict[str, object]] | None = None, **changes: object
) -> dict[str, object]:
    """A feed document (serial 7, marketplace acme, both T28 experiments) with overrides."""
    base: dict[str, object] = {
        "schema": SCHEMA,
        "marketplace": MARKETPLACE,
        "serial": SERIAL,
        "generated_at": GENERATED_AT,
        "experiments": [entry(), pr_entry()] if experiments is None else experiments,
    }
    return {**base, **changes}


def render(document: object) -> bytes:
    return (json.dumps(document, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def t28_feed(serial: int = SERIAL) -> bytes:
    return render(doc(serial=serial))

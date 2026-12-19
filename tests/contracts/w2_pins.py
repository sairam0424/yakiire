"""The pins of wave 2, held once: the four `healme` hashes and the S12 goldens that reproduce.

Owner decision OD-W2-7, option A (15 December 2026): the recomputed hashes are the oracle. S03, S12
and CT-04 import them from here. `tests/contracts/test_w2_pins.py` rebuilds every tree from its
parts at test time and recomputes each value, with a formula restated in that test and with
`yakiire.core.folderhash.folder_hash`, so a value here that nobody can reproduce fails there. This
module is data only: no logic and no import but `typing.Final`.

The four `healme` trees (S03 AT-S03-24; every file is mode 0644):

- source: the skill directory exactly as published, `yakiire-evals/` included. `SKILL.md` is
  `---\\nname: healme\\ndescription: d\\ndisable-model-invocation: true\\n---\\nhello\\n` and
  `yakiire-evals/c1/case.yaml` is `x\\n`. This is `source_sha256`: what the gate scans, what the
  lock and the ledger bind to, and what the whole stage copy must hash to (S03 5.5 step 2a).
- race: the source tree after the test hook of AT-S03-29 rewrote `yakiire-evals/c1/case.yaml` from
  `x\\n` to `y\\n` between the gate and the copy; the hash the stage copy then has (the
  `details.observed` of `scan_to_copy_race`, where the source hash is `details.scanned`).
- installed: the stage after S03 5.5 step 2b: `SKILL.md` unchanged, `yakiire-evals/` dropped and the
  overlay `agents/openai.yaml` (`policy:\\n  allow_implicit_invocation: false\\n`) added. This is
  `installed_sha256` of AT-S03-24, AT-S03-25 and AT-S03-28 (b), and the directory S12 `lock verify`
  reads on disk (S12 6.4, lock verify through the installer).
- edited: the installed tree after `SKILL.md` was rewritten to
  `---\\nname: healme\\ndescription: d\\n---\\nedited\\n`, the overlay left in place (S12 6.4:
  status `drift`, reason `installed_modified`).

Known-wrong spec literals. The spec gives two other values for the first two trees: `933880aa...` as
the source hash and `48ead7fe...` as the race hash. They do not reproduce (the recomputations of the
plan and of the test of this module agree on the values below), they are not pins, and nothing may
import or compare against them. They sit in S03 AT-S03-24 (the `source_sha256` of the row),
AT-S03-28 (a) (the lock `folder_hash`) and AT-S03-29 (`details.scanned` and `details.observed`);
BUILD-SPEC.md line 459 (identity contract, item 2); DECISIONS.md D-X-8 (the sentence that starts
"Checked on the AT-S03-24 fixture"); and S12 line 784 (the lock key `skill:healme@acme` and the
`ResolvedTree` source hash). Correcting that text is an owner action (OD-W2-7). The installed and
the edited values the spec states are right.

The S12 goldens (6.2 and 6.4) that reproduce from the spec text: the `basic` folder hash of H1 and
the hashes of the two ledger events. The one-entry lock golden of 6.4 (842 bytes, file sha256
`dc68dfd7...`, canonical compact sha256 `0c53d441...`) is NOT pinned: the entry as the spec
describes it, written with `json.dumps(sort_keys=True, indent=2, ensure_ascii=False) + "\\n"`, is
839 bytes (sha256 `b713b7c8...`), three bytes short, and no reading of the text tried gives either
digest. Until the owner says which keys the reference lock carried, no value of it is a pin.
"""

from typing import Final

# S03 AT-S03-24 / S12 6.4: the tree as published (`source_sha256`).
HEALME_SOURCE_SHA256: Final = "ab2b0252685c657c0833ff18816cbdf9e398ef13e77cfdc4e05cf93148786232"
# S03 AT-S03-29: the tree after the hook rewrote `case.yaml` (`details.observed`).
HEALME_RACE_SHA256: Final = "55a9e7c8d35e696debf56a981f7384bc041224f0c2350da40a2e50bfdf6da513"
# S03 AT-S03-24, AT-S03-25, AT-S03-28 (b), S12 6.4: the stage after drop and overlay.
HEALME_INSTALLED_SHA256: Final = "9e63372b9376337c03d46cfc017d22c9d4b8e80072d9922888656eb57df2d0b2"
# S12 6.4: the installed tree after `SKILL.md` was edited.
HEALME_EDITED_SHA256: Final = "4a5e4fef5a157abc6b67d770b0905571bf22471eb8151ef9901e83f982519351"

# S12 6.2, H1: the ADR `basic` fixture (3 files, 49 bytes, `scripts/run.sh` executable).
BASIC_FOLDER_HASH: Final = "43b6a6ccd05d30187a02a4882ae3854577abd83cb2e759f02267a113a467c12d"

# S12 6.4, ledger golden: `sha256` of the canonical JSON of each event without its `hash`.
LEDGER_EVENT_1_HASH: Final = "f93e11b34db4725775e76e1e80d8124f8b8a0812cf48b80533c5d4671c22eb34"
LEDGER_EVENT_2_HASH: Final = "9800974b123466eb2522db584d4101d48b1c43a3a7f1fe98196f09685c96c876"

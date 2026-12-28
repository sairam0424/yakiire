"""The pins of wave 2, held once: the four `healme` hashes and three S12 goldens.

Every folder hash here, and every hash taken over one, is of `yakiire-tree-sha256-v2`.

Owner decision OD-W2-7, option A (15 December 2026): the recomputed hashes are the oracle. S03, S12
and CT-04 import them from here. `tests/contracts/test_w2_pins.py` rebuilds every tree from its
parts at test time and recomputes each value, with the second implementation in
`tests/core/tree_hash_reference.py` and with `yakiire.core.folderhash.folder_hash`, so a value here
that nobody can reproduce fails there. This module is data only: no logic and no import but
`typing.Final`.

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

The digests the spec prints. The spec was written for the earlier folder-hash id,
`adr-skill-sha256-v1`, so no folder hash it prints is a value of this module. Under that id the four
trees open with `ab2b0252` (source), `55a9e7c8` (race), `9e63372b` (installed) and `4a5e4fef`
(edited); the plan and the spec state those digits, and the test of this module still checks them
against the built trees with the earlier formula. Two spec literals do not reproduce even under
that id: `933880aa...`, given as the source hash, and `48ead7fe...`, given as the race hash. They
are not pins, and nothing may import or compare against them. They sit in S03 AT-S03-24 (the
`source_sha256` of the row), AT-S03-28 (a) (the lock `folder_hash`) and AT-S03-29 (`details.scanned`
and `details.observed`); BUILD-SPEC.md line 459 (identity contract, item 2); DECISIONS.md D-X-8 (the
sentence that starts "Checked on the AT-S03-24 fixture"); and S12 line 784 (the lock key
`skill:healme@acme` and the `ResolvedTree` source hash). Correcting that text is an owner action
(OD-W2-7).

The S12 goldens (6.2 and 6.4). The `basic` folder hash of H1 and the hashes of the two ledger events
are recomputed from the inputs the spec gives, with the new id, so they are not the digests the spec
prints. The one-entry lock golden of 6.4 (the spec states 842 bytes, file sha256 `dc68dfd7...`,
canonical compact sha256 `0c53d441...`) is NOT pinned here and neither digest reproduces. Written
with the earlier id, the entry as the spec describes it was 839 bytes, three short. Written with the
new id it is 842 bytes, the size the spec states, with other digests (file sha256 `cebfcd6e...`,
compact `341cb891...`); `tests/supplychain/lock_support.py` pins the bytes the code writes.
"""

from typing import Final

# S03 AT-S03-24 / S12 6.4: the tree as published (`source_sha256`).
HEALME_SOURCE_SHA256: Final = "fdf48f717496232ae18e81612310bb29bec0532f63a5e820f798e23a1e1b1763"
# S03 AT-S03-29: the tree after the hook rewrote `case.yaml` (`details.observed`).
HEALME_RACE_SHA256: Final = "f64962a1fc6aede86001e2072ff10279d059c5582ea835f7860eba773c21d6ab"
# S03 AT-S03-24, AT-S03-25, AT-S03-28 (b), S12 6.4: the stage after drop and overlay.
HEALME_INSTALLED_SHA256: Final = "e74d711e7ec9cdac8b456df9051a73dbaaffe3d2bc08251b4a1f74f15fad2860"
# S12 6.4: the installed tree after `SKILL.md` was edited.
HEALME_EDITED_SHA256: Final = "85d5a6101b4627ac1c7fe6f9218c4579cc2f048bd84c7f55756959d705946c4d"

# The folder hashes are of `yakiire-tree-sha256-v2`; the digests the spec prints are of the
# earlier id and no longer apply.

# S12 6.2, H1: the ADR `basic` fixture (3 files, 49 bytes, `scripts/run.sh` executable).
BASIC_FOLDER_HASH: Final = "9ecd729b4c0564bd75e95ecf909830e65815db95ef32bee652c4f94a054029ab"

# S12 6.4, ledger golden: `sha256` of the canonical JSON of each event without its `hash`.
LEDGER_EVENT_1_HASH: Final = "592ee945af84ca006cd4b1dc3c6feb493dd394cb63ef6c6b5c4824e7bba604eb"
LEDGER_EVENT_2_HASH: Final = "c71bbb429b10c03a429f3deb422d4f12852a89118bc37797c36b7418f2e45d6c"

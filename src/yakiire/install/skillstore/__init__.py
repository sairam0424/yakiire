"""The skill store, part A: validate a skill folder, copy it into a stage, guard the copy.

validate_skill      spec 5.5 step 1, read-only             (validate)
copy_skill          the O_NOFOLLOW copy engine             (stage)
stage_skill         validate, copy, scan-to-copy guard,
                    prune `yakiire-evals/`, overlay        (stage)
apply_overlay       `agents/openai.yaml` for an opt-out    (overlay)
HashRoles           the SOURCE and INSTALLED hashes        (hashroles)
strict_folder_hash  the folder hash that refuses links     (hashroles)
"""

from yakiire.install.skillstore.hashroles import HashRoles, strict_folder_hash, strict_manifest
from yakiire.install.skillstore.overlay import (
    OVERLAY_PATH,
    OVERLAY_TEXT,
    apply_overlay,
    overlay_conflict,
)
from yakiire.install.skillstore.stage import (
    EVALS_DIR,
    StagedSkill,
    copy_skill,
    discard_stage,
    stage_skill,
    verify_stage_layout,
)
from yakiire.install.skillstore.validate import SkillNote, ValidatedSkill, validate_skill

__all__ = [
    "EVALS_DIR",
    "OVERLAY_PATH",
    "OVERLAY_TEXT",
    "HashRoles",
    "SkillNote",
    "StagedSkill",
    "ValidatedSkill",
    "apply_overlay",
    "copy_skill",
    "discard_stage",
    "overlay_conflict",
    "stage_skill",
    "strict_folder_hash",
    "strict_manifest",
    "validate_skill",
    "verify_stage_layout",
]

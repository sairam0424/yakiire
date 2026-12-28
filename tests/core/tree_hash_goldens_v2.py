"""Folder hashes of the committed fixtures under `yakiire-tree-sha256-v2`.

`tests/support/goldens.py` holds the values of the earlier id, `adr-skill-sha256-v1`. These were
computed with `tests/core/tree_hash_reference.py`, which never imports the program.
"""

from typing import Final

PLUG_SKILL_HASH: Final = "b6e7d43809f4f9f68c1b8a9e05005f71a0f43c09d2eb4dc7769f8da1404a4655"
CHECKING_API_HEALTH_HASH: Final = "ca51efab37820425b08674d259573f6066dd50c66fc734f3f5ca747db6e38fc9"

# The same tree with its three scripts set to 0755.
CHECKING_API_HEALTH_HASH_SCRIPTS_EXECUTABLE: Final = (
    "62293153b44eb034698decef3da6ab67f6f9690c91028dd2c8894a91f0d8bd4e"
)

"""S12 step 6: the canonical dump of `skills.lock` (S12 4.2, 6.4).

The one-entry lock of 6.4 is pinned at 842 bytes, the size the spec text states; the spec's sha256
does not reproduce, see `tests/supplychain/lock_support.py`. The dump is `json.dumps(sort_keys=True,
indent=2, ensure_ascii=False) + "\\n"`: sorted keys, UTF-8 not `\\u` escapes, one final LF, no
timestamp, optional keys omitted and never `null`, `external_urls` always written.
"""

import hashlib
import itertools
import json
from typing import TYPE_CHECKING, Any

from hypothesis import given, settings
from hypothesis import strategies as st

from tests.contracts.w2_pins import BASIC_FOLDER_HASH
from tests.supplychain.lock_support import (
    BASIC_KEY,
    GOLDEN_BYTES,
    GOLDEN_SHA256,
    HEX_A,
    HEX_B,
    HEX_C,
    basic_entry,
    golden_text,
    lock_of,
)

if TYPE_CHECKING:
    from yakiire.supplychain.lockfile import LockEntry


def test_the_one_entry_lock_serialises_to_the_golden_bytes() -> None:
    from yakiire.supplychain.lockfile import dump_lock

    data = dump_lock(lock_of(basic_entry())).encode("utf-8")
    assert len(data) == GOLDEN_BYTES
    assert hashlib.sha256(data).hexdigest() == GOLDEN_SHA256
    assert data.decode("utf-8") == golden_text()


def test_the_dump_is_lf_only_with_one_final_newline_and_no_timestamp() -> None:
    from yakiire.supplychain.lockfile import dump_lock

    text = dump_lock(lock_of(basic_entry()))
    assert text.endswith("}\n")
    assert not text.endswith("\n\n")
    assert "\r" not in text
    assert '_at"' not in text.replace("approved_at_tier", "")


def test_entries_added_in_any_order_give_the_same_bytes() -> None:
    from yakiire.supplychain.lockfile import dump_lock

    entries = [
        basic_entry(),
        basic_entry(name="alpha", folder_hash=HEX_A),
        basic_entry(name="zeta", origin="acme", folder_hash=HEX_B),
    ]
    dumps = {dump_lock(lock_of(*order)) for order in itertools.permutations(entries)}
    assert len(dumps) == 1
    keys = list(json.loads(dumps.pop())["entries"])
    assert keys == sorted(keys)


def test_optional_keys_are_omitted_never_null_and_external_urls_is_always_written() -> None:
    from yakiire.supplychain.lockfile import dump_lock

    text = dump_lock(lock_of(basic_entry()))
    entry = json.loads(text)["entries"][BASIC_KEY]
    assert "version" not in entry
    assert "skills" not in entry
    assert "report_sha256" not in entry["scan"]
    assert set(entry["source"]) == {"type", "path"}
    assert entry["external_urls"] == []
    assert "null" not in text


def test_an_empty_skills_map_is_not_written() -> None:
    from yakiire.supplychain.lockfile import dump_lock

    assert dump_lock(lock_of(basic_entry(skills={}))) == dump_lock(lock_of(basic_entry()))


def test_a_plugin_entry_with_a_skills_map_dumps_and_reloads_equal() -> None:
    from yakiire.supplychain.lockfile import (
        LockProvenance,
        LockScan,
        LockSource,
        dump_lock,
        parse_lock,
    )

    plugin = basic_entry(
        kind="plugin",
        name="data-analyst",
        origin="acme",
        tier="domain",
        approved_at_tier="domain",
        folder_hash=HEX_A,
        file_count=7,
        total_bytes=20480,
        external_urls=("docs.acme.example",),
        version="0.3.0",
        skills={"analyze": HEX_B, "report": HEX_C},
        scan=LockScan(
            tool="yakiire-scan",
            version="1.0.0",
            ruleset_version="1.0.0",
            mode="static",
            recommendation="SAFE",
            complete=True,
            report_sha256=HEX_C,
        ),
        provenance=LockProvenance(
            level=2,
            backend="cosign",
            bundle_sha256=HEX_A,
            identity="https://github.com/acme/skills-marketplace/.github/workflows/y.yml@refs/heads/main",
            issuer="https://token.actions.githubusercontent.com",
            subject="index.json",
            subject_sha256=HEX_B,
        ),
        source=LockSource(
            type="github",
            url="https://github.com/acme/skills-marketplace",
            ref="release",
            commit="0123456789abcdef0123456789abcdef01234567",
            path="plugins/domain/data/data-analyst",
        ),
    )
    lock = lock_of(plugin)
    text = dump_lock(lock)
    body = json.loads(text)["entries"]["plugin:data-analyst@acme"]
    assert body["folder_hash"] == f"sha256:{HEX_A}"
    assert body["skills"] == {"analyze": f"sha256:{HEX_B}", "report": f"sha256:{HEX_C}"}
    assert body["scan"]["report_sha256"] == f"sha256:{HEX_C}"
    assert body["provenance"]["bundle_sha256"] == f"sha256:{HEX_A}"
    assert body["provenance"]["subject_sha256"] == f"sha256:{HEX_B}"
    assert "basis" not in body["provenance"]
    reloaded = parse_lock(text, source="skills.lock")
    assert reloaded == lock
    assert reloaded.entries["plugin:data-analyst@acme"].skills == {
        "analyze": HEX_B,
        "report": HEX_C,
    }
    assert dump_lock(reloaded) == text


def test_non_ascii_text_is_written_as_utf_8_not_as_escapes() -> None:
    from yakiire.supplychain.lockfile import LockSource, dump_lock

    entry = basic_entry(source=LockSource(type="path", path="skills/caf\u00e9"))
    data = dump_lock(lock_of(entry)).encode("utf-8")
    assert "caf\u00e9".encode() in data
    assert b"\\u00e9" not in data


def test_keys_are_sorted_in_every_object() -> None:
    from yakiire.supplychain.lockfile import dump_lock

    def check(value: Any) -> None:
        if isinstance(value, dict):
            assert list(value) == sorted(value)
            for inner in value.values():
                check(inner)

    check(json.loads(dump_lock(lock_of(basic_entry(), basic_entry(name="alpha")))))


def test_the_dump_carries_the_hash_algorithm_and_lock_version() -> None:
    from yakiire.supplychain.lockfile import dump_lock

    body = json.loads(dump_lock(lock_of()))
    assert body == {"entries": {}, "hashAlgorithm": "yakiire-tree-sha256-v2", "lockVersion": 1}
    assert BASIC_FOLDER_HASH not in json.dumps(body)


def _entries() -> "st.SearchStrategy[LockEntry]":
    hexes = st.text(alphabet="0123456789abcdef", min_size=64, max_size=64)
    return st.builds(
        lambda name, digest, tier, scripts, files, urls: basic_entry(
            name=name,
            folder_hash=digest,
            tier=tier,
            approved_at_tier=tier,
            has_scripts=scripts,
            file_count=files,
            external_urls=tuple(urls),
        ),
        st.from_regex(r"[a-z][a-z0-9-]{0,15}", fullmatch=True),
        hexes,
        st.sampled_from(["always-on", "core", "domain", "external"]),
        st.booleans(),
        st.integers(min_value=0, max_value=10_000),
        st.lists(st.sampled_from(["a.example", "b.example", "c.example"]), max_size=3),
    )


@settings(max_examples=60, deadline=None)
@given(entries=st.lists(_entries(), max_size=4, unique_by=lambda e: e.key))
def test_dump_of_load_of_dump_is_the_dump(entries: "list[LockEntry]") -> None:
    from yakiire.supplychain.lockfile import dump_lock, parse_lock

    lock = lock_of(*entries)
    first = dump_lock(lock)
    again = parse_lock(first, source="skills.lock")
    assert again == lock
    assert dump_lock(again) == first

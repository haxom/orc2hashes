# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared helpers and constants for orc2hashes tests."""

from dataclasses import dataclass, field
from pathlib import Path

ZERO_SNAPSHOT = "{00000000-0000-0000-0000-000000000000}"
PREFIX_A = "10BA49EBBA49CE42_1000000000D15"
PREFIX_B = "10BA49EBBA49CE42_1000000000D17"

UNKNOWN_LM_HASH = "aad3b435b51404eeaad3b435b51404ee"
HASH_ADMIN = f"Administrator:500:{UNKNOWN_LM_HASH}:c66d72021a2d4744409969a581a1705e:::"
HASH_GUEST = f"Guest:501:{UNKNOWN_LM_HASH}:31d6cfe0d16ae931b73c59d7e0c089c0:::"
HASH_DEFAULT_ACCOUNT = f"DefaultAccount:503:{UNKNOWN_LM_HASH}:31d6cfe0d16ae931b73c59d7e0c089c0:::"

FRN_BY_TYPE = {
    "SYSTEM": "1000000018E6B",
    "SAM": "1000000018E4F",
    "SECURITY": "1000000018E51",
}


@dataclass
class FakeExtractorState:
    """Mutable state controlling the fake impacket extractor."""

    sam_hashes: dict[str, list[str]] = field(default_factory=dict)
    lsa_secrets: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    sam_errors: set[str] = field(default_factory=set)
    lsa_errors: set[str] = field(default_factory=set)
    calls: list[tuple[str, str, str]] = field(default_factory=list)


def hive_arcname(
    prefix: str,
    hive_type: str,
    *,
    frn: str | None = None,
    code: int = 4,
    snapshot_id: str = ZERO_SNAPSHOT,
    directory: str = "SystemHives",
) -> str:
    """Build a DFIR-Orc hive entry name."""
    selected_frn = FRN_BY_TYPE[hive_type] if frn is None else frn
    return f"{directory}/{prefix}_{selected_frn}_{code}_{hive_type}_{snapshot_id}.data"


def hash_key_from_path(path: str) -> str:
    """Return the VolumeID_ParentFRN key from a hive path."""
    parts = Path(path).name.split("_")
    return f"{parts[0]}_{parts[1]}"


def hash_line(
    username: str,
    rid: str,
    *,
    nt_hash: str = "11" * 16,
    lm_hash: str = UNKNOWN_LM_HASH,
) -> str:
    """Build a JtR hash line."""
    return f"{username}:{rid}:{lm_hash}:{nt_hash}:::"

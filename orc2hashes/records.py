# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Data records extracted from DFIR-Orc archives."""

import re
from dataclasses import dataclass
from typing import Self

RECORD_FIELDS = (
    "record_type",
    "source",
    "hostname",
    "volume_id",
    "parent_frn",
    "snapshot_id",
    "prefix",
    "username",
    "rid",
    "lm_hash",
    "nt_hash",
    "secret_type",
    "secret_name",
    "secret_value",
    "is_history",
    "history_index",
    "raw",
)

_HISTORY_USERNAME_RE = re.compile(r"^(?P<username>.*)_history(?P<index>\d+)$")
_HISTORY_SECRET_NAME_RE = re.compile(r"^(?P<name>.+)_history(?P<index>\d*)$")


def _split_prefix(prefix: str) -> tuple[str, str, str]:
    """Split a hive prefix into VolumeID, ParentFRN and SNAPSHOTID."""
    prefix_parts = prefix.split("_", 2)
    if len(prefix_parts) != 3:  # noqa: PLR2004
        msg = f"Malformed hive prefix: {prefix}"
        raise ValueError(msg)
    return prefix_parts[0], prefix_parts[1], prefix_parts[2]


@dataclass(frozen=True)
class HashRecord:
    """A single extracted Windows password hash with provenance."""

    source: str
    hostname: str
    volume_id: str
    parent_frn: str
    snapshot_id: str
    prefix: str
    username: str
    rid: str
    lm_hash: str
    nt_hash: str
    is_history: bool
    history_index: int | None
    raw: str

    @classmethod
    def from_raw(cls, raw: str, *, source: str, hostname: str, prefix: str) -> Self:
        """Build a HashRecord from an impacket/JtR hash line.

        Args:
            raw: Hash line in Username:RID:LMHash:NTHash::: format
            source: Archive file name the hash comes from
            hostname: Hostname extracted from the archive name
            prefix: Hive prefix (VolumeID_ParentFRN_SNAPSHOTID)

        Returns:
            Parsed HashRecord

        """
        parts = raw.split(":")
        if len(parts) < 4:  # noqa: PLR2004
            msg = f"Malformed hash line: {raw}"
            raise ValueError(msg)

        volume_id, parent_frn, snapshot_id = _split_prefix(prefix)
        username, rid, lm_hash, nt_hash = parts[:4]
        is_history = False
        history_index: int | None = None
        match = _HISTORY_USERNAME_RE.fullmatch(username)
        if match is not None:
            username = match.group("username")
            history_index = int(match.group("index"))
            is_history = True

        return cls(
            source=source,
            hostname=hostname,
            volume_id=volume_id,
            parent_frn=parent_frn,
            snapshot_id=snapshot_id,
            prefix=prefix,
            username=username,
            rid=rid,
            lm_hash=lm_hash,
            nt_hash=nt_hash,
            is_history=is_history,
            history_index=history_index,
            raw=raw,
        )

    def to_dict(self) -> dict[str, object]:
        """Return the record as an ordered dictionary of output fields."""
        return {
            "record_type": "hash",
            "source": self.source,
            "hostname": self.hostname,
            "volume_id": self.volume_id,
            "parent_frn": self.parent_frn,
            "snapshot_id": self.snapshot_id,
            "prefix": self.prefix,
            "username": self.username,
            "rid": self.rid,
            "lm_hash": self.lm_hash,
            "nt_hash": self.nt_hash,
            "secret_type": None,
            "secret_name": None,
            "secret_value": None,
            "is_history": self.is_history,
            "history_index": self.history_index,
            "raw": self.raw,
        }


@dataclass(frozen=True)
class SecretRecord:
    """A single extracted LSA secret with provenance."""

    source: str
    hostname: str
    volume_id: str
    parent_frn: str
    snapshot_id: str
    prefix: str
    secret_type: str
    secret_name: str
    secret_value: str
    is_history: bool
    history_index: int | None
    raw: str

    @classmethod
    def from_raw(
        cls,
        raw: str,
        *,
        secret_type: str,
        source: str,
        hostname: str,
        prefix: str,
    ) -> Self:
        """Build a SecretRecord from an impacket LSA secret.

        Args:
            raw: Raw secret string produced by impacket
            secret_type: impacket secret type name (LSA, LSA_RAW, LSA_KERBEROS, LSA_HASHED)
            source: Archive file name the secret comes from
            hostname: Hostname extracted from the archive name
            prefix: Hive prefix (VolumeID_ParentFRN_SNAPSHOTID)

        Returns:
            Parsed SecretRecord

        """
        volume_id, parent_frn, snapshot_id = _split_prefix(prefix)
        secret_name, separator, secret_value = raw.partition(":")
        secret_name = secret_name.strip()
        if not separator:
            secret_value = ""

        is_history = False
        history_index: int | None = None
        match = _HISTORY_SECRET_NAME_RE.fullmatch(secret_name)
        if match is not None:
            secret_name = match.group("name")
            is_history = True
            index = match.group("index")
            if index:
                history_index = int(index)

        return cls(
            source=source,
            hostname=hostname,
            volume_id=volume_id,
            parent_frn=parent_frn,
            snapshot_id=snapshot_id,
            prefix=prefix,
            secret_type=secret_type,
            secret_name=secret_name,
            secret_value=secret_value,
            is_history=is_history,
            history_index=history_index,
            raw=raw,
        )

    def to_dict(self) -> dict[str, object]:
        """Return the record as an ordered dictionary of output fields."""
        return {
            "record_type": "lsa_secret",
            "source": self.source,
            "hostname": self.hostname,
            "volume_id": self.volume_id,
            "parent_frn": self.parent_frn,
            "snapshot_id": self.snapshot_id,
            "prefix": self.prefix,
            "username": None,
            "rid": None,
            "lm_hash": None,
            "nt_hash": None,
            "secret_type": self.secret_type,
            "secret_name": self.secret_name,
            "secret_value": self.secret_value,
            "is_history": self.is_history,
            "history_index": self.history_index,
            "raw": self.raw,
        }


Record = HashRecord | SecretRecord

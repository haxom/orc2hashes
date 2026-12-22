"""Data records extracted from DFIR-Orc archives."""

import re
from dataclasses import dataclass
from typing import Self

HASH_FIELDS = (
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
    "is_history",
    "history_index",
    "raw",
)

_HISTORY_USERNAME_RE = re.compile(r"^(?P<username>.*)_history(?P<index>\d+)$")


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

        prefix_parts = prefix.split("_", 2)
        if len(prefix_parts) != 3:  # noqa: PLR2004
            msg = f"Malformed hive prefix: {prefix}"
            raise ValueError(msg)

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
            volume_id=prefix_parts[0],
            parent_frn=prefix_parts[1],
            snapshot_id=prefix_parts[2],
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
            "is_history": self.is_history,
            "history_index": self.history_index,
            "raw": self.raw,
        }

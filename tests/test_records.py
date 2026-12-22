# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for record parsing."""

import pytest

from orc2hashes.records import RECORD_FIELDS, HashRecord, SecretRecord
from tests.helpers import PREFIX_A, ZERO_SNAPSHOT, hash_line

FULL_PREFIX = f"{PREFIX_A}_{ZERO_SNAPSHOT}"


def test_hash_record_from_raw() -> None:
    """HashRecord parses fields and provenance from a JtR line."""
    raw = hash_line("Administrator", "500", nt_hash="c66d72021a2d4744409969a581a1705e")
    record = HashRecord.from_raw(
        raw,
        source="ORC_Test_Host_General.7z",
        hostname="Host",
        prefix=FULL_PREFIX,
    )

    assert record.source == "ORC_Test_Host_General.7z"
    assert record.hostname == "Host"
    assert record.volume_id == "10BA49EBBA49CE42"
    assert record.parent_frn == "1000000000D15"
    assert record.snapshot_id == ZERO_SNAPSHOT
    assert record.prefix == FULL_PREFIX
    assert record.username == "Administrator"
    assert record.rid == "500"
    assert record.lm_hash == "aad3b435b51404eeaad3b435b51404ee"
    assert record.nt_hash == "c66d72021a2d4744409969a581a1705e"
    assert record.is_history is False
    assert record.history_index is None
    assert record.raw == raw

    data = record.to_dict()
    assert list(data.keys()) == list(RECORD_FIELDS)
    assert data["record_type"] == "hash"
    assert data["secret_name"] is None
    assert data["is_history"] is False


def test_hash_record_history() -> None:
    """HashRecord distinguishes history hashes and strips the suffix."""
    raw = hash_line("alice_history12", "1001")
    record = HashRecord.from_raw(raw, source="a.7z", hostname="Host", prefix=FULL_PREFIX)

    assert record.username == "alice"
    assert record.is_history is True
    assert record.history_index == 12
    assert record.raw == raw


def test_hash_record_malformed_line() -> None:
    """HashRecord rejects lines without enough fields."""
    with pytest.raises(ValueError, match="Malformed hash line"):
        HashRecord.from_raw("too:few:fields", source="a.7z", hostname="Host", prefix=FULL_PREFIX)


def test_hash_record_malformed_prefix() -> None:
    """HashRecord rejects hive prefixes without three components."""
    with pytest.raises(ValueError, match="Malformed hive prefix"):
        HashRecord.from_raw(hash_line("alice", "1001"), source="a.7z", hostname="Host", prefix="bad_prefix")


def test_secret_record_from_raw() -> None:
    """SecretRecord parses machine account secrets and metadata."""
    raw = "SEVENKINGDOMS\\KINGSLANDING$:aad3b435b51404eeaad3b435b51404ee:0784bd05732a9c7a24c3f72e78b4933d:::"
    record = SecretRecord.from_raw(
        raw,
        secret_type="LSA",
        source="ORC_Test_Host_General.7z",
        hostname="Host",
        prefix=FULL_PREFIX,
    )

    assert record.volume_id == "10BA49EBBA49CE42"
    assert record.parent_frn == "1000000000D15"
    assert record.snapshot_id == ZERO_SNAPSHOT
    assert record.secret_type == "LSA"
    assert record.secret_name == "SEVENKINGDOMS\\KINGSLANDING$"
    assert record.secret_value == "aad3b435b51404eeaad3b435b51404ee:0784bd05732a9c7a24c3f72e78b4933d:::"
    assert record.is_history is False
    assert record.history_index is None
    assert record.raw == raw

    data = record.to_dict()
    assert list(data.keys()) == list(RECORD_FIELDS)
    assert data["record_type"] == "lsa_secret"
    assert data["username"] is None
    assert data["lm_hash"] is None
    assert data["secret_type"] == "LSA"


def test_secret_record_multiline_value() -> None:
    """SecretRecord keeps multiline DPAPI values intact."""
    raw = "dpapi_machinekey:0xabc\ndpapi_userkey:0xdef"
    record = SecretRecord.from_raw(raw, secret_type="LSA", source="a.7z", hostname="Host", prefix=FULL_PREFIX)

    assert record.secret_name == "dpapi_machinekey"
    assert record.secret_value == "0xabc\ndpapi_userkey:0xdef"
    assert record.raw == raw


@pytest.mark.parametrize(
    ("raw", "expected_name", "expected_index"),
    [
        ("NL$KM_history:abcdef", "NL$KM", None),
        ("SomeSecret_history7:value", "SomeSecret", 7),
    ],
)
def test_secret_record_history(raw: str, expected_name: str, expected_index: int | None) -> None:
    """SecretRecord flags history secrets and extracts an optional index."""
    record = SecretRecord.from_raw(raw, secret_type="LSA_RAW", source="a.7z", hostname="Host", prefix=FULL_PREFIX)

    assert record.secret_name == expected_name
    assert record.is_history is True
    assert record.history_index == expected_index
    assert record.raw == raw


def test_secret_record_without_colon() -> None:
    """A secret without a colon is treated as a name with an empty value."""
    record = SecretRecord.from_raw("bare_secret", secret_type="LSA", source="a.7z", hostname="Host", prefix=FULL_PREFIX)

    assert record.secret_name == "bare_secret"
    assert record.secret_value == ""


def test_secret_record_malformed_prefix() -> None:
    """SecretRecord rejects hive prefixes without three components."""
    with pytest.raises(ValueError, match="Malformed hive prefix"):
        SecretRecord.from_raw("name:value", secret_type="LSA", source="a.7z", hostname="Host", prefix="bad_prefix")

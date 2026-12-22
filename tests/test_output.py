# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for output formatting."""

import csv
import io
import json

import pytest

from orc2hashes.output import format_output
from orc2hashes.records import RECORD_FIELDS, HashRecord, Record, SecretRecord
from tests.helpers import PREFIX_A, ZERO_SNAPSHOT, hash_line

FULL_PREFIX = f"{PREFIX_A}_{ZERO_SNAPSHOT}"


def make_hash(
    username: str = "alice",
    rid: str = "1001",
    *,
    history_index: int | None = None,
    nt_hash: str = "11" * 16,
) -> HashRecord:
    """Build a sample HashRecord."""
    raw_username = username if history_index is None else f"{username}_history{history_index}"
    return HashRecord.from_raw(
        hash_line(raw_username, rid, nt_hash=nt_hash),
        source="ORC_Test_Host_General.7z",
        hostname="Host",
        prefix=FULL_PREFIX,
    )


def make_secret(
    raw: str = "dpapi_machinekey:0xabc\ndpapi_userkey:0xdef",
    secret_type: str = "LSA",
) -> SecretRecord:
    """Build a sample SecretRecord."""
    return SecretRecord.from_raw(
        raw,
        secret_type=secret_type,
        source="ORC_Test_Host_General.7z",
        hostname="Host",
        prefix=FULL_PREFIX,
    )


def test_format_jtr_keeps_only_hashes_with_trailing_newline() -> None:
    """JtR output contains only hash raw lines and a trailing newline."""
    first = make_hash("alice", "1001")
    secret = make_secret()
    second = make_hash("bob", "1002")

    output = format_output([first, secret, second], "jtr")

    assert output == f"{first.raw}\n{second.raw}\n"


def test_format_jtr_empty() -> None:
    """JtR output is empty when there are no records."""
    assert format_output([], "jtr") == ""


def test_format_jtr_includes_lsa_machine_hash() -> None:
    """LSA machine-account hashes are emitted in pwdump format with UID 0."""
    lm_hash = "a" * 32
    nt_hash = "b" * 32
    hash_record = make_hash("alice", "1001")
    machine = make_secret(f"SEVENKINGDOMS\\KINGSLANDING$:{lm_hash}:{nt_hash}:::", "LSA")
    plain = make_secret("SEVENKINGDOMS\\KINGSLANDING$:plain_password_hex:deadbeef", "LSA")
    kerberos = make_secret("SEVENKINGDOMS\\KINGSLANDING$:aes256:abcd", "LSA_KERBEROS")
    wrong_name = make_secret(f"notmachine:{lm_hash}:{nt_hash}:::", "LSA")
    raw_type = make_secret(f"MACHINE$:{lm_hash}:{nt_hash}:::", "LSA_RAW")

    output = format_output([hash_record, machine, plain, kerberos, wrong_name, raw_type], "jtr")

    assert output == f"{hash_record.raw}\nSEVENKINGDOMS\\KINGSLANDING$:0:{lm_hash}:{nt_hash}:::\n"


def test_format_json_structure() -> None:
    """JSON output contains ordered fields, booleans, nulls and UTF-8 text."""
    records: list[Record] = [
        make_hash("josé", "1001"),
        make_hash("alice", "1002", history_index=0),
        make_secret(),
    ]

    text = format_output(records, "json")

    assert text.endswith("\n")
    assert "josé" in text
    payload = json.loads(text)
    assert [item["record_type"] for item in payload] == ["hash", "hash", "lsa_secret"]
    assert list(payload[0].keys()) == list(RECORD_FIELDS)
    assert payload[0]["source"] == "ORC_Test_Host_General.7z"
    assert payload[0]["is_history"] is False
    assert payload[0]["history_index"] is None
    assert payload[0]["secret_type"] is None
    assert payload[1]["username"] == "alice"
    assert payload[1]["is_history"] is True
    assert payload[1]["history_index"] == 0
    assert payload[2]["secret_name"] == "dpapi_machinekey"
    assert payload[2]["secret_value"] == "0xabc\ndpapi_userkey:0xdef"
    assert payload[2]["username"] is None


def test_format_json_empty() -> None:
    """JSON output for no records is an empty array."""
    assert format_output([], "json") == "[]\n"


def test_format_csv_structure_and_roundtrip() -> None:
    """CSV output has a header, string cells and round-trips multiline values."""
    records: list[Record] = [
        make_hash("alice", "1001"),
        make_hash("alice", "1001", history_index=2),
        make_secret("dpapi_machinekey:0xabc\ndpapi_userkey:0xdef"),
    ]

    text = format_output(records, "csv")

    assert text.endswith("\n")
    reader = csv.DictReader(io.StringIO(text))
    assert reader.fieldnames == list(RECORD_FIELDS)
    rows = list(reader)
    assert len(rows) == 3
    assert rows[0]["record_type"] == "hash"
    assert rows[0]["is_history"] == "false"
    assert rows[0]["history_index"] == ""
    assert rows[0]["secret_type"] == ""
    assert rows[1]["is_history"] == "true"
    assert rows[1]["history_index"] == "2"
    assert rows[2]["record_type"] == "lsa_secret"
    assert rows[2]["secret_value"] == "0xabc\ndpapi_userkey:0xdef"
    assert rows[2]["raw"] == "dpapi_machinekey:0xabc\ndpapi_userkey:0xdef"


def test_format_csv_empty_has_header() -> None:
    """CSV output for no records still contains the header row."""
    text = format_output([], "csv")

    assert text == ",".join(RECORD_FIELDS) + "\n"


def test_format_invalid() -> None:
    """Unsupported output formats raise ValueError."""
    with pytest.raises(ValueError, match="Unsupported output format"):
        format_output([], "xml")

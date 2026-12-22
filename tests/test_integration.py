# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Integration tests against the local reference DFIR-Orc archive."""

import csv
import io
import json
import stat
import subprocess
import sys
from collections import Counter
from pathlib import Path

from records import RECORD_FIELDS
from tests.helpers import HASH_ADMIN, HASH_DEFAULT_ACCOUNT, HASH_GUEST

REPO_ROOT = Path(__file__).resolve().parents[1]
CLI_PATH = REPO_ROOT / "orc2hashes.py"
ARCHIVE_NAME = "ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z"
HOSTNAME = "kingslanding.sevenkingdoms.local"
EXPECTED_HASHES = [HASH_ADMIN, HASH_GUEST, HASH_DEFAULT_ACCOUNT]
EXPECTED_LSA_HASHES = [
    "SEVENKINGDOMS\\KINGSLANDING$:0:aad3b435b51404eeaad3b435b51404ee:0784bd05732a9c7a24c3f72e78b4933d:::",
    "SEVENKINGDOMS\\KINGSLANDING$:0:aad3b435b51404eeaad3b435b51404ee:c4a97d757c54e0d7f5adbcea1ea2babe:::",
]


def run_cli(archive: Path, temp_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run orc2hashes.py against the reference archive."""
    command = [
        sys.executable,
        str(CLI_PATH),
        "-i",
        str(archive),
        "-d",
        str(temp_dir),
        "--quiet",
        *args,
    ]
    return subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True, check=False)


def test_reference_jtr_output(reference_archive: Path, tmp_path: Path) -> None:
    """The reference archive extracts the expected three JtR hash lines."""
    output = tmp_path / "hashes.txt"
    result = run_cli(reference_archive, tmp_path, "-o", str(output))

    assert result.returncode == 0, result.stderr
    assert output.read_text(encoding="utf-8") == "\n".join(EXPECTED_HASHES + EXPECTED_LSA_HASHES) + "\n"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert list(tmp_path.iterdir()) == [output]


def test_reference_json_output(reference_archive: Path, tmp_path: Path) -> None:
    """The reference archive produces structured hashes and LSA secrets in JSON."""
    output = tmp_path / "hashes.json"
    result = run_cli(reference_archive, tmp_path, "--output-format", "json", "-o", str(output))

    assert result.returncode == 0, result.stderr
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert len(payload) == 18
    assert all(list(item.keys()) == list(RECORD_FIELDS) for item in payload)
    assert Counter(item["record_type"] for item in payload) == {"hash": 3, "lsa_secret": 15}
    assert {item["source"] for item in payload} == {ARCHIVE_NAME}
    assert {item["hostname"] for item in payload} == {HOSTNAME}

    hashes = [item for item in payload if item["record_type"] == "hash"]
    assert [item["raw"] for item in hashes] == EXPECTED_HASHES
    assert [(item["username"], item["rid"]) for item in hashes] == [
        ("Administrator", "500"),
        ("Guest", "501"),
        ("DefaultAccount", "503"),
    ]
    assert all(item["is_history"] is False for item in hashes)
    assert all(item["history_index"] is None for item in hashes)

    secrets = [item for item in payload if item["record_type"] == "lsa_secret"]
    assert Counter(item["secret_type"] for item in secrets) == {
        "LSA": 7,
        "LSA_KERBEROS": 6,
        "LSA_RAW": 2,
    }
    nlkm_history = next(item for item in secrets if item["secret_name"] == "NL$KM" and item["is_history"] is True)
    assert nlkm_history["raw"].startswith("NL$KM_history:")
    assert nlkm_history["secret_value"]
    dpapi = next(item for item in secrets if item["secret_name"] == "dpapi_machinekey")
    assert "\n" in dpapi["secret_value"]
    assert dpapi["raw"].startswith("dpapi_machinekey:")


def test_reference_csv_output(reference_archive: Path, tmp_path: Path) -> None:
    """The reference archive produces the same records in CSV format."""
    output = tmp_path / "hashes.csv"
    result = run_cli(reference_archive, tmp_path, "--output-format", "csv", "-o", str(output))

    assert result.returncode == 0, result.stderr
    text = output.read_text(encoding="utf-8")
    reader = csv.DictReader(io.StringIO(text))
    assert reader.fieldnames == list(RECORD_FIELDS)
    rows = list(reader)
    assert len(rows) == 18
    assert Counter(row["record_type"] for row in rows) == {"hash": 3, "lsa_secret": 15}
    assert [row["raw"] for row in rows if row["record_type"] == "hash"] == EXPECTED_HASHES
    assert {row["source"] for row in rows} == {ARCHIVE_NAME}
    nlkm_history = next(row for row in rows if row["secret_name"] == "NL$KM" and row["is_history"] == "true")
    assert nlkm_history["raw"].startswith("NL$KM_history:")
    dpapi = next(row for row in rows if row["secret_name"] == "dpapi_machinekey")
    assert "\n" in dpapi["secret_value"]

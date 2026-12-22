# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for the DFIR-Orc processor and its helpers."""

import logging
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

import orc2hashes.processor as processor_module
from orc2hashes.processor import (
    OrcProcessor,
    _is_getthis_entry,
    _is_systemhives_entry,
    _parse_hive_filename,
    _resolve_temp_base,
)
from orc2hashes.records import HashRecord, Record, SecretRecord
from tests.helpers import PREFIX_A, PREFIX_B, ZERO_SNAPSHOT, FakeExtractorState, hash_line, hive_arcname

FULL_PREFIX_A = f"{PREFIX_A}_{ZERO_SNAPSHOT}"
FULL_PREFIX_B = f"{PREFIX_B}_{ZERO_SNAPSHOT}"


def make_hives(
    prefix: str,
    *,
    system: bool = True,
    sam: bool = True,
    security: bool = True,
) -> dict[str, bytes]:
    """Build dummy hive payloads for a prefix."""
    result: dict[str, bytes] = {}
    if system:
        result[hive_arcname(prefix, "SYSTEM")] = b"system"
    if sam:
        result[hive_arcname(prefix, "SAM")] = b"sam"
    if security:
        result[hive_arcname(prefix, "SECURITY")] = b"security"
    return result


def run_process(archive: Path, temp_dir: Path, *, max_unpacked_size: int = 4 * 1024**3) -> list[Record]:
    """Process an archive with a dedicated temporary directory and clean up."""
    processor = OrcProcessor(temp_dir=str(temp_dir), max_unpacked_size=max_unpacked_size)
    try:
        return processor.process_archive(archive)
    finally:
        processor.cleanup()


def test_resolve_temp_base_priority(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """--temp-dir wins over TMPDIR and the default is /tmp."""
    base_a = tmp_path / "a"
    base_b = tmp_path / "b"
    base_a.mkdir()
    base_b.mkdir()

    monkeypatch.setenv("TMPDIR", str(base_b))
    assert _resolve_temp_base(str(base_a)) == base_a
    assert _resolve_temp_base(None) == base_b

    monkeypatch.delenv("TMPDIR", raising=False)
    assert _resolve_temp_base(None) == Path("/tmp")  # noqa: S108


def test_resolve_temp_base_fallbacks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without /tmp, fall back to TEMP then the system temp directory."""
    temp_dir = tmp_path / "temp"
    temp_dir.mkdir()
    missing = tmp_path / "missing"
    file_path = tmp_path / "file.txt"
    file_path.write_text("x", encoding="utf-8")
    monkeypatch.delenv("TMPDIR", raising=False)
    monkeypatch.setattr(processor_module, "_posix_tmp_dir", lambda: None)

    monkeypatch.setenv("TEMP", str(temp_dir))
    assert _resolve_temp_base(None) == temp_dir

    monkeypatch.setenv("TEMP", str(missing))
    with pytest.raises(FileNotFoundError, match="TEMP"):
        _resolve_temp_base(None)

    monkeypatch.setenv("TEMP", str(file_path))
    with pytest.raises(ValueError, match="TEMP"):
        _resolve_temp_base(None)

    monkeypatch.delenv("TEMP", raising=False)
    monkeypatch.setattr(processor_module.tempfile, "gettempdir", lambda: str(temp_dir))
    assert _resolve_temp_base(None) == temp_dir


def test_resolve_temp_base_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing or non-directory temp paths produce explicit errors."""
    missing = tmp_path / "missing"
    with pytest.raises(FileNotFoundError, match="--temp-dir"):
        _resolve_temp_base(str(missing))

    monkeypatch.setenv("TMPDIR", str(missing))
    with pytest.raises(FileNotFoundError, match="TMPDIR"):
        _resolve_temp_base(None)

    file_path = tmp_path / "file.txt"
    file_path.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        _resolve_temp_base(str(file_path))

    monkeypatch.setenv("TMPDIR", str(file_path))
    with pytest.raises(ValueError, match="not a directory"):
        _resolve_temp_base(None)


def test_temp_dir_lifecycle(tmp_path: Path) -> None:
    """Temporary extraction directories are created and cleaned unless kept."""
    processor = OrcProcessor(temp_dir=str(tmp_path))
    temp_dir = processor.temp_dir
    assert temp_dir.is_dir()
    assert temp_dir.parent == tmp_path
    processor.cleanup()
    assert not temp_dir.exists()

    kept_processor = OrcProcessor(temp_dir=str(tmp_path), keep_temp=True)
    kept_dir = kept_processor.temp_dir
    kept_processor.cleanup()
    assert kept_dir.is_dir()
    shutil.rmtree(kept_dir)


def test_invalid_max_unpacked_size(tmp_path: Path) -> None:
    """Non-positive size limits are rejected."""
    with pytest.raises(ValueError, match="positive"):
        OrcProcessor(temp_dir=str(tmp_path), max_unpacked_size=0)


@pytest.mark.parametrize(
    ("name", "expected_type"),
    [
        (f"{PREFIX_A}_1000000018E6B_4_SYSTEM_{ZERO_SNAPSHOT}.data", "SYSTEM"),
        (f"{PREFIX_A}_1000000018E4F_4_SAM_{ZERO_SNAPSHOT}.data", "SAM"),
        (f"{PREFIX_A}_1000000018E51_4_SECURITY_{ZERO_SNAPSHOT}.data", "SECURITY"),
    ],
)
def test_parse_hive_filename_valid(name: str, expected_type: str) -> None:
    """Valid hive filenames are parsed into prefix and type."""
    assert _parse_hive_filename(Path(name)) == (f"{PREFIX_A}_{ZERO_SNAPSHOT}", expected_type)


@pytest.mark.parametrize(
    "name",
    [
        "not_a_hive.data",
        f"{PREFIX_A}_1000000018E6B_4_OTHER_{ZERO_SNAPSHOT}.data",
        f"{PREFIX_A}_XYZ_4_SYSTEM_{ZERO_SNAPSHOT}.data",
        f"{PREFIX_A}_1000000018E6B_4_SYSTEM.data",
    ],
)
def test_parse_hive_filename_invalid(name: str) -> None:
    """Invalid hive filenames are rejected."""
    assert _parse_hive_filename(Path(name)) is None


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("GetThis_Default.7z", True),
        ("folder/GetThis_Default.7z", True),
        ("folder\\GetThis_Default.7z", True),
        ("NotGetThis_Default.7z", False),
        ("GetThis_Default.7z.bak", False),
    ],
)
def test_is_getthis_entry(name: str, expected: bool) -> None:
    """GetThis_Default.7z matching is restricted to the exact basename."""
    assert _is_getthis_entry(name) is expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("SystemHives", True),
        ("SystemHives/", True),
        ("SystemHives/file.data", True),
        ("SystemHives\\file.data", True),
        ("SystemHives_backup/file.data", False),
        ("other/SystemHives/file.data", False),
    ],
)
def test_is_systemhives_entry(name: str, expected: bool) -> None:
    """Only entries under the SystemHives directory are selected."""
    assert _is_systemhives_entry(name) is expected


def test_pairs_by_prefix_and_deduplicates(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """Hashes are paired by prefix, deduplicated and keep their first provenance."""
    archive = make_orc_archive(make_hives(PREFIX_A) | make_hives(PREFIX_B))
    hash_a = hash_line("alice", "1001", nt_hash="11" * 16)
    hash_b = hash_line("bob", "1002", nt_hash="22" * 16)
    hash_c = hash_line("carol", "1003", nt_hash="33" * 16)
    fake_extractor.sam_hashes[PREFIX_A] = [hash_a, hash_b]
    fake_extractor.sam_hashes[PREFIX_B] = [hash_b, hash_c]

    records = run_process(archive, tmp_path)

    hash_records = [record for record in records if isinstance(record, HashRecord)]
    assert [record.raw for record in hash_records] == [hash_a, hash_b, hash_c]
    assert [record.prefix for record in hash_records] == [FULL_PREFIX_A, FULL_PREFIX_A, FULL_PREFIX_B]
    assert all(record.source == "ORC_Test_Host_General.7z" for record in hash_records)
    assert all(record.hostname == "Host" for record in hash_records)

    sam_keys = [key for kind, key, _ in fake_extractor.calls if kind == "sam"]
    assert sam_keys == [PREFIX_A, PREFIX_B]


def test_prefix_without_sam_extracts_lsa_without_fallback(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A prefix without SAM still extracts LSA secrets and never borrows another SAM."""
    archive = make_orc_archive(make_hives(PREFIX_A, sam=False) | make_hives(PREFIX_B))
    hash_b = hash_line("bob", "1002")
    fake_extractor.sam_hashes[PREFIX_B] = [hash_b]
    fake_extractor.lsa_secrets[PREFIX_A] = [("LSA", "MachineA:value")]
    fake_extractor.lsa_secrets[PREFIX_B] = [("LSA", "MachineB:value")]

    with caplog.at_level(logging.WARNING, logger="orc2hashes"):
        records = run_process(archive, tmp_path)

    hashes = [record for record in records if isinstance(record, HashRecord)]
    secrets = [record for record in records if isinstance(record, SecretRecord)]
    assert [record.raw for record in hashes] == [hash_b]
    assert hashes[0].prefix == FULL_PREFIX_B
    assert [record.prefix for record in secrets] == [FULL_PREFIX_A, FULL_PREFIX_B]
    assert [record.secret_name for record in secrets] == ["MachineA", "MachineB"]
    assert [key for kind, key, _ in fake_extractor.calls if kind == "sam"] == [PREFIX_B]
    assert [key for kind, key, _ in fake_extractor.calls if kind == "lsa"] == [PREFIX_A, PREFIX_B]
    assert "has no SAM file (hash extraction unavailable)" in caplog.text
    assert PREFIX_A in caplog.text


def test_only_incomplete_prefixes_raise(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """When no usable prefix exists, processing fails explicitly."""
    archive = make_orc_archive(make_hives(PREFIX_A, sam=False, security=False) | make_hives(PREFIX_B, system=False))

    with pytest.raises(FileNotFoundError, match="No complete SYSTEM/SAM or SYSTEM/SECURITY hive set found"):
        run_process(archive, tmp_path)

    assert fake_extractor.calls == []


def test_per_pair_error_is_isolated(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A failed SYSTEM/SAM pair does not abort other prefixes."""
    archive = make_orc_archive(make_hives(PREFIX_A) | make_hives(PREFIX_B))
    hash_b = hash_line("bob", "1002")
    fake_extractor.sam_errors.add(PREFIX_A)
    fake_extractor.sam_hashes[PREFIX_B] = [hash_b]

    with caplog.at_level(logging.WARNING, logger="orc2hashes"):
        records = run_process(archive, tmp_path)

    assert [record.raw for record in records] == [hash_b]
    assert "Failed to extract hashes from archive" in caplog.text
    assert PREFIX_A in caplog.text
    assert "hash extraction completed with 1 failed pair(s) out of 2" in caplog.text


def test_all_hash_pairs_failing_raises(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """When every hash pair fails and no SECURITY exists, an explicit error is raised."""
    archive = make_orc_archive(make_hives(PREFIX_A, security=False) | make_hives(PREFIX_B, security=False))
    fake_extractor.sam_errors.update({PREFIX_A, PREFIX_B})

    with pytest.raises(RuntimeError, match="All 2 SYSTEM/SAM extraction"):
        run_process(archive, tmp_path)


def test_all_hash_pairs_failing_keeps_lsa_results(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """When hashes fail completely but LSA extraction succeeds, secrets are returned."""
    archive = make_orc_archive(make_hives(PREFIX_A))
    fake_extractor.sam_errors.add(PREFIX_A)
    fake_extractor.lsa_secrets[PREFIX_A] = [("LSA", "Machine:value")]

    with caplog.at_level(logging.WARNING, logger="orc2hashes"):
        records = run_process(archive, tmp_path)

    secrets = [record for record in records if isinstance(record, SecretRecord)]
    assert [record.secret_name for record in secrets] == ["Machine"]
    assert "All 1 SYSTEM/SAM extraction(s) failed in archive" in caplog.text
    assert "partial results kept" in caplog.text


def test_all_extraction_failing_raises(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """When hash and LSA extraction both fail entirely, processing raises."""
    archive = make_orc_archive(make_hives(PREFIX_A))
    fake_extractor.sam_errors.add(PREFIX_A)
    fake_extractor.lsa_errors.add(PREFIX_A)

    with pytest.raises(RuntimeError, match="All hash and LSA extraction attempts failed"):
        run_process(archive, tmp_path)


def test_no_system_hives_raises(make_orc_archive: Callable[..., Path], tmp_path: Path) -> None:
    """An archive without SYSTEM hives fails with an explicit error."""
    archive = make_orc_archive(
        {
            hive_arcname(PREFIX_A, "SAM"): b"sam",
            hive_arcname(PREFIX_A, "SECURITY"): b"security",
        },
    )

    with pytest.raises(FileNotFoundError, match="No SYSTEM hive files found"):
        run_process(archive, tmp_path)


def test_no_sam_or_security_raises(make_orc_archive: Callable[..., Path], tmp_path: Path) -> None:
    """An archive with only SYSTEM hives fails with an explicit error."""
    archive = make_orc_archive({hive_arcname(PREFIX_A, "SYSTEM"): b"system"})

    with pytest.raises(FileNotFoundError, match="No SAM or SECURITY hive files found"):
        run_process(archive, tmp_path)


def test_missing_getthis_raises(make_orc_archive: Callable[..., Path], tmp_path: Path) -> None:
    """An archive without GetThis_Default.7z fails explicitly."""
    archive = make_orc_archive(include_getthis=False, outer_entries={"dummy.txt": b"x"})

    with pytest.raises(FileNotFoundError, match=r"GetThis_Default\.7z not found"):
        run_process(archive, tmp_path)


def test_missing_systemhives_raises(make_orc_archive: Callable[..., Path], tmp_path: Path) -> None:
    """A GetThis archive without SystemHives entries fails explicitly."""
    archive = make_orc_archive(extra_inner_entries={"other/file.txt": b"x"})

    with pytest.raises(FileNotFoundError, match="No SystemHives found"):
        run_process(archive, tmp_path)


def test_multiple_hives_same_prefix(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Multiple SYSTEM files for one prefix are processed and deduplicated."""
    hives = {
        hive_arcname(PREFIX_A, "SYSTEM"): b"system1",
        hive_arcname(PREFIX_A, "SYSTEM", frn="1000000018E70", code=5): b"system2",
        hive_arcname(PREFIX_A, "SAM"): b"sam",
        hive_arcname(PREFIX_A, "SECURITY"): b"security",
    }
    archive = make_orc_archive(hives)
    expected = hash_line("alice", "1001")
    fake_extractor.sam_hashes[PREFIX_A] = [expected]

    with caplog.at_level(logging.WARNING, logger="orc2hashes"):
        records = run_process(archive, tmp_path)

    assert [record.raw for record in records] == [expected]
    assert sum(1 for kind, _, _ in fake_extractor.calls if kind == "sam") == 2
    assert "Multiple SYSTEM/SAM/SECURITY files" in caplog.text


def test_lsa_secrets_deduplicated_and_history_flagged(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """LSA secrets are deduplicated per archive and history names are flagged."""
    archive = make_orc_archive(make_hives(PREFIX_A) | make_hives(PREFIX_B))
    machine_secret = "SEVENKINGDOMS\\KINGSLANDING$:aad3b435b51404eeaad3b435b51404ee:0784"
    fake_extractor.lsa_secrets[PREFIX_A] = [
        ("LSA", machine_secret),
        ("LSA_RAW", "NL$KM_history:abcd"),
    ]
    fake_extractor.lsa_secrets[PREFIX_B] = [
        ("LSA", machine_secret),
        ("LSA", "Other:secret"),
    ]

    records = run_process(archive, tmp_path)

    secrets = [record for record in records if isinstance(record, SecretRecord)]
    assert len(secrets) == 3
    assert secrets[0].prefix == FULL_PREFIX_A
    assert secrets[0].secret_name == "SEVENKINGDOMS\\KINGSLANDING$"
    assert secrets[0].secret_value == "aad3b435b51404eeaad3b435b51404ee:0784"
    assert secrets[1].secret_name == "NL$KM"
    assert secrets[1].is_history is True
    assert secrets[1].secret_value == "abcd"
    assert secrets[2].prefix == FULL_PREFIX_B
    assert secrets[2].secret_name == "Other"


def test_lsa_error_is_isolated(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An LSA pair failure does not abort hashes or other prefixes."""
    archive = make_orc_archive(make_hives(PREFIX_A) | make_hives(PREFIX_B))
    hash_a = hash_line("alice", "1001")
    hash_b = hash_line("bob", "1002")
    fake_extractor.sam_hashes[PREFIX_A] = [hash_a]
    fake_extractor.sam_hashes[PREFIX_B] = [hash_b]
    fake_extractor.lsa_errors.add(PREFIX_B)
    fake_extractor.lsa_secrets[PREFIX_A] = [("LSA", "Name:value")]

    with caplog.at_level(logging.WARNING, logger="orc2hashes"):
        records = run_process(archive, tmp_path)

    assert [record.raw for record in records if isinstance(record, HashRecord)] == [hash_a, hash_b]
    secrets = [record for record in records if isinstance(record, SecretRecord)]
    assert [record.secret_name for record in secrets] == ["Name"]
    assert "Failed to extract LSA secrets" in caplog.text
    assert "LSA extraction completed with 1 failed pair(s) out of 2" in caplog.text


def test_all_lsa_pairs_failing_does_not_raise(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Failure of all LSA pairs is logged without losing extracted hashes."""
    archive = make_orc_archive(make_hives(PREFIX_A) | make_hives(PREFIX_B))
    hash_a = hash_line("alice", "1001")
    fake_extractor.sam_hashes[PREFIX_A] = [hash_a]
    fake_extractor.lsa_errors.update({PREFIX_A, PREFIX_B})

    with caplog.at_level(logging.WARNING, logger="orc2hashes"):
        records = run_process(archive, tmp_path)

    assert [record.raw for record in records if isinstance(record, HashRecord)] == [hash_a]
    assert "All 2 LSA secret extraction(s) failed" in caplog.text


def test_missing_security_skips_lsa(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A prefix without SECURITY still extracts hashes but no LSA secrets."""
    archive = make_orc_archive(make_hives(PREFIX_A, security=False))
    expected = hash_line("alice", "1001")
    fake_extractor.sam_hashes[PREFIX_A] = [expected]

    with caplog.at_level(logging.WARNING, logger="orc2hashes"):
        records = run_process(archive, tmp_path)

    assert [record.raw for record in records] == [expected]
    assert [kind for kind, _, _ in fake_extractor.calls] == ["sam"]
    assert "has no SECURITY file" in caplog.text


def test_lsa_only_archive_extracts_secrets(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An archive with SYSTEM and SECURITY but no SAM extracts LSA secrets only."""
    archive = make_orc_archive(make_hives(PREFIX_A, sam=False))
    fake_extractor.lsa_secrets[PREFIX_A] = [("LSA", "Machine:value")]

    with caplog.at_level(logging.WARNING, logger="orc2hashes"):
        records = run_process(archive, tmp_path)

    assert len(records) == 1
    assert isinstance(records[0], SecretRecord)
    assert records[0].secret_name == "Machine"
    assert [kind for kind, _, _ in fake_extractor.calls] == ["lsa"]
    assert "has no SAM file (hash extraction unavailable)" in caplog.text


def test_lsa_only_archive_all_fail_raises(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """When only LSA extraction is possible and it fails, processing raises."""
    archive = make_orc_archive(make_hives(PREFIX_A, sam=False))
    fake_extractor.lsa_errors.add(PREFIX_A)

    with pytest.raises(RuntimeError, match="All 1 SYSTEM/SECURITY extraction"):
        run_process(archive, tmp_path)


def test_no_records_logs_warning(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Successful extraction yielding no records logs a warning."""
    archive = make_orc_archive(make_hives(PREFIX_A))
    fake_extractor.sam_hashes[PREFIX_A] = []
    fake_extractor.lsa_secrets[PREFIX_A] = []

    with caplog.at_level(logging.WARNING, logger="orc2hashes"):
        records = run_process(archive, tmp_path)

    assert records == []
    assert "no hashes or LSA secrets were extracted" in caplog.text


def test_malformed_hash_line_is_ignored(
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Malformed hash lines are logged and skipped."""
    archive = make_orc_archive(make_hives(PREFIX_A))
    fake_extractor.sam_hashes[PREFIX_A] = ["too:few:fields"]

    with caplog.at_level(logging.WARNING, logger="orc2hashes"):
        records = run_process(archive, tmp_path)

    assert records == []
    assert "Ignoring malformed hash line" in caplog.text


def test_max_unpacked_size_rejects_archive(make_orc_archive: Callable[..., Path], tmp_path: Path) -> None:
    """The uncompressed size limit is enforced before extraction."""
    archive = make_orc_archive(make_hives(PREFIX_A))

    with pytest.raises(ValueError, match="exceed max uncompressed size"):
        run_process(archive, tmp_path, max_unpacked_size=1)

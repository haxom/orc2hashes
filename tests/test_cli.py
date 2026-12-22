# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for the orc2hashes command line interface."""

import csv
import io
import json
import os
import shutil
import stat
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from orc2hashes import __version__
from orc2hashes.cli import main
from tests.helpers import (
    PREFIX_A,
    FakeExtractorState,
    hash_line,
    hive_arcname,
)

SAMPLE_HASH_A = hash_line("alice", "1001", nt_hash="11" * 16)
SAMPLE_HASH_B = hash_line("bob", "1002", nt_hash="22" * 16)


def run_cli(monkeypatch: pytest.MonkeyPatch, *args: str) -> int:
    """Run orc2hashes.main with the given CLI arguments."""
    monkeypatch.setattr(sys, "argv", ["orc2hashes", *args])
    return main()


def sample_hives(prefix: str = PREFIX_A) -> dict[str, bytes]:
    """Build dummy hive entries for a complete prefix."""
    return {hive_arcname(prefix, hive_type): b"data" for hive_type in ("SYSTEM", "SAM", "SECURITY")}


def test_cli_outputs_and_permissions(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """CLI writes JtR, JSON and CSV outputs with 0600 permissions."""
    archive = make_orc_archive(sample_hives())
    fake_extractor.sam_hashes[PREFIX_A] = [SAMPLE_HASH_A, SAMPLE_HASH_B]
    fake_extractor.lsa_secrets[PREFIX_A] = [("LSA", "Machine:lm:nt:::")]
    base = tmp_path / "temp"
    base.mkdir()
    out_dir = tmp_path / "out"

    jtr_path = out_dir / "hashes.txt"
    rc = run_cli(monkeypatch, "-i", str(archive), "-o", str(jtr_path), "-d", str(base), "--quiet")
    assert rc == 0
    assert jtr_path.read_text(encoding="utf-8") == f"{SAMPLE_HASH_A}\n{SAMPLE_HASH_B}\n"
    assert stat.S_IMODE(jtr_path.stat().st_mode) == 0o600
    assert list(base.iterdir()) == []

    json_path = out_dir / "hashes.json"
    json_path.write_text("old", encoding="utf-8")
    json_path.chmod(0o644)
    rc = run_cli(
        monkeypatch,
        "-i",
        str(archive),
        "--output-format",
        "json",
        "-o",
        str(json_path),
        "-d",
        str(base),
        "--quiet",
    )
    assert rc == 0
    assert stat.S_IMODE(json_path.stat().st_mode) == 0o600
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert [item["record_type"] for item in payload] == ["hash", "hash", "lsa_secret"]
    assert payload[0]["source"] == "ORC_Test_Host_General.7z"
    assert payload[0]["hostname"] == "Host"
    assert payload[2]["secret_name"] == "Machine"

    capsys.readouterr()
    rc = run_cli(
        monkeypatch,
        "-i",
        str(archive),
        "--output-format",
        "csv",
        "-d",
        str(base),
        "--quiet",
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    rows = list(csv.DictReader(io.StringIO(captured.out)))
    assert [row["record_type"] for row in rows] == ["hash", "hash", "lsa_secret"]
    assert rows[2]["secret_value"] == "lm:nt:::"


def test_cli_json_stdout_is_clean(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """JSON on stdout can be parsed without log lines mixed in."""
    archive = make_orc_archive(sample_hives())
    fake_extractor.sam_hashes[PREFIX_A] = [SAMPLE_HASH_A]
    base = tmp_path / "temp"
    base.mkdir()

    rc = run_cli(monkeypatch, "-i", str(archive), "--output-format", "json", "-d", str(base))
    captured = capsys.readouterr()
    assert rc == 0
    payload = json.loads(captured.out)
    assert len(payload) == 1
    assert payload[0]["raw"] == SAMPLE_HASH_A
    assert "Hash from archive" not in captured.err


def test_cli_lsa_only_archive(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """An archive without SAM still outputs LSA secrets in structured formats."""
    hives = {
        hive_arcname(PREFIX_A, "SYSTEM"): b"system",
        hive_arcname(PREFIX_A, "SECURITY"): b"security",
    }
    archive = make_orc_archive(hives)
    lm_hash = "a" * 32
    nt_hash = "b" * 32
    fake_extractor.lsa_secrets[PREFIX_A] = [("LSA", f"SERVER$:{lm_hash}:{nt_hash}:::")]
    base = tmp_path / "temp"
    base.mkdir()
    out_json = tmp_path / "secrets.json"
    out_jtr = tmp_path / "hashes.txt"

    rc = run_cli(
        monkeypatch,
        "-i",
        str(archive),
        "--output-format",
        "json",
        "-o",
        str(out_json),
        "-d",
        str(base),
        "--quiet",
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "has no SAM file (hash extraction unavailable)" in captured.err
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(payload) == 1
    assert payload[0]["record_type"] == "lsa_secret"
    assert payload[0]["secret_name"] == "SERVER$"

    rc = run_cli(
        monkeypatch,
        "-i",
        str(archive),
        "-o",
        str(out_jtr),
        "-d",
        str(base),
        "--quiet",
    )
    capsys.readouterr()
    assert rc == 0
    assert out_jtr.read_text(encoding="utf-8") == f"SERVER$:0:{lm_hash}:{nt_hash}:::\n"
    assert stat.S_IMODE(out_jtr.stat().st_mode) == 0o600


def test_cli_multiple_archives_and_directory(
    monkeypatch: pytest.MonkeyPatch,
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """Several archives and directories are combined and keep their sources."""
    hives = sample_hives()
    archive_a = make_orc_archive(hives, name="ORC_Test_HostA_General.7z")
    archive_b = make_orc_archive(hives, name="ORC_Test_HostB_General.7z")
    batch_dir = tmp_path / "batch"
    batch_dir.mkdir()
    shutil.copy2(archive_a, batch_dir / archive_a.name)
    shutil.copy2(archive_b, batch_dir / archive_b.name)
    fake_extractor.sam_hashes[PREFIX_A] = [SAMPLE_HASH_A]
    base = tmp_path / "temp"
    base.mkdir()

    out_json = tmp_path / "batch.json"
    rc = run_cli(
        monkeypatch,
        "-i",
        str(batch_dir),
        "--output-format",
        "json",
        "-o",
        str(out_json),
        "-d",
        str(base),
        "--quiet",
    )
    assert rc == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(payload) == 2
    assert {item["source"] for item in payload} == {"ORC_Test_HostA_General.7z", "ORC_Test_HostB_General.7z"}
    assert {item["hostname"] for item in payload} == {"HostA", "HostB"}

    out_multi = tmp_path / "multi.json"
    rc = run_cli(
        monkeypatch,
        "-i",
        str(archive_a),
        str(archive_a),
        str(archive_b),
        "--output-format",
        "json",
        "-o",
        str(out_multi),
        "-d",
        str(base),
        "--quiet",
    )
    assert rc == 0
    assert len(json.loads(out_multi.read_text(encoding="utf-8"))) == 2


def test_cli_directory_with_bad_archive_continues(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """A corrupt archive in a batch is reported while valid results are kept."""
    hives = sample_hives()
    archive = make_orc_archive(hives, name="ORC_Test_HostGood_General.7z")
    batch_dir = tmp_path / "batch"
    batch_dir.mkdir()
    shutil.copy2(archive, batch_dir / archive.name)
    (batch_dir / "bad.7z").write_bytes(b"not a 7z archive")
    fake_extractor.sam_hashes[PREFIX_A] = [SAMPLE_HASH_A]
    base = tmp_path / "temp"
    base.mkdir()
    out_json = tmp_path / "batch.json"

    rc = run_cli(
        monkeypatch,
        "-i",
        str(batch_dir),
        "--output-format",
        "json",
        "-o",
        str(out_json),
        "-d",
        str(base),
        "--quiet",
    )
    captured = capsys.readouterr()
    assert rc == 4
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(payload) == 1
    assert payload[0]["source"] == "ORC_Test_HostGood_General.7z"
    assert "Failed to process archive" in captured.err
    assert "Processing failed for 1 archive(s) out of 2" in captured.err


def test_cli_input_validation(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_orc_archive: Callable[..., Path],
    tmp_path: Path,
) -> None:
    """Invalid CLI inputs produce explicit messages and exit codes."""
    archive = make_orc_archive(sample_hives())
    text_file = tmp_path / "not7z.txt"
    text_file.write_text("x", encoding="utf-8")
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()

    rc = run_cli(monkeypatch, "-i", str(tmp_path / "missing.7z"))
    assert rc == 1
    assert "input path does not exist" in capsys.readouterr().err

    rc = run_cli(monkeypatch, "-i", str(text_file))
    assert rc == 2
    assert "must be a .7z archive" in capsys.readouterr().err

    rc = run_cli(monkeypatch, "-i", str(empty_dir))
    assert rc == 2
    assert "No .7z archive found in directory" in capsys.readouterr().err

    rc = run_cli(monkeypatch, "-i", str(archive), "-v", "NOPE")
    assert rc == 2
    assert "Invalid verbosity level" in capsys.readouterr().err

    rc = run_cli(monkeypatch, "-i", str(archive), "--max-unpacked-size", "0")
    assert rc == 2
    assert "positive integer" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, "-i", str(archive), "--output-format", "xml")
    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_cli_temp_directory_validation_and_cleanup(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """-d, TMPDIR and --keep-temp follow the documented rules."""
    archive = make_orc_archive(sample_hives())
    fake_extractor.sam_hashes[PREFIX_A] = [SAMPLE_HASH_A]
    base = tmp_path / "temp"
    base.mkdir()
    missing = tmp_path / "missing"
    file_path = tmp_path / "file.txt"
    file_path.write_text("x", encoding="utf-8")

    rc = run_cli(monkeypatch, "-i", str(archive), "-d", str(missing))
    assert rc == 1
    assert "--temp-dir" in capsys.readouterr().err
    assert not missing.exists()

    rc = run_cli(monkeypatch, "-i", str(archive), "-d", str(file_path))
    assert rc == 2
    assert "not a directory" in capsys.readouterr().err

    monkeypatch.setenv("TMPDIR", str(missing))
    rc = run_cli(monkeypatch, "-i", str(archive))
    assert rc == 1
    assert "TMPDIR" in capsys.readouterr().err
    assert not missing.exists()

    monkeypatch.setenv("TMPDIR", str(file_path))
    rc = run_cli(monkeypatch, "-i", str(archive))
    assert rc == 2
    assert "not a directory" in capsys.readouterr().err

    monkeypatch.setenv("TMPDIR", str(missing))
    rc = run_cli(monkeypatch, "-i", str(archive), "-d", str(base), "--quiet")
    assert rc == 0
    capsys.readouterr()
    assert not missing.exists()
    assert list(base.iterdir()) == []

    rc = run_cli(monkeypatch, "-i", str(archive), "-d", str(base), "--keep-temp", "--quiet")
    assert rc == 0
    capsys.readouterr()
    kept = list(base.iterdir())
    assert len(kept) == 1
    assert kept[0].is_dir()
    shutil.rmtree(kept[0])


def test_cli_logging_options(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """--quiet and --log-file control console and file logging."""
    archive = make_orc_archive(sample_hives())
    fake_extractor.sam_hashes[PREFIX_A] = [SAMPLE_HASH_A]
    base = tmp_path / "temp"
    base.mkdir()
    out_path = tmp_path / "hashes.txt"

    rc = run_cli(monkeypatch, "-i", str(archive), "-o", str(out_path), "-d", str(base))
    captured = capsys.readouterr()
    assert rc == 0
    assert "Archive ORC_Test_Host_General.7z" in captured.err
    assert SAMPLE_HASH_A not in captured.err

    log_path = tmp_path / "logs" / "run.log"
    rc = run_cli(
        monkeypatch,
        "-i",
        str(archive),
        "-o",
        str(out_path),
        "-d",
        str(base),
        "--quiet",
        "-v",
        "DEBUG",
        "--log-file",
        str(log_path),
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
    first_content = log_path.read_text(encoding="utf-8")
    assert " - INFO - " in first_content
    assert " - DEBUG - Hash from archive" in first_content
    assert SAMPLE_HASH_A in first_content

    rc = run_cli(
        monkeypatch,
        "-i",
        str(archive),
        "-o",
        str(out_path),
        "-d",
        str(base),
        "--quiet",
        "--log-file",
        str(log_path),
    )
    capsys.readouterr()
    assert rc == 0
    assert len(log_path.read_text(encoding="utf-8")) > len(first_content)

    log_dir = tmp_path / "logdir"
    log_dir.mkdir()
    rc = run_cli(monkeypatch, "-i", str(archive), "--log-file", str(log_dir), "-d", str(base))
    captured = capsys.readouterr()
    assert rc == 2
    assert "Cannot open log file" in captured.err


def test_cli_single_bad_archive_and_size_limit(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_orc_archive: Callable[..., Path],
    tmp_path: Path,
) -> None:
    """Single bad archives fail without output; size limit returns an error."""
    base = tmp_path / "temp"
    base.mkdir()
    out_path = tmp_path / "out.txt"
    bad_archive = tmp_path / "bad.7z"
    bad_archive.write_bytes(b"not a 7z archive")

    rc = run_cli(monkeypatch, "-i", str(bad_archive), "-o", str(out_path), "-d", str(base), "--quiet")
    captured = capsys.readouterr()
    assert rc == 4
    assert not out_path.exists()
    assert "Failed to process archive" in captured.err

    large_hives = {name: os.urandom(1_200_000) for name in sample_hives()}
    archive = make_orc_archive(large_hives)
    rc = run_cli(
        monkeypatch,
        "-i",
        str(archive),
        "-o",
        str(out_path),
        "-d",
        str(base),
        "--max-unpacked-size",
        "1",
        "--quiet",
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert not out_path.exists()
    assert "exceed max uncompressed size" in captured.err


def test_cli_rejects_symlink_output_and_log_file(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    make_orc_archive: Callable[..., Path],
    fake_extractor: FakeExtractorState,
    tmp_path: Path,
) -> None:
    """Symlinks are refused for both -o output and --log-file targets."""
    if not hasattr(os, "symlink"):
        pytest.skip("symlinks are not supported on this platform")
    archive = make_orc_archive(sample_hives())
    fake_extractor.sam_hashes[PREFIX_A] = [SAMPLE_HASH_A]
    base = tmp_path / "temp"
    base.mkdir()

    target = tmp_path / "target.txt"
    target.write_text("safe", encoding="utf-8")
    output_link = tmp_path / "out.txt"
    output_link.symlink_to(target)
    rc = run_cli(monkeypatch, "-i", str(archive), "-o", str(output_link), "-d", str(base))
    captured = capsys.readouterr()
    assert rc == 2
    assert target.read_text(encoding="utf-8") == "safe"
    assert "symlink" in captured.err

    log_target = tmp_path / "log_target.txt"
    log_target.write_text("safe", encoding="utf-8")
    log_link = tmp_path / "run.log"
    log_link.symlink_to(log_target)
    output_path = tmp_path / "out2.txt"
    rc = run_cli(
        monkeypatch,
        "-i",
        str(archive),
        "-o",
        str(output_path),
        "-d",
        str(base),
        "--log-file",
        str(log_link),
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert log_target.read_text(encoding="utf-8") == "safe"
    assert "symlink" in captured.err
    assert not output_path.exists()


def test_cli_version_and_help(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """--version and --help exit successfully with expected output."""
    with pytest.raises(SystemExit) as version_exit:
        run_cli(monkeypatch, "--version")
    assert version_exit.value.code == 0
    assert __version__ in capsys.readouterr().out

    with pytest.raises(SystemExit) as help_exit:
        run_cli(monkeypatch, "--help")
    assert help_exit.value.code == 0
    help_text = capsys.readouterr().out
    assert "--max-unpacked-size" in help_text
    assert "--log-file" in help_text

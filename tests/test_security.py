# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Tests for archive extraction security helpers."""

import os
from pathlib import Path

import pytest

from orc2hashes.processor import (
    _validate_archive_entry_name,
    _verify_extracted_directory,
    _verify_extracted_file,
)
from tests.helpers import PREFIX_A, ZERO_SNAPSHOT


@pytest.mark.parametrize(
    "name",
    [
        "GetThis_Default.7z",
        "SystemHives/data.txt",
        f"SystemHives/{PREFIX_A}_1000000018E6B_4_SYSTEM_{ZERO_SNAPSHOT}.data",
        "folder/sub/file.data",
    ],
)
def test_validate_archive_entry_name_accepts_safe(name: str) -> None:
    """Safe relative archive names are accepted."""
    _validate_archive_entry_name(name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        "bad\x00name",
        "../evil",
        "folder/../../evil",
        "folder\\..\\evil",
        "/etc/passwd",
        "\\windows\\system32",
        "C:/Windows/evil",
        "c:\\Windows\\evil",
    ],
)
def test_validate_archive_entry_name_rejects_unsafe(name: str) -> None:
    """Absolute, NUL and parent-traversal archive names are rejected."""
    with pytest.raises(ValueError, match="Unsafe"):
        _validate_archive_entry_name(name)


def test_verify_extracted_file_accepts_regular_file(tmp_path: Path) -> None:
    """A regular extracted file inside the base directory is accepted."""
    base = tmp_path / "base"
    base.mkdir()
    extracted = base / "file.data"
    extracted.write_bytes(b"data")

    assert _verify_extracted_file(extracted, base) == extracted.resolve()


def test_verify_extracted_file_rejects_directory(tmp_path: Path) -> None:
    """Directories are not accepted as extracted hive files."""
    base = tmp_path / "base"
    subdir = base / "subdir"
    subdir.mkdir(parents=True)

    with pytest.raises(ValueError, match="not a regular file"):
        _verify_extracted_file(subdir, base)


def test_verify_extracted_file_rejects_outside_file(tmp_path: Path) -> None:
    """Files outside the base directory are rejected."""
    base = tmp_path / "base"
    base.mkdir()
    outside = tmp_path / "outside.data"
    outside.write_bytes(b"data")

    with pytest.raises(ValueError, match="outside the temporary directory"):
        _verify_extracted_file(outside, base)


def test_verify_extracted_file_rejects_symlink(tmp_path: Path) -> None:
    """Symlinks are rejected even when their target is inside the base directory."""
    if not hasattr(os, "symlink"):
        pytest.skip("symlinks are not supported on this platform")
    base = tmp_path / "base"
    base.mkdir()
    target = base / "target.data"
    target.write_bytes(b"data")
    link = base / "link.data"
    link.symlink_to(target)

    with pytest.raises(ValueError, match="Refusing symlink"):
        _verify_extracted_file(link, base)


def test_verify_extracted_directory_accepts_directory(tmp_path: Path) -> None:
    """A regular extracted directory inside the base directory is accepted."""
    base = tmp_path / "base"
    extracted = base / "SystemHives"
    extracted.mkdir(parents=True)

    assert _verify_extracted_directory(extracted, base) == extracted.resolve()


def test_verify_extracted_directory_rejects_file(tmp_path: Path) -> None:
    """A file is not accepted as the SystemHives directory."""
    base = tmp_path / "base"
    base.mkdir()
    extracted = base / "SystemHives"
    extracted.write_bytes(b"data")

    with pytest.raises(ValueError, match="not a directory"):
        _verify_extracted_directory(extracted, base)


def test_verify_extracted_directory_rejects_outside_directory(tmp_path: Path) -> None:
    """Directories outside the base directory are rejected."""
    base = tmp_path / "base"
    base.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    with pytest.raises(ValueError, match="outside the temporary directory"):
        _verify_extracted_directory(outside, base)


def test_verify_extracted_directory_rejects_symlink(tmp_path: Path) -> None:
    """Symlinks are rejected even when they point to a directory inside the base."""
    if not hasattr(os, "symlink"):
        pytest.skip("symlinks are not supported on this platform")
    base = tmp_path / "base"
    base.mkdir()
    target = base / "target"
    target.mkdir()
    link = base / "SystemHives"
    link.symlink_to(target)

    with pytest.raises(ValueError, match="Refusing symlink"):
        _verify_extracted_directory(link, base)

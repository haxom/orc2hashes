# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared pytest fixtures for orc2hashes tests."""

import hashlib
import itertools
import os
from collections.abc import Callable
from pathlib import Path

import py7zr
import pytest

from orc2hashes.extractor import HashExtractor
from tests.helpers import FakeExtractorState, hash_key_from_path

DEFAULT_REFERENCE_ARCHIVE = (
    Path(__file__).parent / "data" / "ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z"
)
REFERENCE_SHA256 = "446e1af202636eced13d544a888e0a82dc74c79fdf9a9d6118cee6d677a5aafa"


def sha256_file(path: Path) -> str:
    """Return the SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_7z(archive_path: Path, entries: dict[str, bytes], source_root: Path) -> None:
    """Write a 7z archive from a mapping of arcname to bytes."""
    if not entries:
        entries = {"empty.txt": b""}
    source_root.mkdir(parents=True, exist_ok=True)
    with py7zr.SevenZipFile(archive_path, "w") as archive:
        for arcname, data in entries.items():
            source = source_root / arcname
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_bytes(data)
            archive.write(source, arcname=arcname)


@pytest.fixture(scope="session")
def reference_archive() -> Path:
    """Return the path to the reference DFIR-Orc archive, skipping if unavailable."""
    env_path = os.environ.get("ORC2HASHES_TEST_ARCHIVE")
    if env_path:
        path = Path(env_path)
        if not path.is_file():
            pytest.skip(f"Reference archive not found: {path}")
        return path
    if not DEFAULT_REFERENCE_ARCHIVE.is_file():
        pytest.skip("Reference archive not available; see tests/data/README.md or set ORC2HASHES_TEST_ARCHIVE")
    actual = sha256_file(DEFAULT_REFERENCE_ARCHIVE)
    assert actual == REFERENCE_SHA256, f"Unexpected SHA-256 for {DEFAULT_REFERENCE_ARCHIVE}: {actual}"
    return DEFAULT_REFERENCE_ARCHIVE


@pytest.fixture
def make_orc_archive(tmp_path: Path) -> Callable[..., Path]:
    """Return a factory building small synthetic DFIR-Orc archives."""
    counter = itertools.count()

    def build(
        hives: dict[str, bytes] | None = None,
        *,
        name: str = "ORC_Test_Host_General.7z",
        extra_inner_entries: dict[str, bytes] | None = None,
        outer_entries: dict[str, bytes] | None = None,
        include_getthis: bool = True,
    ) -> Path:
        build_dir = tmp_path / f"archive_{next(counter)}"
        build_dir.mkdir(parents=True)
        outer_path = build_dir / name

        if include_getthis:
            inner_path = build_dir / "GetThis_Default.7z"
            inner_entries = dict(hives or {})
            inner_entries.update(extra_inner_entries or {})
            write_7z(inner_path, inner_entries, build_dir / "inner_src")
            outer_source = build_dir / "outer_src"
            outer_source.mkdir(parents=True)
            with py7zr.SevenZipFile(outer_path, "w") as archive:
                archive.write(inner_path, arcname="GetThis_Default.7z")
                for arcname, data in (outer_entries or {}).items():
                    source = outer_source / arcname
                    source.parent.mkdir(parents=True, exist_ok=True)
                    source.write_bytes(data)
                    archive.write(source, arcname=arcname)
        else:
            write_7z(outer_path, outer_entries or {}, build_dir / "outer_src")

        return outer_path

    return build


@pytest.fixture
def fake_extractor(monkeypatch: pytest.MonkeyPatch) -> FakeExtractorState:
    """Patch HashExtractor methods with deterministic fake implementations."""
    state = FakeExtractorState()

    def fake_sam(_self: HashExtractor, sam_file: str, system_file: str) -> list[str]:
        """Return configured SAM hashes for the SYSTEM file prefix."""
        key = hash_key_from_path(system_file)
        state.calls.append(("sam", key, Path(sam_file).name))
        if key in state.sam_errors:
            msg = f"fake SAM failure for {key}"
            raise RuntimeError(msg)
        return list(state.sam_hashes.get(key, []))

    def fake_lsa(_self: HashExtractor, security_file: str, system_file: str) -> list[tuple[str, str]]:
        """Return configured LSA secrets for the SYSTEM file prefix."""
        key = hash_key_from_path(system_file)
        state.calls.append(("lsa", key, Path(security_file).name))
        if key in state.lsa_errors:
            msg = f"fake LSA failure for {key}"
            raise RuntimeError(msg)
        return list(state.lsa_secrets.get(key, []))

    monkeypatch.setattr(HashExtractor, "extract_sam_hashes", fake_sam)
    monkeypatch.setattr(HashExtractor, "extract_lsa_secrets", fake_lsa)
    return state

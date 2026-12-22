# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Processor for DFIR-Orc archive."""

import logging
import os
import re
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path

import py7zr

from .extractor import HashExtractor
from .records import HashRecord, Record, SecretRecord

HIVE_TYPES = ("SYSTEM", "SAM", "SECURITY")
DEFAULT_MAX_UNPACKED_SIZE = 4 * 1024**3

# Hive filename format: VolumeID_ParentFRN_FRN_<n>_<HIVE_TYPE>_{SNAPSHOTID}.data
_HIVE_FILENAME_RE = re.compile(
    r"^(?P<volume_id>[0-9A-Fa-f]+)_(?P<parent_frn>[0-9A-Fa-f]+)_(?P<frn>[0-9A-Fa-f]+)_\d+_"
    r"(?P<hive_type>SYSTEM|SAM|SECURITY)_(?P<snapshot_id>\{[0-9A-Fa-f-]+\})\.data$",
)


def _parse_hive_filename(path: Path) -> tuple[str, str] | None:
    """Extract the hive prefix and type from a hive filename.

    Args:
        path: Path to the hive file

    Returns:
        A tuple (prefix, hive_type), or None if the filename does not match the expected format

    """
    match = _HIVE_FILENAME_RE.fullmatch(path.name)
    if match is None:
        return None

    prefix = f"{match['volume_id']}_{match['parent_frn']}_{match['snapshot_id']}"
    return prefix, match["hive_type"]


def _validate_archive_entry_name(name: str) -> None:
    """Reject archive entry names that could escape the extraction directory."""
    if not name or "\x00" in name:
        msg = f"Unsafe archive entry name: {name!r}"
        raise ValueError(msg)
    if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        msg = f"Unsafe absolute archive entry name: {name!r}"
        raise ValueError(msg)
    if ".." in re.split(r"[\\/]", name):
        msg = f"Unsafe archive entry name with parent traversal: {name!r}"
        raise ValueError(msg)


def _select_safe_targets(
    archive: py7zr.SevenZipFile,
    predicate: Callable[[str], bool],
    max_unpacked_size: int,
) -> list[str]:
    """Select safe archive entries matching a predicate and enforce a size limit."""
    selected: list[str] = []
    total_unpacked = 0
    for entry in archive.files:
        name = str(entry.filename)
        if not predicate(name):
            continue
        _validate_archive_entry_name(name)
        if entry.is_symlink or entry.is_junction or entry.is_socket:
            msg = f"Unsafe special archive entry: {name!r}"
            raise ValueError(msg)
        if not entry.is_directory:
            total_unpacked += int(entry.uncompressed or 0)
            if total_unpacked > max_unpacked_size:
                msg = f"Selected files exceed max uncompressed size ({max_unpacked_size} bytes): {name}"
                raise ValueError(msg)
        selected.append(name)
    return selected


def _verify_extracted_file(path: Path, base_dir: Path) -> Path:
    """Ensure an extracted file is a regular file contained in base_dir."""
    if path.is_symlink():
        msg = f"Refusing symlink extracted from archive: {path}"
        raise ValueError(msg)
    resolved = path.resolve()
    if not resolved.is_relative_to(base_dir.resolve()) or not resolved.is_file():
        msg = f"Extracted path is outside the temporary directory or not a regular file: {path}"
        raise ValueError(msg)
    return resolved


def _verify_extracted_directory(path: Path, base_dir: Path) -> Path:
    """Ensure an extracted directory is contained in base_dir and not a symlink."""
    if path.is_symlink():
        msg = f"Refusing symlink extracted from archive: {path}"
        raise ValueError(msg)
    resolved = path.resolve()
    if not resolved.is_relative_to(base_dir.resolve()) or not resolved.is_dir():
        msg = f"Extracted path is outside the temporary directory or not a directory: {path}"
        raise ValueError(msg)
    return resolved


def _is_getthis_entry(name: str) -> bool:
    """Return True if an archive entry is GetThis_Default.7z."""
    return name.replace("\\", "/").rsplit("/", 1)[-1] == "GetThis_Default.7z"


def _is_systemhives_entry(name: str) -> bool:
    """Return True if an archive entry belongs to the SystemHives directory."""
    normalized = name.replace("\\", "/")
    return normalized == "SystemHives" or normalized.startswith("SystemHives/")


def _posix_tmp_dir() -> Path | None:
    """Return /tmp when it exists as a directory."""
    candidate = Path("/tmp")  # noqa: S108
    return candidate if candidate.is_dir() else None


def _check_temp_base(base_dir: Path, source: str | None) -> Path:
    """Validate an explicitly selected temporary base directory."""
    if not base_dir.exists():
        msg = f"The temporary directory does not exist: {base_dir}"
        if source:
            msg += f" (from {source})"
        raise FileNotFoundError(msg)
    if not base_dir.is_dir():
        msg = f"The temporary directory is not a directory: {base_dir}"
        if source:
            msg += f" (from {source})"
        raise ValueError(msg)
    return base_dir


def _resolve_temp_base(temp_dir: str | None) -> Path:
    """Resolve and validate the base directory for temporary extraction.

    Precedence: --temp-dir, $TMPDIR, /tmp (if a directory), $TEMP, system temp.

    Args:
        temp_dir: Base directory from --temp-dir, or None

    Returns:
        Existing base directory path

    """
    if temp_dir:
        return _check_temp_base(Path(temp_dir), "--temp-dir")
    tmpdir_env = os.environ.get("TMPDIR")
    if tmpdir_env:
        return _check_temp_base(Path(tmpdir_env), "TMPDIR")
    posix_tmp = _posix_tmp_dir()
    if posix_tmp is not None:
        return posix_tmp
    temp_env = os.environ.get("TEMP")
    if temp_env:
        return _check_temp_base(Path(temp_env), "TEMP")
    return _check_temp_base(Path(tempfile.gettempdir()), None)


class OrcProcessor:
    """Class to process DFIR-Orc archive and extract hashes."""

    def __init__(
        self,
        temp_dir: str | None = None,
        *,
        keep_temp: bool = False,
        max_unpacked_size: int = DEFAULT_MAX_UNPACKED_SIZE,
    ) -> None:
        """Initialize the DFIR-Orc processor.

        Args:
            temp_dir: Base directory for temporary extraction (default: $TMPDIR if set, else /tmp)
            keep_temp: Keep the temporary extraction directory after processing
            max_unpacked_size: Maximum uncompressed size in bytes for selected archive entries

        """
        if max_unpacked_size <= 0:
            msg = "Maximum unpacked size must be a positive number of bytes"
            raise ValueError(msg)

        self.logger = logging.getLogger("orc2hashes")
        self.keep_temp = keep_temp
        self.max_unpacked_size = max_unpacked_size
        self.archive_name = ""

        # Create a temporary directory for extraction
        base_dir = _resolve_temp_base(temp_dir)
        self.temp_dir = Path(tempfile.mkdtemp(dir=base_dir, prefix="orc2hashes_"))

        self.logger.info("Temporary directory: %s", self.temp_dir)

    def _group_hives(
        self,
        files_by_type: tuple[list[Path], list[Path], list[Path]],
    ) -> dict[str, dict[str, list[Path]]]:
        """Group hive files by prefix (VolumeID, ParentFRN, SNAPSHOTID) and hive type."""
        hive_sets: dict[str, dict[str, list[Path]]] = {}
        for paths in files_by_type:
            for path in paths:
                parsed = _parse_hive_filename(path)
                if parsed is None:
                    self.logger.warning("Ignoring file with unexpected name: %s", path.name)
                    continue
                prefix, hive_type = parsed
                hive_sets.setdefault(prefix, {ht: [] for ht in HIVE_TYPES})[hive_type].append(path)
        return hive_sets

    def _validate_prefix(self, prefix: str, hives: dict[str, list[Path]]) -> bool:
        """Log warnings about a prefix and tell whether anything can be extracted."""
        if not hives["SYSTEM"]:
            self.logger.warning(
                "Incomplete hive set in archive %s for prefix %s: missing SYSTEM (skipping prefix)",
                self.archive_name,
                prefix,
            )
            return False
        if not hives["SAM"] and not hives["SECURITY"]:
            self.logger.warning(
                "Incomplete hive set in archive %s for prefix %s: missing SAM and SECURITY (skipping prefix)",
                self.archive_name,
                prefix,
            )
            return False
        if not hives["SAM"]:
            self.logger.warning(
                "Hive set in archive %s for prefix %s has no SAM file (hash extraction unavailable)",
                self.archive_name,
                prefix,
            )
        if not hives["SECURITY"]:
            self.logger.warning(
                "Hive set in archive %s for prefix %s has no SECURITY file (LSA secrets unavailable)",
                self.archive_name,
                prefix,
            )
        if len(hives["SYSTEM"]) > 1 or len(hives["SAM"]) > 1 or len(hives["SECURITY"]) > 1:
            self.logger.warning(
                "Multiple SYSTEM/SAM/SECURITY files found in archive %s for prefix %s; processing all combinations",
                self.archive_name,
                prefix,
            )
        return True

    def _extract_pair(
        self,
        prefix: str,
        system_file: Path,
        sam_file: Path,
        extractor: HashExtractor,
        hash_prefixes: dict[str, str],
        all_records: list[HashRecord],
    ) -> bool:
        """Extract hashes from a SYSTEM/SAM pair and append new unique records."""
        try:
            hashes = extractor.extract_sam_hashes(
                sam_file=str(sam_file),
                system_file=str(system_file),
            )
        except Exception:
            self.logger.exception(
                "Failed to extract hashes from archive %s for prefix %s (SYSTEM=%s, SAM=%s)",
                self.archive_name,
                prefix,
                system_file.name,
                sam_file.name,
            )
            return False

        new_hashes = 0
        for hash_line in hashes:
            if hash_line in hash_prefixes:
                self.logger.debug(
                    "Duplicate hash ignored in archive %s (already extracted from prefix %s) for prefix %s: %s",
                    self.archive_name,
                    hash_prefixes[hash_line],
                    prefix,
                    hash_line,
                )
                continue
            try:
                record = HashRecord.from_raw(
                    hash_line,
                    source=self.archive_name,
                    hostname=self.hostname,
                    prefix=prefix,
                )
            except ValueError as e:
                self.logger.warning(
                    "Ignoring malformed hash line in archive %s, prefix %s: %s",
                    self.archive_name,
                    prefix,
                    e,
                )
                continue
            hash_prefixes[hash_line] = prefix
            all_records.append(record)
            new_hashes += 1
            self.logger.debug("Hash from archive %s, prefix %s: %s", self.archive_name, prefix, hash_line)

        self.logger.info(
            "Archive %s, prefix %s: %d hash(es) extracted from SYSTEM=%s, SAM=%s",
            self.archive_name,
            prefix,
            new_hashes,
            system_file.name,
            sam_file.name,
        )
        return True

    def _extract_lsa_pair(
        self,
        prefix: str,
        system_file: Path,
        security_file: Path,
        extractor: HashExtractor,
        secret_prefixes: dict[tuple[str, str], str],
        all_secrets: list[SecretRecord],
    ) -> bool:
        """Extract LSA secrets from a SYSTEM/SECURITY pair and append new unique records."""
        try:
            secrets = extractor.extract_lsa_secrets(
                security_file=str(security_file),
                system_file=str(system_file),
            )
        except Exception:
            self.logger.exception(
                "Failed to extract LSA secrets from archive %s for prefix %s (SYSTEM=%s, SECURITY=%s)",
                self.archive_name,
                prefix,
                system_file.name,
                security_file.name,
            )
            return False

        new_secrets = 0
        for secret_type, raw_secret in secrets:
            key = (secret_type, raw_secret)
            if key in secret_prefixes:
                self.logger.debug(
                    "Duplicate LSA secret ignored in archive %s (already extracted from prefix %s) for prefix %s: %s",
                    self.archive_name,
                    secret_prefixes[key],
                    prefix,
                    raw_secret,
                )
                continue
            try:
                record = SecretRecord.from_raw(
                    raw_secret,
                    secret_type=secret_type,
                    source=self.archive_name,
                    hostname=self.hostname,
                    prefix=prefix,
                )
            except ValueError as e:
                self.logger.warning(
                    "Ignoring malformed LSA secret in archive %s, prefix %s: %s",
                    self.archive_name,
                    prefix,
                    e,
                )
                continue
            secret_prefixes[key] = prefix
            all_secrets.append(record)
            new_secrets += 1
            self.logger.debug(
                "LSA secret from archive %s, prefix %s: %s (%s)",
                self.archive_name,
                prefix,
                record.secret_name,
                secret_type,
            )

        self.logger.info(
            "Archive %s, prefix %s: %d LSA secret(s) extracted from SYSTEM=%s, SECURITY=%s",
            self.archive_name,
            prefix,
            new_secrets,
            system_file.name,
            security_file.name,
        )
        return True

    def _check_extraction_results(
        self,
        attempted_hash: int,
        failed_hash: int,
        attempted_lsa: int,
        failed_lsa: int,
    ) -> None:
        """Raise when no extraction succeeded, otherwise log partial failures."""
        if attempted_hash == 0 and attempted_lsa == 0:
            msg = (
                f"No complete SYSTEM/SAM or SYSTEM/SECURITY hive set found in archive {self.archive_name}; "
                "nothing extracted"
            )
            self.logger.error(msg)
            raise FileNotFoundError(msg)

        hash_success = attempted_hash > 0 and failed_hash < attempted_hash
        lsa_success = attempted_lsa > 0 and failed_lsa < attempted_lsa
        if not hash_success and not lsa_success:
            if attempted_hash > 0 and attempted_lsa == 0:
                msg = (
                    f"All {attempted_hash} SYSTEM/SAM extraction(s) failed in archive {self.archive_name}; "
                    "no hashes extracted"
                )
            elif attempted_lsa > 0 and attempted_hash == 0:
                msg = (
                    f"All {attempted_lsa} SYSTEM/SECURITY extraction(s) failed in archive {self.archive_name}; "
                    "no LSA secrets extracted"
                )
            else:
                msg = (
                    f"All hash and LSA extraction attempts failed in archive {self.archive_name} "
                    f"(SYSTEM/SAM={attempted_hash}, SYSTEM/SECURITY={attempted_lsa})"
                )
            self.logger.error(msg)
            raise RuntimeError(msg)

        if attempted_hash > 0 and failed_hash == attempted_hash:
            self.logger.error(
                "All %d SYSTEM/SAM extraction(s) failed in archive %s (partial results kept)",
                attempted_hash,
                self.archive_name,
            )
        elif failed_hash:
            self.logger.warning(
                "Archive %s: hash extraction completed with %d failed pair(s) out of %d",
                self.archive_name,
                failed_hash,
                attempted_hash,
            )
        if attempted_lsa > 0 and failed_lsa == attempted_lsa:
            self.logger.error(
                "All %d LSA secret extraction(s) failed in archive %s",
                attempted_lsa,
                self.archive_name,
            )
        elif failed_lsa:
            self.logger.warning(
                "Archive %s: LSA extraction completed with %d failed pair(s) out of %d",
                self.archive_name,
                failed_lsa,
                attempted_lsa,
            )

    def _extract_records(
        self,
        hive_sets: dict[str, dict[str, list[Path]]],
        extractor: HashExtractor,
    ) -> list[Record]:
        """Extract hashes and LSA secrets from all complete hive sets."""
        all_hashes: list[HashRecord] = []
        all_secrets: list[SecretRecord] = []
        hash_prefixes: dict[str, str] = {}
        secret_prefixes: dict[tuple[str, str], str] = {}
        attempted_hash_pairs = 0
        failed_hash_pairs = 0
        attempted_lsa_pairs = 0
        failed_lsa_pairs = 0

        self.logger.info("Extracting hashes from SYSTEM and SAM files in archive %s...", self.archive_name)
        self.logger.info("Extracting LSA secrets from SYSTEM and SECURITY files in archive %s...", self.archive_name)
        for prefix in sorted(hive_sets):
            hives = hive_sets[prefix]
            if not self._validate_prefix(prefix, hives):
                continue

            for system_file in hives["SYSTEM"]:
                for sam_file in hives["SAM"]:
                    attempted_hash_pairs += 1
                    extracted = self._extract_pair(
                        prefix,
                        system_file,
                        sam_file,
                        extractor,
                        hash_prefixes,
                        all_hashes,
                    )
                    if not extracted:
                        failed_hash_pairs += 1
                for security_file in hives["SECURITY"]:
                    attempted_lsa_pairs += 1
                    extracted = self._extract_lsa_pair(
                        prefix,
                        system_file,
                        security_file,
                        extractor,
                        secret_prefixes,
                        all_secrets,
                    )
                    if not extracted:
                        failed_lsa_pairs += 1

        self._check_extraction_results(
            attempted_hash_pairs,
            failed_hash_pairs,
            attempted_lsa_pairs,
            failed_lsa_pairs,
        )
        if not all_hashes and not all_secrets:
            self.logger.warning(
                "Archive %s: no hashes or LSA secrets were extracted",
                self.archive_name,
            )

        return [*all_hashes, *all_secrets]

    def process_archive(
        self,
        archive_path: Path,
    ) -> list[Record]:
        """Process a DFIR-Orc archive to extract Windows hashes and LSA secrets.

        Args:
            archive_path: Path to the 7z archive

        Returns:
            List of extracted hash and LSA secret records

        """
        self.archive_name = archive_path.name
        self.logger.info("Processing archive: %s", archive_path.name)

        # Extract hostname from archive name
        # Example: ORC_HostType_Hostname_General.7z" -> "Hostname"
        self.hostname = (
            archive_path.stem.split("_")[2] if len(archive_path.stem.split("_")) >= 3 else "Unknown"  # noqa: PLR2004
        )
        self.logger.info("Extracted hostname: %s", self.hostname)

        # Extract GetThis_Default.7z from the archive if it exists
        getthis_path: Path | None = None
        with py7zr.SevenZipFile(archive_path, mode="r") as archive:
            getthis_targets = _select_safe_targets(
                archive,
                _is_getthis_entry,
                self.max_unpacked_size,
            )
            if getthis_targets:
                getthis_target = getthis_targets[0]
                archive.extract(targets=[getthis_target], path=self.temp_dir)
                getthis_path = _verify_extracted_file(self.temp_dir / getthis_target, self.temp_dir)
                self.logger.info("Extracted GetThis_Default.7z to: %s", getthis_path)

        if not getthis_path or not getthis_path.exists():
            msg = f"GetThis_Default.7z not found in archive {self.archive_name}."
            self.logger.error(msg)
            raise FileNotFoundError(msg)

        # Extract SystemHives from GetThis_Default.7z
        with py7zr.SevenZipFile(getthis_path, mode="r") as archive:
            files_to_extract = _select_safe_targets(
                archive,
                _is_systemhives_entry,
                self.max_unpacked_size,
            )
            if files_to_extract:
                archive.extract(targets=files_to_extract, path=self.temp_dir)
            else:
                msg = f"No SystemHives found in GetThis_Default.7z of archive {self.archive_name}"
                self.logger.error(msg)
                raise FileNotFoundError(msg)
        self.logger.info("Extracted SystemHives to: %s", self.temp_dir)

        # List all SYSTEM, SECURITY and SAM files in the extracted directory
        systemhives_dir = self.temp_dir / "SystemHives"
        if systemhives_dir.exists() or systemhives_dir.is_symlink():
            systemhives_dir = _verify_extracted_directory(systemhives_dir, self.temp_dir)
        system_files = [
            _verify_extracted_file(path, self.temp_dir) for path in sorted(systemhives_dir.glob("*SYSTEM*"))
        ]
        sam_files = [_verify_extracted_file(path, self.temp_dir) for path in sorted(systemhives_dir.glob("*SAM*"))]
        security_files = [
            _verify_extracted_file(path, self.temp_dir) for path in sorted(systemhives_dir.glob("*SECURITY*"))
        ]

        self.logger.info("Found %d SYSTEM files", len(system_files))
        self.logger.info("Found %d SAM files", len(sam_files))
        self.logger.info("Found %d SECURITY files", len(security_files))

        if not system_files:
            msg = (
                f"No SYSTEM hive files found in SystemHives of archive {self.archive_name} "
                f"(SYSTEM=0, SAM={len(sam_files)}, SECURITY={len(security_files)})"
            )
            self.logger.error(msg)
            raise FileNotFoundError(msg)

        if not sam_files and not security_files:
            msg = (
                f"No SAM or SECURITY hive files found in SystemHives of archive {self.archive_name} "
                f"(SYSTEM={len(system_files)}, SAM=0, SECURITY=0)"
            )
            self.logger.error(msg)
            raise FileNotFoundError(msg)

        for sf in system_files:
            self.logger.info("SYSTEM file: %s", sf)
        for sf in sam_files:
            self.logger.info("SAM file: %s", sf)
        for sf in security_files:
            self.logger.info("SECURITY file: %s", sf)

        hive_sets = self._group_hives((system_files, sam_files, security_files))
        extractor = HashExtractor()

        return self._extract_records(hive_sets, extractor)

    def cleanup(self) -> None:
        """Clean up temporary files unless keep_temp is enabled."""
        if not self.temp_dir.exists():
            return
        if self.keep_temp:
            self.logger.info("Temporary directory kept: %s", self.temp_dir)
            return

        self.logger.info("Cleaning up temporary files...")
        shutil.rmtree(self.temp_dir)
        self.logger.info("Cleanup completed")

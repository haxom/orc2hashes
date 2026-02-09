"""Processor for DFIR-Orc archive."""

import logging
import shutil
import tempfile
from pathlib import Path

import py7zr

from extractor import HashExtractor


class OrcProcessor:
    """Class to process DFIR-Orc archive and extract hashes."""

    def __init__(self, temp_dir: str | None = None) -> None:
        """Initialize the DFIR-Orc processor.

        Args:
            temp_dir: Temporary directory for extraction (if None, a unique temp directory will be created)

        """
        self.logger = logging.getLogger("orc2hashes")

        # Create a temporary directory for extraction
        if temp_dir:
            self.temp_dir = Path(tempfile.mkdtemp(dir=temp_dir, prefix="orc2hashes_"))
            self._auto_temp = False
        else:
            self.temp_dir = Path(tempfile.mkdtemp(prefix="orc2hashes_"))
            self._auto_temp = True

        self.logger.info("Temporary directory: %s", self.temp_dir)

    def process_archive(
        self,
        archive_path: Path,
    ) -> list[str]:
        """Process a DFIR-Orc archive to extract Windows hashes.

        Args:
            archive_path: Path to the 7z archive

        Returns:
            List of extracted hashes

        """
        self.logger.info("Processing archive: %s", archive_path.name)

        # Extract hostname from archive name
        # Example: ORC_HostType_Hostname_General.7z" -> "Hostname"
        self.hostname = (
            archive_path.stem.split("_")[2] if len(archive_path.stem.split("_")) >= 3 else "Unknown"  # noqa: PLR2004
        )
        self.logger.info("Extracted hostname: %s", self.hostname)

        # Extract GetThis_Default.7z from the archive if it exists
        getthis_path = None
        with py7zr.SevenZipFile(archive_path, mode="r") as archive:
            for name in archive.getnames():
                if name.endswith("GetThis_Default.7z"):
                    getthis_path = self.temp_dir / "GetThis_Default.7z"
                    archive.extract(targets=[name], path=self.temp_dir)
                    self.logger.info("Extracted GetThis_Default.7z to: %s", getthis_path)
                    break

        if not getthis_path or not getthis_path.exists():
            self.logger.error("GetThis_Default.7z not found in the archive.")
            getthis_path = archive_path
            msg = "GetThis_Default.7z not found in the archive."
            raise FileNotFoundError(msg)

        # Extract SystemHives from GetThis_Default.7z
        with py7zr.SevenZipFile(getthis_path, mode="r") as archive:
            files_to_extract = [name for name in archive.getnames() if name.startswith("SystemHives")]
            if files_to_extract:
                archive.extract(targets=files_to_extract, path=self.temp_dir)
            else:
                self.logger.error("No SystemHives found in GetThis_Default.7z")
                msg = "No SystemHives found in GetThis_Default.7z"
                raise FileNotFoundError(msg)
        self.logger.info("Extracted SystemHives to: %s", self.temp_dir)

        # List all SYSTEM, SECURITY and SAM files in the extracted directory
        system_files = list(self.temp_dir.glob("*SystemHives/*SYSTEM*"))
        sam_files = list(self.temp_dir.glob("SystemHives/*SAM*"))
        security_files = list(self.temp_dir.glob("*SystemHives/*SECURITY*"))

        self.logger.info("Found %d SYSTEM files", len(system_files))
        self.logger.info("Found %d SAM files", len(sam_files))
        self.logger.info("Found %d SECURITY files", len(security_files))

        for sf in system_files:
            self.logger.info("SYSTEM file: %s", sf)
        for sf in sam_files:
            self.logger.info("SAM file: %s", sf)
        for sf in security_files:
            self.logger.info("SECURITY file: %s", sf)

        extractor = HashExtractor()
        all_hashes = []

        # Extract hashes from SAM and SYSTEM files for each combination found
        self.logger.info("Extracting hashes from SYSTEM and SAM files...")
        for system_file in system_files:
            for sam_file in sam_files:
                hashes = extractor.extract_sam_hashes(
                    sam_file=str(sam_file),
                    system_file=str(system_file),
                )
                all_hashes.extend(hashes)
                self.logger.info("Hashes: %d hash(es) extracted", len(hashes))

        # Extractg secrets LSA from SECURITY and SYSTEM files for each combination found
        # self.logger.info("Extracting LSA secrets from SECURITY and SYSTEM files...")
        # for system_file in system_files:
        #     for security_file in security_files:
        #         hashes = extractor.extract_lsa_secrets(
        #             security_file=str(security_file),
        #             system_file=str(system_file),
        #         )
        #         all_hashes.extend(hashes)
        #         self.logger.info("Hashes: %d hash(es) extracted", len(hashes))

        return all_hashes

    def cleanup(self) -> None:
        """Clean up temporary files if auto temp directory was created."""
        if self.temp_dir.exists():
            self.logger.info("Cleaning up temporary files...")
            shutil.rmtree(self.temp_dir)
            self.logger.info("Cleanup completed")

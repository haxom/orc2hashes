"""Extractor de hashes Windows avec impacket."""

import io
import logging
import sys

from impacket.examples.secretsdump import (
    LocalOperations,
    LSASecrets,
    SAMHashes,
)


class HashExtractor:
    """Class to extract Windows hashes using impacket."""

    def __init__(self) -> None:
        """Initialize the hash extractor."""
        self.logger = logging.getLogger("orc2hashes")

    def extract_sam_hashes(
        self,
        sam_file: str,
        system_file: str,
    ) -> list[str]:
        """Extract hashes from SAM and SYSTEM files.

        Args:
            sam_file: Path to the SAM file
            system_file: Path to the SYSTEM file

        Returns:
            List of extracted hashes in the format Username:RID:LMHash:NTHash:::

        """
        hashes = []

        try:
            # Redirect stdout to capture impacket output
            old_stdout = sys.stdout
            sys.stdout = captured_output = io.StringIO()

            # Use impacket to extract hashes
            try:
                # Initialize local operations to get the boot key
                local_operations = LocalOperations(system_file)
                bootkey = local_operations.getBootKey()

                # Extract SAM hashes
                sam_hashes = SAMHashes(sam_file, bootkey, isRemote=False, history=True)
                sam_hashes.dump()
            finally:
                # Restore original stdout
                sys.stdout = old_stdout
                output = captured_output.getvalue()

            # Parse the output to extract hashes
            hashes = self._parse_secretsdump_output(output)

        except Exception as e:
            self.logger.critical("Error extracting SAM hashes: %s", e)
            raise

        return hashes

    def extract_lsa_secrets(
        self,
        security_file: str,
        system_file: str,
    ) -> list[str]:
        """Extract LSA secrets from SECURITY and SYSTEM files.

        Args:
            security_file: Path to the SECURITY file
            system_file: Path to the SYSTEM file

        Returns:
            List of formatted secrets

        """
        secrets = []

        try:
            # Redirect stdout
            old_stdout = sys.stdout
            sys.stdout = captured_output = io.StringIO()

            try:
                # Initialize local operations to get the boot key
                local_operations = LocalOperations(system_file)
                bootkey = local_operations.getBootKey()

                # Extract LSA secrets
                lsa_secrets = LSASecrets(
                    security_file,
                    bootkey,
                    isRemote=False,
                    history=True,
                )
                lsa_secrets.dumpSecrets()

            finally:
                sys.stdout = old_stdout
                output = captured_output.getvalue()

            # Parse the output to extract secrets
            secrets = self._parse_lsa_output(output)

        except Exception as e:
            self.logger.critical("Error extracting LSA secrets: %s", e)
            raise

        return secrets

    def _parse_secretsdump_output(self, output: str) -> list[str]:
        """Parse the output of secretsdump to extract hashes.

        Args:
            output: Raw output from secretsdump

        Returns:
            List of extracted hashes in the format Username:RID:LMHash:NTHash:::

        """
        hashes = []

        for line in output.split("\n"):
            line_s = line.strip()

            # Ignore empty lines and lines starting with [*] or [-]
            if not line_s or line_s.startswith(("[*]", "[-]")):
                continue

            # Typical line format: Username:RID:LMHash:NTHash:::
            if ":" in line_s and ":::" in line_s:
                parts = line_s.split(":")
                if len(parts) >= 4:  # noqa: PLR2004
                    username = parts[0]
                    rid = parts[1]
                    lm_hash = parts[2]
                    nt_hash = parts[3]

                    hash_line = f"{username}:{rid}:{lm_hash}:{nt_hash}:::"
                    hashes.append(hash_line)

        return hashes

    def _parse_lsa_output(self, output: str) -> list[str]:
        """Parse the output of LSA secrets extraction.

        Args:
            output: Raw output from LSA secrets extraction

        Returns:
            List of formatted secrets

        """
        secrets = []

        # Implement parsing of LSA secrets according to specific needs
        for line in output.split("\n"):
            line_s = line.strip()
            if line_s and not line_s.startswith("["):
                secrets.append(line_s)

        return secrets

# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Extractor de hashes Windows avec impacket."""

import logging

from impacket.examples.secretsdump import (
    LocalOperations,
    LSASecrets,
    SAMHashes,
)

LSA_SECRET_TYPE_NAMES: dict[object, str] = {
    LSASecrets.SECRET_TYPE.LSA: "LSA",
    LSASecrets.SECRET_TYPE.LSA_HASHED: "LSA_HASHED",
    LSASecrets.SECRET_TYPE.LSA_RAW: "LSA_RAW",
    LSASecrets.SECRET_TYPE.LSA_KERBEROS: "LSA_KERBEROS",
}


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
        hashes: list[str] = []

        def collect_hash(hash_line: str) -> None:
            """Collect a hash line produced by impacket."""
            hashes.append(hash_line)

        try:
            # Initialize local operations to get the boot key
            local_operations = LocalOperations(system_file)
            bootkey = local_operations.getBootKey()

            # Extract SAM hashes
            sam_hashes = SAMHashes(
                sam_file,
                bootkey,
                isRemote=False,
                history=True,
                perSecretCallback=collect_hash,
            )
            sam_hashes.dump()

        except Exception as e:
            self.logger.critical("Error extracting SAM hashes: %s", e)
            raise

        return hashes

    def extract_lsa_secrets(
        self,
        security_file: str,
        system_file: str,
    ) -> list[tuple[str, str]]:
        """Extract LSA secrets from SECURITY and SYSTEM files.

        Args:
            security_file: Path to the SECURITY file
            system_file: Path to the SYSTEM file

        Returns:
            List of (secret_type, raw secret) tuples

        """
        secrets: list[tuple[str, str]] = []

        def collect_secret(secret_type: object, secret: str) -> None:
            """Collect a secret produced by impacket."""
            if secret:
                type_name = LSA_SECRET_TYPE_NAMES.get(secret_type, str(secret_type))
                secrets.append((type_name, secret))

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
                perSecretCallback=collect_secret,
            )
            lsa_secrets.dumpSecrets()

        except Exception as e:
            self.logger.critical("Error extracting LSA secrets: %s", e)
            raise

        return secrets

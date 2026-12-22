# Reference test archive

The integration tests use a small, shareable DFIR-Orc archive collected from a
disposable lab domain with dummy accounts.

It is **not committed** to Git (~31 MiB binary, 32,480,967 bytes). Download it manually and place
it in this directory:

- Link: https://drive.proton.me/urls/TR54BZZ88R#qG0j2wHqYajm
- File name: `ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z`
- Size: `32480967` bytes
- SHA-256: `446e1af202636eced13d544a888e0a82dc74c79fdf9a9d6118cee6d677a5aafa`

Verify the checksum (Linux):

```bash
sha256sum ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z
```

The integration tests are automatically skipped if the archive is missing.
Alternatively, point `ORC2HASHES_TEST_ARCHIVE` to another copy:

```bash
ORC2HASHES_TEST_ARCHIVE=/path/to/archive.7z pytest
```

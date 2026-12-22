# Orc2Hashes

Extract Windows password hashes from [DFIR-Orc](https://github.com/dfir-orc).

## Usage

After installation (`pip install .`), run `orc2hashes`. From a checkout, `python3 -m orc2hashes` works as well.

```
$ python3 -m orc2hashes --help
usage: orc2hashes [-h] -i INPUT [INPUT ...] [-o OUTPUT]
                  [--output-format {jtr,json,csv}] [-d TEMP_DIR] [--keep-temp]
                  [--max-unpacked-size MIB] [-v VERBOSE] [--quiet]
                  [--log-file PATH] [--version]

orc2hashes - Extract Windows password hashes from DFIR-Orc

options:
  -h, --help            show this help message and exit
  -i INPUT [INPUT ...], --input INPUT [INPUT ...]
                        DFIR-Orc (.7z) archive(s) or directory containing
                        archives to process
  -o OUTPUT, --output OUTPUT
                        Output file for extracted hashes (default: stdout)
  --output-format {jtr,json,csv}
                        Output format (default: jtr)
  -d TEMP_DIR, --temp-dir TEMP_DIR
                        Base directory for temporary extraction (default:
                        $TMPDIR if set, else /tmp)
  --keep-temp           Keep the temporary extraction directory
  --max-unpacked-size MIB
                        Maximum uncompressed size of selected files per
                        archive in MiB (default: 4096)
  -v VERBOSE, --verbose VERBOSE
                        Verbose output (DEBUG, INFO, WARNING, ERROR, CRITICAL)
  --quiet               Only show WARNING and above on the console
  --log-file PATH       Append log messages to PATH (created with 0600
                        permissions)
  --version             show program's version number and exit

Sample usage:
  orc2hashes -i DFIR-Orc_archive.7z -o hashes.txt -v INFO
  orc2hashes -i archives_dir/ -o hashes.json --output-format json -v INFO
```

## Extraction behavior

Hive files are grouped by prefix (`VolumeID_ParentFRN_SNAPSHOTID`). A prefix needs `SYSTEM` plus at least one of `SAM` or `SECURITY`:

- `SYSTEM` + `SAM` → local hashes;
- `SYSTEM` + `SECURITY` → LSA secrets;
- all three → both.

Missing files only disable the affected extraction for that prefix (a warning is logged); there is no fallback to hives from another prefix. Failures are isolated per pair/prefix and partial results are kept; an archive fails only when nothing could be extracted.

## Output formats

- `jtr` (default): one JtR-compatible hash line per extracted hash (`Username:RID:LMHash:NTHash:::`). LSA machine-account hashes are also emitted in pwdump format (`DOMAIN\MACHINE$:0:LMHash:NTHash:::`) with UID `0` as a placeholder because the machine account RID is not part of the LSA secret; other LSA secrets are only included in JSON/CSV.
- `json`: JSON array of objects with provenance and details. `record_type` is `hash` or `lsa_secret`.
  - Common fields: `record_type`, `source` (archive file name), `hostname`, `volume_id`, `parent_frn`, `snapshot_id`, `prefix`, `is_history`, `history_index`, `raw`.
  - Hash fields: `username`, `rid`, `lm_hash`, `nt_hash`.
  - LSA secret fields: `secret_type` (`LSA`, `LSA_RAW`, `LSA_KERBEROS`, `LSA_HASHED`), `secret_name`, `secret_value`.
- `csv`: same fields as `json` with a header row.

History hashes (`user_historyN`) are always kept. In structured formats, they are identified by `is_history: true` and `history_index: N`, with `username` set to the base user name; `raw` preserves the original line. History LSA secrets are kept as well and flagged with `is_history` when their name carries a `_history` suffix.

## Logging

- Logs are written to stderr. `INFO` (default) gives per-archive and per-prefix summaries; each hash and LSA secret detail is logged at `DEBUG` (`-v DEBUG`).
- `--quiet` restricts console output to `WARNING` and above.
- `--log-file PATH` appends logs to `PATH` at the selected verbosity (default `INFO`), creating parent directories if needed and setting the file permissions to `0600`.

## Running tests

```bash
pip install -e ".[test]"
pytest
```

Unit tests use synthetic archives and do not need external data. Integration
tests run against the reference DFIR-Orc archive described in
[tests/data/README.md](tests/data/README.md); they are skipped when the archive
is missing. Set `ORC2HASHES_TEST_ARCHIVE=/path/to/archive.7z` to use another
copy.

## Security

- Archive entry names are validated before extraction: absolute paths, drive paths, NUL bytes and `..` components are rejected.
- Symlink, junction and socket entries are refused; extracted files used by the tool are verified to be regular files inside the temporary directory.
- `--max-unpacked-size` limits the total uncompressed size of selected files per archive (in MiB, default `4096`).
- Output files written with `-o` are restricted to permissions `0600`.

## License

This project is licensed under the GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE).

Third-party dependencies:
- [impacket](https://github.com/fortra/impacket): modified Apache License 1.1 (Fortra)
- [py7zr](https://github.com/miurahr/py7zr): LGPL-2.1

## Example

This program expects you to use the [default configuration](https://github.com/DFIR-ORC/dfir-orc-config), or at least the GetThis configuration, in order to collect [System Hives](https://github.com/DFIR-ORC/dfir-orc-config/blob/master/config/GetSystemHives_config.xml).

```bash
$ python3 -m orc2hashes -i ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z -o hashes.txt

2026-12-22 22:09:32,439 - INFO - Processing of archive: ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z
2026-12-22 22:09:32,440 - INFO - Temporary directory: /tmp/orc2hashes_2vjb_z4g
2026-12-22 22:09:32,440 - INFO - Processing archive: ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z
2026-12-22 22:09:32,440 - INFO - Extracted hostname: kingslanding.sevenkingdoms.local
2026-12-22 22:09:32,572 - INFO - Extracted GetThis_Default.7z to: /tmp/orc2hashes_2vjb_z4g/GetThis_Default.7z
2026-12-22 22:09:36,325 - INFO - Extracted SystemHives to: /tmp/orc2hashes_2vjb_z4g
2026-12-22 22:09:36,326 - INFO - Found 2 SYSTEM files
2026-12-22 22:09:36,326 - INFO - Found 2 SAM files
2026-12-22 22:09:36,326 - INFO - Found 2 SECURITY files
...
2026-12-22 22:09:36,327 - INFO - Extracting hashes from SYSTEM and SAM files in archive ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z...
2026-12-22 22:09:36,327 - INFO - Extracting LSA secrets from SYSTEM and SECURITY files in archive ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z...
...
2026-12-22 22:09:36,441 - INFO - Archive ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z, prefix 10BA49EBBA49CE42_1000000000D15_{00000000-0000-0000-0000-000000000000}: 3 hash(es) extracted from SYSTEM=..., SAM=...
...
2026-12-22 22:09:37,421 - INFO - Archive ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z, prefix 10BA49EBBA49CE42_1000000000D15_{00000000-0000-0000-0000-000000000000}: 15 LSA secret(s) extracted from SYSTEM=..., SECURITY=...
...
2026-12-22 22:09:37,525 - INFO - Archive ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z, prefix 10BA49EBBA49CE42_1000000000D17_{00000000-0000-0000-0000-000000000000}: 0 hash(es) extracted from SYSTEM=..., SAM=...
...
2026-12-22 22:09:38,509 - INFO - Archive ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z, prefix 10BA49EBBA49CE42_1000000000D17_{00000000-0000-0000-0000-000000000000}: 0 LSA secret(s) extracted from SYSTEM=..., SECURITY=...
2026-12-22 22:09:38,532 - INFO - Cleanup completed
2026-12-22 22:09:38,532 - INFO - Archive ORC_DomainController_kingslanding.sevenkingdoms.local_General.7z: 3 hash(es) and 15 LSA secret(s) extracted
2026-12-22 22:09:38,532 - INFO - Total: 3 hash(es) and 15 LSA secret(s) extracted
2026-12-22 22:09:38,533 - INFO - Hashes written to: hashes.txt

$ cat hashes.txt
Administrator:500:aad3b435b51404eeaad3b435b51404ee:c66d72021a2d4744409969a581a1705e:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
SEVENKINGDOMS\KINGSLANDING$:0:aad3b435b51404eeaad3b435b51404ee:0784bd05732a9c7a24c3f72e78b4933d:::
SEVENKINGDOMS\KINGSLANDING$:0:aad3b435b51404eeaad3b435b51404ee:c4a97d757c54e0d7f5adbcea1ea2babe:::
```
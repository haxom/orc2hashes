# Orc2Hashes

Extract Windows password hashes from [DFIR-Orc](https://github.com/dfir-orc).

## Usage

```
$ python3 orc2hashes.py --help
usage: orc2hashes.py [-h] -i INPUT [INPUT ...] [-o OUTPUT] [--output-format {jtr,json,csv}]
                     [-d TEMP_DIR] [--keep-temp] [-v VERBOSE] [--version]

orc2hashes - Extract Windows password hashes from DFIR-Orc

options:
  -h, --help            show this help message and exit
  -i INPUT [INPUT ...], --input INPUT [INPUT ...]
                        DFIR-Orc (.7z) archive(s) or directory containing archives to process
  -o OUTPUT, --output OUTPUT
                        Output file for extracted hashes (default: stdout)
  --output-format {jtr,json,csv}
                        Output format (default: jtr)
  -d TEMP_DIR, --temp-dir TEMP_DIR
                        Base directory for temporary extraction (default: $TMPDIR if set, else /tmp)
  --keep-temp           Keep the temporary extraction directory
  -v VERBOSE, --verbose VERBOSE
                        Verbose output (DEBUG, INFO, WARNING, ERROR, CRITICAL)
  --version             show program's version number and exit

Sample usage:
  orc2hashes.py -i DFIR-Orc_archive.7z -o hashes.txt -v INFO
  orc2hashes.py -i archives_dir/ -o hashes.json --output-format json -v INFO
```

## Output formats

- `jtr` (default): one JtR-compatible hash line per extracted hash (`Username:RID:LMHash:NTHash:::`). LSA secrets are not included in this format.
- `json`: JSON array of objects with provenance and details. `record_type` is `hash` or `lsa_secret`.
  - Common fields: `record_type`, `source` (archive file name), `hostname`, `volume_id`, `parent_frn`, `snapshot_id`, `prefix`, `is_history`, `history_index`, `raw`.
  - Hash fields: `username`, `rid`, `lm_hash`, `nt_hash`.
  - LSA secret fields: `secret_type` (`LSA`, `LSA_RAW`, `LSA_KERBEROS`, `LSA_HASHED`), `secret_name`, `secret_value`.
- `csv`: same fields as `json` with a header row.

History hashes (`user_historyN`) are always kept. In structured formats, they are identified by `is_history: true` and `history_index: N`, with `username` set to the base user name; `raw` preserves the original line. History LSA secrets are kept as well and flagged with `is_history` when their name carries a `_history` suffix.

## License

This project is licensed under the GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE).

Third-party dependencies:
- [impacket](https://github.com/fortra/impacket): modified Apache License 1.1 (Fortra)
- [py7zr](https://github.com/miurahr/py7zr): LGPL-2.1

## Example

This program expects you to use the [default configuration](https://github.com/DFIR-ORC/dfir-orc-config), or at least the GetThis configuratio, in order to collect [System Hives](https://github.com/DFIR-ORC/dfir-orc-config/blob/master/config/GetSystemHives_config.xml).

```bash
$ python3 orc2hashes.py -i ORC_WorkStation_Hostname_General.7z -o hashes.txt -v INFO

2026-02-09 22:44:54,524 - INFO - Processing of archive: ORC_WorkStation_Hostname_General.7z
2026-02-09 22:44:54,525 - INFO - Temporary directory: /tmp/orc2hashes_bhlqbqe5
2026-02-09 22:44:54,525 - INFO - Processing archive: ORC_WorkStation_Hostname_General.7z
2026-02-09 22:44:54,526 - INFO - Extracted hostname: Hostname
2026-02-09 22:44:55,346 - INFO - Extracted GetThis_Default.7z to: /tmp/orc2hashes_bhlqbqe5/GetThis_Default.7z
2026-02-09 22:45:08,326 - INFO - Extracted SystemHives to: /tmp/orc2hashes_bhlqbqe5
2026-02-09 22:45:08,329 - INFO - Found 2 SYSTEM files
2026-02-09 22:45:08,329 - INFO - Found 2 SAM files
2026-02-09 22:45:08,329 - INFO - Found 2 SECURITY files
2026-02-09 22:45:08,329 - INFO - SYSTEM file: /tmp/orc2hashes_bhlqbqe5/SystemHives/2C0E1BF30E1BB534_170000000FDB14_10D000000010114_0_SYSTEM_{00000000-0000-0000-0000-000000000000}.data
2026-02-09 22:45:08,329 - INFO - SYSTEM file: /tmp/orc2hashes_bhlqbqe5/SystemHives/2C0E1BF30E1BB534_35300000000ECED_12000000072A3C_4_SYSTEM_{00000000-0000-0000-0000-000000000000}.data
2026-02-09 22:45:08,330 - INFO - SAM file: /tmp/orc2hashes_bhlqbqe5/SystemHives/2C0E1BF30E1BB534_170000000FDB14_12000000103586_4_SAM_{00000000-0000-0000-0000-000000000000}.data
2026-02-09 22:45:08,330 - INFO - SAM file: /tmp/orc2hashes_bhlqbqe5/SystemHives/2C0E1BF30E1BB534_35300000000ECED_F000000072A36_4_SAM_{00000000-0000-0000-0000-000000000000}.data
2026-02-09 22:45:08,330 - INFO - SECURITY file: /tmp/orc2hashes_bhlqbqe5/SystemHives/2C0E1BF30E1BB534_170000000FDB14_130000001035CD_4_SECURITY_{00000000-0000-0000-0000-000000000000}.data
2026-02-09 22:45:08,330 - INFO - SECURITY file: /tmp/orc2hashes_bhlqbqe5/SystemHives/2C0E1BF30E1BB534_35300000000ECED_12000000072A39_4_SECURITY_{00000000-0000-0000-0000-000000000000}.data
2026-02-09 22:45:08,330 - INFO - Extracting hashes from SYSTEM and SAM files...
2026-02-09 22:45:08,347 - INFO - Target system bootKey: 0xabcdefghijklmnopqrstuvwxyz01234567890
2026-02-09 22:45:08,361 - INFO - Dumping local SAM hashes (uid:rid:lmhash:nthash)
2026-02-09 22:45:08,464 - INFO - Hashes: 4 hash(es) extracted
2026-02-09 22:45:08,480 - INFO - Target system bootKey: 0xabcdefghijklmnopqrstuvwxyz01234567890
2026-02-09 22:45:08,492 - INFO - Dumping local SAM hashes (uid:rid:lmhash:nthash)
2026-02-09 22:45:08,599 - INFO - Hashes: 5 hash(es) extracted
2026-02-09 22:45:08,621 - INFO - Target system bootKey: 0xabcdefghijklmnopqrstuvwxyz01234567890
2026-02-09 22:45:08,632 - INFO - Dumping local SAM hashes (uid:rid:lmhash:nthash)
2026-02-09 22:45:08,731 - INFO - Hashes: 4 hash(es) extracted
2026-02-09 22:45:08,753 - INFO - Target system bootKey: 0xabcdefghijklmnopqrstuvwxyz01234567890
2026-02-09 22:45:08,763 - INFO - Dumping local SAM hashes (uid:rid:lmhash:nthash)
2026-02-09 22:45:08,872 - INFO - Hashes: 5 hash(es) extracted
2026-02-09 22:45:08,872 - INFO - Total: 18 hash(es) extracted
2026-02-09 22:45:08,873 - INFO - Hashes written to: hashes.txt
2026-02-09 22:45:08,873 - INFO - Cleaning up temporary files...
2026-02-09 22:45:08,913 - INFO - Cleanup completed

$ cat hashes.txt
<JtR–ready hashes>
```
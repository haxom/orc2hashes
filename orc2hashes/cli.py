# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""orc2hashes - Extract Windows password hashes from DFIR-Orc."""

import argparse
import logging
import os
import sys
from io import TextIOWrapper
from pathlib import Path
from typing import cast

from . import __version__
from .output import OUTPUT_FORMATS, format_output
from .processor import OrcProcessor
from .records import HashRecord, Record

LOG_FORMAT = "%(asctime)s - %(levelname)s - %(message)s"
LOG_LEVELS = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}


def _open_secure_file(path: Path, *, mode: str) -> TextIOWrapper:
    """Open a file securely with 0600 permissions, refusing symlinks."""
    if path.is_symlink():
        msg = f"Refusing to open symlink: {path}"
        raise ValueError(msg)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if mode == "w" else os.O_APPEND)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as e:
        msg = f"Cannot open file: {path} ({e})"
        raise ValueError(msg) from e
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(descriptor, 0o600)
    except OSError as e:
        os.close(descriptor)
        msg = f"Cannot set permissions on file: {path} ({e})"
        raise ValueError(msg) from e
    return cast("TextIOWrapper", os.fdopen(descriptor, mode, encoding="utf-8"))


def configure_logging(verbose: str, *, quiet: bool = False, log_file: str | None = None) -> None:
    """Configure console logging and an optional log file."""
    level_name = verbose.upper()
    if level_name not in LOG_LEVELS:
        msg = f"Invalid verbosity level: {verbose}. Choose from DEBUG, INFO, WARNING, ERROR, CRITICAL."
        raise ValueError(msg)
    level = LOG_LEVELS[level_name]

    console_handler = logging.StreamHandler()
    console_handler.setLevel(max(level, logging.WARNING) if quiet else level)
    console_handler.setFormatter(logging.Formatter(LOG_FORMAT))
    handlers: list[logging.Handler] = [console_handler]

    if log_file:
        log_path = Path(log_file)
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            stream = _open_secure_file(log_path, mode="a")
            file_handler = logging.FileHandler(log_path, mode="a", encoding="utf-8", delay=True)
            file_handler.stream = stream
        except (OSError, ValueError) as e:
            msg = f"Cannot open log file: {log_path} ({e})"
            raise ValueError(msg) from e
        file_handler.setLevel(level)
        file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
        handlers.append(file_handler)

    logging.basicConfig(level=level, handlers=handlers, force=True)


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="orc2hashes",
        description="orc2hashes - Extract Windows password hashes from DFIR-Orc",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Sample usage:
  %(prog)s -i DFIR-Orc_archive.7z -o hashes.txt -v INFO
  %(prog)s -i archives_dir/ -o hashes.json --output-format json -v INFO
        """,
    )

    # Main arguments
    parser.add_argument(
        "-i",
        "--input",
        type=str,
        nargs="+",
        required=True,
        metavar="INPUT",
        help="DFIR-Orc (.7z) archive(s) or directory containing archives to process",
    )
    parser.add_argument("-o", "--output", type=str, help="Output file for extracted hashes (default: stdout)")
    parser.add_argument(
        "--output-format",
        choices=OUTPUT_FORMATS,
        default="jtr",
        help="Output format (default: jtr)",
    )
    parser.add_argument(
        "-d",
        "--temp-dir",
        type=str,
        default=None,
        help="Base directory for temporary extraction (default: $TMPDIR, then /tmp, then $TEMP)",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="Keep the temporary extraction directory",
    )
    parser.add_argument(
        "--max-unpacked-size",
        type=int,
        default=4096,
        metavar="MIB",
        help="Maximum uncompressed size of selected files per archive in MiB (default: 4096)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        type=str,
        default="INFO",
        help="Verbose output (DEBUG, INFO, WARNING, ERROR, CRITICAL)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Only show WARNING and above on the console",
    )
    parser.add_argument(
        "--log-file",
        type=str,
        default=None,
        metavar="PATH",
        help="Append log messages to PATH (created with 0600 permissions)",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    return parser.parse_args()


def validate_arguments(args: argparse.Namespace) -> None:
    """Validate CLI options before configuring logging."""
    if args.verbose.upper() not in LOG_LEVELS:
        msg = f"Invalid verbosity level: {args.verbose}. Choose from DEBUG, INFO, WARNING, ERROR, CRITICAL."
        raise ValueError(msg)
    if args.max_unpacked_size <= 0:
        msg = "The --max-unpacked-size value must be a positive integer (MiB)."
        raise ValueError(msg)


def resolve_archives(args: argparse.Namespace) -> list[Path]:
    """Resolve and validate input archives."""
    archives: list[Path] = []
    seen: set[Path] = set()
    for raw_input in args.input:
        input_path = Path(raw_input)

        if not input_path.exists():
            msg = f"The input path does not exist: {raw_input}"
            raise FileNotFoundError(msg)

        if input_path.is_dir():
            candidates = sorted(
                (path for path in input_path.iterdir() if path.is_file() and path.suffix.lower() == ".7z"),
                key=lambda path: path.name,
            )
            if not candidates:
                msg = f"No .7z archive found in directory: {raw_input}"
                raise ValueError(msg)
        elif input_path.is_file():
            if input_path.suffix.lower() != ".7z":
                msg = f"The input file must be a .7z archive: {raw_input}"
                raise ValueError(msg)
            candidates = [input_path]
        else:
            msg = f"The input path is not a regular file or directory: {raw_input}"
            raise ValueError(msg)

        for candidate in candidates:
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                archives.append(candidate)

    return archives


def process_archive(
    archive_path: Path,
    temp_dir: str | None,
    *,
    keep_temp: bool,
    max_unpacked_size: int,
) -> list[Record]:
    """Process a single archive with a dedicated temporary directory."""
    processor: OrcProcessor | None = None
    try:
        processor = OrcProcessor(
            temp_dir=temp_dir,
            keep_temp=keep_temp,
            max_unpacked_size=max_unpacked_size,
        )
        return processor.process_archive(archive_path=archive_path)
    finally:
        if processor is not None:
            processor.cleanup()


def write_output(
    records: list[Record],
    output: str | None,
    output_format: str,
    logger: logging.Logger,
) -> None:
    """Write extracted records to a file or stdout in the requested format."""
    content = format_output(records, output_format)
    if output:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with _open_secure_file(output_path, mode="w") as stream:
                stream.write(content)
        except (OSError, ValueError) as e:
            msg = f"Cannot write output file: {output_path} ({e})"
            raise ValueError(msg) from e
        logger.info("Hashes written to: %s", output)
    else:
        sys.stdout.write(content)


def exit_code_for_errors(errors: list[Exception]) -> int:
    """Choose a non-zero exit code for failed archives."""
    if any(not isinstance(error, (FileNotFoundError, ValueError)) for error in errors):
        return 4
    if any(isinstance(error, ValueError) for error in errors):
        return 2
    return 1


def count_records(records: list[Record]) -> tuple[int, int]:
    """Count hash records and LSA secret records."""
    hash_count = sum(1 for record in records if isinstance(record, HashRecord))
    return hash_count, len(records) - hash_count


def process_archives(archives: list[Path], args: argparse.Namespace, logger: logging.Logger) -> int:
    """Process all resolved archives and write combined output."""
    all_records: list[Record] = []
    failed_archives: list[tuple[Path, Exception]] = []

    for archive_path in archives:
        logger.info("Processing of archive: %s", archive_path)
        try:
            records = process_archive(
                archive_path,
                args.temp_dir,
                keep_temp=args.keep_temp,
                max_unpacked_size=args.max_unpacked_size * 1024 * 1024,
            )
        except Exception as e:
            failed_archives.append((archive_path, e))
            logger.exception("Failed to process archive %s", archive_path)
            continue
        all_records.extend(records)
        hash_count, secret_count = count_records(records)
        logger.info(
            "Archive %s: %d hash(es) and %d LSA secret(s) extracted",
            archive_path.name,
            hash_count,
            secret_count,
        )

    if not failed_archives or len(failed_archives) < len(archives):
        total_hashes, total_secrets = count_records(all_records)
        logger.info("Total: %d hash(es) and %d LSA secret(s) extracted", total_hashes, total_secrets)
        write_output(all_records, args.output, args.output_format, logger)

    if failed_archives:
        logger.error("Processing failed for %d archive(s) out of %d", len(failed_archives), len(archives))
        return exit_code_for_errors([error for _, error in failed_archives])

    return 0


def main() -> int:
    """Manage the overall flow of the program."""
    logger = logging.getLogger("orc2hashes")
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT, force=True)

    try:
        args = parse_arguments()
        validate_arguments(args)
        configure_logging(args.verbose, quiet=args.quiet, log_file=args.log_file)
        archives = resolve_archives(args)
        return process_archives(archives, args, logger)
    except FileNotFoundError as e:
        logger.critical(str(e))
        return 1
    except ValueError as e:
        logger.critical(str(e))
        return 2
    except KeyboardInterrupt:
        logger.warning("Interruption by user")
        return 3
    except Exception as e:  # noqa: BLE001
        logger.critical("Unexpected error: %s", e)
        return 4


if __name__ == "__main__":
    sys.exit(main())

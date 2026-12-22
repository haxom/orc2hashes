#!/usr/bin/env python3
"""orc2hashes - Extract Windows password hashes from DFIR-Orc."""

import argparse
import logging
import sys
from pathlib import Path

from processor import OrcProcessor

__VERSION__ = "1.0.4"


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="orc2hashes - Extract Windows password hashes from DFIR-Orc",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Sample usage:
  %(prog)s -i DFIR-Orc_archive.7z -o hashes.txt -v INFO
        """,
    )

    # Main arguments
    parser.add_argument("-i", "--input", type=str, required=True, help="DFIR-Orc (.7z) archive to process")
    parser.add_argument("-o", "--output", type=str, help="Output file for extracted hashes (default: stdout)")
    parser.add_argument(
        "-d",
        "--temp-dir",
        type=str,
        default=None,
        help="Base directory for temporary extraction (default: $TMPDIR if set, else /tmp)",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="Keep the temporary extraction directory",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        type=str,
        default="INFO",
        help="Verbose output (DEBUG, INFO, WARNING, ERROR, CRITICAL)",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__VERSION__}",
    )

    return parser.parse_args()


def validate_inputs(args: argparse.Namespace) -> None:
    """Validate input arguments."""
    input_path = Path(args.input)

    if not input_path.exists():
        msg = f"The input file does not exist: {args.input}"
        raise FileNotFoundError(msg)

    if not input_path.is_file():
        msg = f"The input is not a file: {args.input}"
        raise ValueError(msg)

    if input_path.suffix.lower() != ".7z":
        msg = f"The input file must be a .7z archive: {args.input}"
        raise ValueError(msg)

    if args.verbose.upper() not in ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]:
        msg = f"Invalid verbosity level: {args.verbose}. Choose from DEBUG, INFO, WARNING, ERROR, CRITICAL."
        raise ValueError(msg)


def main() -> int:
    """Manage the overall flow of the program."""
    logger = logging.getLogger("orc2hashes")
    processor = None

    try:
        args = parse_arguments()
        logging.basicConfig(level=args.verbose.upper(), format="%(asctime)s - %(levelname)s - %(message)s")

        validate_inputs(args)

        logger.info("Processing of archive: %s", args.input)
        processor = OrcProcessor(temp_dir=args.temp_dir, keep_temp=args.keep_temp)

        hashes = processor.process_archive(
            archive_path=Path(args.input),
        )
        logger.info("Total: %d hash(es) extracted", len(hashes))

        if args.output:
            output_path = Path(args.output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with output_path.open("w", encoding="utf-8") as f:
                if hashes:
                    f.write("\n".join(hashes) + "\n")
            logger.info("Hashes written to: %s", args.output)
        else:
            # stdout output
            for hash_line in hashes:
                print(hash_line)  # noqa: T201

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
    finally:
        # Cleanup resources if needed
        if processor is not None:
            processor.cleanup()
    return 0


if __name__ == "__main__":
    sys.exit(main())

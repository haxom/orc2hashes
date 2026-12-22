# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Output formatting for extracted records."""

import csv
import io
import json
from collections.abc import Sequence

from records import RECORD_FIELDS, HashRecord, Record

OUTPUT_FORMATS = ("jtr", "json", "csv")


def format_output(records: Sequence[Record], output_format: str) -> str:
    """Format records for the requested output format.

    Args:
        records: Extracted hash and LSA secret records
        output_format: One of jtr, json or csv

    Returns:
        Formatted output text

    """
    if output_format == "jtr":
        return _format_jtr(records)
    if output_format == "json":
        return _format_json(records)
    if output_format == "csv":
        return _format_csv(records)
    msg = f"Unsupported output format: {output_format}"
    raise ValueError(msg)


def _format_jtr(records: Sequence[Record]) -> str:
    """Format hash records as JtR-compatible hash lines."""
    hash_lines = [record.raw for record in records if isinstance(record, HashRecord)]
    if not hash_lines:
        return ""
    return "\n".join(hash_lines) + "\n"


def _format_json(records: Sequence[Record]) -> str:
    """Format records as an indented JSON array."""
    payload = [record.to_dict() for record in records]
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _format_csv(records: Sequence[Record]) -> str:
    """Format records as CSV with a header row."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(RECORD_FIELDS), lineterminator="\n")
    writer.writeheader()
    for record in records:
        writer.writerow(_csv_row(record))
    return buffer.getvalue()


def _csv_row(record: Record) -> dict[str, str]:
    """Convert a record to a flat CSV row of strings."""
    row: dict[str, str] = {}
    for key, value in record.to_dict().items():
        if isinstance(value, bool):
            row[key] = "true" if value else "false"
        elif value is None:
            row[key] = ""
        else:
            row[key] = str(value)
    return row

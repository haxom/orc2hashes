"""Output formatting for extracted hash records."""

import csv
import io
import json
from collections.abc import Sequence

from records import HASH_FIELDS, HashRecord

OUTPUT_FORMATS = ("jtr", "json", "csv")


def format_output(records: Sequence[HashRecord], output_format: str) -> str:
    """Format records for the requested output format.

    Args:
        records: Extracted hash records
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


def _format_jtr(records: Sequence[HashRecord]) -> str:
    """Format records as JtR-compatible hash lines."""
    if not records:
        return ""
    return "\n".join(record.raw for record in records) + "\n"


def _format_json(records: Sequence[HashRecord]) -> str:
    """Format records as an indented JSON array."""
    payload = [record.to_dict() for record in records]
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _format_csv(records: Sequence[HashRecord]) -> str:
    """Format records as CSV with a header row."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(HASH_FIELDS), lineterminator="\n")
    writer.writeheader()
    for record in records:
        row = record.to_dict()
        row["is_history"] = "true" if record.is_history else "false"
        row["history_index"] = "" if record.history_index is None else record.history_index
        writer.writerow(row)
    return buffer.getvalue()

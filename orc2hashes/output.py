# Copyright (C) 2026 haxom <haxom@haxom.net>
# SPDX-License-Identifier: GPL-3.0-or-later

"""Output formatting for extracted records."""

import csv
import io
import json
import re
from collections.abc import Sequence

from .records import RECORD_FIELDS, HashRecord, Record, SecretRecord

OUTPUT_FORMATS = ("jtr", "json", "csv")
_MACHINE_HASH_VALUE_RE = re.compile(r"^(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32}):::$")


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
    """Format hash and LSA machine-account records as JtR-compatible hash lines."""
    lines: list[str] = []
    for record in records:
        if isinstance(record, HashRecord):
            lines.append(record.raw)
        elif isinstance(record, SecretRecord):
            machine_line = _lsa_machine_hash_line(record)
            if machine_line is not None:
                lines.append(machine_line)
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def _lsa_machine_hash_line(record: SecretRecord) -> str | None:
    """Convert an LSA machine-account hash secret into a pwdump/JtR line."""
    if record.secret_type != "LSA" or not record.secret_name.endswith("$"):  # noqa: S105
        return None
    match = _MACHINE_HASH_VALUE_RE.fullmatch(record.secret_value)
    if match is None:
        return None
    return f"{record.secret_name}:0:{match.group('lm')}:{match.group('nt')}:::"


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

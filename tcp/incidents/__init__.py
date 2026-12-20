"""Incident xlsx exporter (T15) — human-readable rolling spreadsheet of every
recorded anomaly. Complements the SQLite anomalies table and alerts.jsonl.
"""

from __future__ import annotations

from .cli import incidents
from .exporter import ExportResult, export_incidents, resolved_default_path

__all__ = [
    "ExportResult",
    "export_incidents",
    "incidents",
    "resolved_default_path",
]


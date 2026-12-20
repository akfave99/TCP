"""Anomaly detection subpackage (T5).

Compares the most recent snapshot's per-process metrics against the
baselines table and emits findings into the ``anomalies`` table.
"""

from __future__ import annotations

from .detect import (
    DEFAULTS,
    Anomaly,
    analyze,
    detect,
)

__all__ = ["Anomaly", "DEFAULTS", "analyze", "detect"]

